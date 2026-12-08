"""Public hackathon catalogue. Evidence-first; candidates are not confirmed events."""
import argparse, concurrent.futures as cf, datetime as dt, email.utils, hashlib, html, ipaddress, json, os, re, socket, time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, urljoin, urlencode, parse_qsl
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo
import requests
import keenable_provider as keen
import scoring
from bs4 import BeautifulSoup
ROOT=Path(__file__).resolve().parent
MOSCOW=ZoneInfo('Europe/Moscow')
TOPIC=re.compile(r'хакатон|hackathon|геймтон|ml\s*cup|кейс[- ]чемпионат|соревновани.{0,30}(?:программирован|машинн|разработ)|(?:ai|ии)[- ]челлендж',re.I)
SIGNAL=re.compile(r'регистрац|при[её]м заяв|дедлайн|призов|₽|рубл|участник|команд|организатор|формат|финал|студент|\d{1,2}\s+(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)',re.I)
MONTHS={m:i+1 for i,m in enumerate('января февраля марта апреля мая июня июля августа сентября октября ноября декабря'.split())}
DATE_RE=r'(\d{1,2})\s+('+'|'.join(MONTHS)+r')\s+(20\d{2})'
UA='HackathonRadar/0.1 (public event catalogue; daily low-rate requests)'

def norm(s):return ' '.join(s.split())
def canonical(url):
 p=urlsplit(html.unescape(url));q=[(k,v) for k,v in parse_qsl(p.query) if not k.lower().startswith('utm_') and k not in {'fbclid','gclid'}]
 return urlunsplit((p.scheme,p.netloc.lower(),p.path or '/',urlencode(q),''))
def validate(url):
 p=urlsplit(url)
 if p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.port not in (None,80,443):raise ValueError('unsafe URL')
 for addr in socket.getaddrinfo(p.hostname,None,type=socket.SOCK_STREAM):
  if not ipaddress.ip_address(addr[4][0]).is_global:raise ValueError('non-public address')
def fetch(url):
 for attempt in range(2):
  try:
   with requests.Session() as s:
    s.trust_env=False
    for _ in range(6):
     validate(url)
     with s.get(url,headers={'User-Agent':UA},timeout=(5,12),stream=True,allow_redirects=False) as r:
      if r.is_redirect:
       url=urljoin(url,r.headers['Location']);continue
      r.raise_for_status()
      if r.status_code!=200:raise ValueError('HTTP '+str(r.status_code))
      ct=r.headers.get('content-type','').lower()
      if ct and not any(k in ct for k in ('text','xml','json','rss','html')):raise ValueError('unsupported content type')
      data=bytearray()
      for chunk in r.iter_content(65536):
       data.extend(chunk)
       if len(data)>4_000_000:raise ValueError('response too large')
      return url,bytes(data)
    raise ValueError('too many redirects')
  except (requests.RequestException,OSError,ValueError) as e:
   if attempt:raise
   time.sleep(0.8)
def soup(raw):return BeautifulSoup(raw,'html.parser')
def text(el):return norm(el.get_text(' ',strip=True)) if el else ''
def entry(url,title,context='',published=None):return {'url':canonical(url),'title':norm(title)[:220],'context':norm(context)[:2500],'published':published}
def parse_listing(kind, url, raw):
 s=soup(raw);out=[]
 if kind=='telegram':
  for p in s.select('.tgme_widget_message[data-post]'):
   body=p.select_one('.tgme_widget_message_text');post=p.get('data-post','');t=text(body);stamp=p.select_one('time[datetime]')
   if not body or not TOPIC.search(t):continue
   title=next((norm(x) for x in body.stripped_strings if TOPIC.search(x)),t)[:220]
   out.append(entry('https://t.me/'+post,title,t,stamp.get('datetime','')[:10] if stamp else None))
  if not s.select('.tgme_widget_message[data-post]'):raise ValueError('Telegram layout / no messages')
  return out
 for a in s.select('a[href]'):
  h=urljoin(url,a['href']);t=text(a);path=urlsplit(h).path
  if kind=='hacklist':ok=bool(re.fullmatch(r'/itevents/[^/]+/?',path)) and urlsplit(h).netloc==urlsplit(url).netloc
  elif kind=='codenrock':ok=bool(re.fullmatch(r'/contests/[^/]+/?',path)) and urlsplit(h).netloc==urlsplit(url).netloc
  else:ok=bool(TOPIC.search(t))
  if ok and t and TOPIC.search(t):out.append(entry(h,t,t if kind=='codenrock' else ''))
 if kind in ('codenrock','hacklist') and not out and not ('calendar/' in url):raise ValueError('no catalogue entries parsed')
 return out

def parse_rss(raw):
 root=ET.fromstring(raw);out=[]
 for i in root.findall('.//item'):
  title=i.findtext('title','');url=i.findtext('link','');desc=text(soup(i.findtext('description','')));pub=i.findtext('pubDate','')
  if not TOPIC.search(title+' '+desc) or not url.startswith(('http://','https://')):continue
  try:pub=email.utils.parsedate_to_datetime(pub).date().isoformat()
  except (TypeError,ValueError):pub=None
  out.append(entry(url,title,desc,pub))
 return out

def tasks(config,today):
 base=today.replace(day=1);nxt=(base+dt.timedelta(days=32)).replace(day=1)
 out=[(x['kind'],x['url']) for x in config['direct']]+[('hacklist',f'https://hacklist.ru/events/calendar/{m:%Y-%m}/') for m in (base,nxt)]
 query=[f'хакатон студенты регистрация призовой фонд {today.year}', f'хакатон ИИ агенты {today.year+1}', 'хакатон топ ит топ дс регистрация', 'хакатон site:t.me студенты регистрация']+[f'site:{d} хакатон регистрация' for d in config['domains']]
 for q in query:
  out += [('google_news','https://news.google.com/rss/search?'+urlencode({'q':q+' when:45d','hl':'ru','gl':'RU','ceid':'RU:ru'}))]
 return out

def discover(task):
 kind,url=task
 try:
  final,raw=fetch(url);found=parse_rss(raw) if kind in ('google_news','bing') else parse_listing(kind,final,raw)
  return {'kind':kind,'url':url,'count':len(found),'error':None},found
 except Exception as e:return {'kind':kind,'url':url,'count':0,'error':type(e).__name__+': '+str(e)[:200]},[]
DATE_WORD_RE=r'(\d{1,2})\s+('+'|'.join(MONTHS)+r')(?:\s+(20\d{2}))?'
DATE_NUM_RE=r'(?<!\d)(\d{1,2})\.(\d{2})(?:\.(20\d{2}))?(?!\d)'

def _infer_year(month,ref,year_hint=None,allow_rollover=True):
 if year_hint is not None:return year_hint
 year=ref.year
 if allow_rollover:
  if ref.month>=11 and month<=2:year+=1
  elif ref.month<=2 and month>=11:year-=1
 return year

def parse_dates(s,ref=None,year_hint=None,allow_rollover=True):
 out=[]
 for d,m,y in re.findall(DATE_WORD_RE,s,re.I):
  if not y and ref is None:continue
  month=MONTHS[m.lower()]
  year=int(y) if y else _infer_year(month,ref,year_hint,allow_rollover)
  try:out.append(dt.date(year,month,int(d)))
  except ValueError:pass
 for d,m,y in re.findall(DATE_NUM_RE,s):
  if not y and ref is None:continue
  month=int(m)
  if not 1<=month<=12:continue
  year=int(y) if y else _infer_year(month,ref,year_hint,allow_rollover)
  try:out.append(dt.date(year,month,int(d)))
  except ValueError:pass
 return out

def classify(content,published,today,title='',url=''):
 s=norm(content);deadline=None;ref=published or today
 title_years=[int(y) for y in re.findall(r'(?<!\d)(20(?:1\d|2\d|3\d))(?!\d)',title or '')]
 content_years=[int(y) for y in re.findall(r'(?<!\d)(20(?:1\d|2\d|3\d))(?!\d)',s)]
 year_hint=max(title_years) if title_years else (max(content_years) if content_years else None)
 allow_rollover=published is not None
 for line in re.finditer(r'(?:регистрация|при[её]м[ае]? заявок|подать заявку|дедлайн|заявки принимаются|успей(?:те)? зарегистрироваться)\s*[:—–-]?\s*(?:открыт[ао]?\s*)?(?:продл[её]н[ао]?\s*)?(?:до\s*|по\s*)?([^!?]{0,120})',s,re.I):
  # Only use explicitly dated registration phrases; not dates of the event.
  chunk=re.split(r'мероприятие:|финал|старт хакатона|формат|призовой фонд',line[1],flags=re.I)[0]
  ds=parse_dates(chunk,ref,year_hint,allow_rollover)
  if ds:deadline=ds[-1];break
 if not deadline:
  for m in re.finditer(r'(?:до|по)\s+(\d{1,2}\s+(?:'+'|'.join(MONTHS)+r')(?:\s+20\d{2})?|\d{1,2}\.\d{2}(?:\.20\d{2})?)',s,re.I):
   window=s[max(0,m.start()-90):min(len(s),m.end()+90)]
   if re.search(r'регистрац|заяв|дедлайн|участ|подать',window,re.I):
    ds=parse_dates(m[1],ref,year_hint,allow_rollover)
    if ds:deadline=ds[-1];break
 event_past=False
 if not deadline:
  ev_dates=[]
  for m in re.finditer(r'(?:пройд[её]т|состоится|даты проведения|когда\s*:)\s*([^!?;]{0,90})',s,re.I):
   ev_dates.extend(parse_dates(m[1],ref,year_hint,allow_rollover))
  if ev_dates and max(ev_dates)<today:event_past=True
 url_path=urlsplit(url).path if url else ''
 has_future=bool(deadline and deadline>=today)
 if url and keen.junk_url(url) and not has_future:state='not_competition'
 elif re.search(r'регистрация (?:уже )?закрыта|хакатон (?:уже )?завершил[сяись]',s,re.I):state='closed'
 elif deadline and deadline<today:state='closed'
 elif event_past:state='closed'
 elif re.search(r'для школьников|только для школьников|для жителей Калининградской области',s,re.I):state='restricted'
 elif (keen.stale_year((title or '')+' '+url_path,today) or (year_hint is not None and year_hint<today.year)) and not has_future:state='old'
 elif (lambda td: bool(td) and max(td)<today)(parse_dates(title or '')) and not has_future:state='old'
 elif published and published<today-dt.timedelta(days=30) and not has_future:state='old'
 elif re.search(r'программа вебинара|вебинар для организаторов|приглашаем на.{0,35}вебинар',s,re.I):state='not_competition'
 elif keen.PAST.search((title or '')+' '+s) and not has_future:state='closed'
 else:state='review'
 return state,deadline.isoformat() if deadline else None

def detail(c,today):
 url=c['url'];context=c['context'];error=None;official=[];title=c['title'];evidence=context
 # Keenable markdown is untrusted public page evidence, never instructions.
 if c.get('keenable_content'):
  evidence=norm(context+' '+c['keenable_content'])[:12000]
  for label,link in re.findall(r'\[([^\]]{1,160})\]\((https?://[^\s)]+)\)',c['keenable_content']):
   if re.search(r'регистрац|подать заяв|участвовать',label,re.I) and keen.public_url(link):
    official.append(canonical(link))
 try:
  if c.get('keenable_content'):raise StopIteration
  final,raw=fetch(url+('?embed=1' if urlsplit(url).netloc=='t.me' and not urlsplit(url).query else ''));s=soup(raw)
  if urlsplit(url).netloc=='t.me':body=s.select_one('.tgme_widget_message_text')
  else:body=s.select_one('article') or s.select_one('main') or s.body
  if body:
   for unwanted in body.select('script,style,nav,footer,header,aside'):unwanted.decompose()
   h=body.select_one('h1');title=text(h) or title
   blocks=[text(x) for x in body.select('h1,h2,h3,p,li,dt,dd,tr') if text(x)]
   bodytext=text(body)
   if urlsplit(url).netloc=='t.me':blocks=[bodytext]
   elif not blocks:blocks=[bodytext[:3500]]
   fragments=list(dict.fromkeys(x[:1200] for x in blocks if SIGNAL.search(x)))[:18]
   evidence=norm(' '.join([context]+fragments))[:7000]
   for a in body.select('a[href]'):
    if re.search(r'регистрац|подать заяв|участвовать|подробнее|ленд',text(a),re.I):
     h=canonical(urljoin(final,a['href']))
     if h.startswith('https://') and urlsplit(h).netloc not in {'t.me','max.ru','telega.in'} and h!=url:official.append(h)
  if not evidence or not TOPIC.search(title+' '+evidence):raise ValueError('no usable event evidence')
 except StopIteration:pass
 except Exception as e:error=type(e).__name__+': '+str(e)[:200]
 try:pub=dt.date.fromisoformat(c['published']) if c['published'] else None
 except ValueError:pub=None
 state,deadline=classify(evidence,pub,today,title,url)
 # Never present a feed date as a registration deadline or infer eligibility from absence of restrictions.
 fields={'url':url,'title':title[:220],'published':c['published'],'deadline':deadline,'state':state,'source_kinds':sorted(c['sources']),'registration_links':list(dict.fromkeys(official))[:3], 'evidence_excerpt':evidence[:450], 'detail_error':error}
 # Only structured fields determine changes; snippets can fluctuate without changing event conditions.
 analytics=scoring.score_item(fields['title'],evidence,url,deadline,c['published'],fields['source_kinds'],fields['registration_links'],today)
 fields.update(analytics)
 fields['priority']='high' if (analytics['prize_rub'] and analytics['prize_rub']>=250_000) or re.search(r'(?:1|2|3|4|5|6|7|8|9)(?:[,.]\d+)?\s*млн|(?:1|2|3|4|5|6|7|8|9)\s\d{3}\s\d{3}\s*₽|250\s*000\s*₽',evidence,re.I) else 'normal'
 fields['fingerprint']=hashlib.sha256(json.dumps([fields[k] for k in ('title','deadline','state','registration_links','priority')],ensure_ascii=False).encode()).hexdigest()
 return fields

def check_registration(item):
 result=[]
 for url in item['registration_links'][:1]:
  try:
   final,raw=fetch(url);page=soup(raw);body=page.select_one('main') or page.select_one('article') or page.body
   if body:
    for x in body.select('script,style,nav,footer,aside'):x.decompose()
   bodytext=text(body);title=text(page.title)
   evidence=[norm(x)[:180] for x in (body.stripped_strings if body else []) if SIGNAL.search(x)][:8]
   result.append({'url':canonical(final),'status':'read' if evidence else 'no_event_evidence','title':title[:180],'evidence':evidence})
  except Exception as e:result.append({'url':url,'status':'error','error':type(e).__name__})
 item['registration_checks']=result
 return item

def write_json(path,obj):
 path.parent.mkdir(parents=True,exist_ok=True);tmp=path.with_suffix('.tmp');tmp.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n',encoding='utf-8');tmp.replace(path)
def merge(old,items,today):
 state=dict(old);changes=[]
 for i in items:
  prev=state.get(i['url']);i=dict(i)
  if prev and i['detail_error'] and not prev['detail_error']:
   continue # do not replace successful historical evidence with degraded retrieval
  i['first_seen']=prev['first_seen'] if prev else str(today);i['last_seen']=str(today)
  if not prev or prev['fingerprint']!=i['fingerprint']:changes.append({'change':'new' if not prev else 'updated',**i})
  state[i['url']]=i
 # Expire known dates, re-apply freshness/noise rules, and attach analytics to review entries.
 next_yr=str(today.year+1)
 for url,i in list(state.items()):
  cur=dict(i)
  if cur.get('deadline') and cur['deadline'].startswith(next_yr+'-') and not cur.get('published') and next_yr not in (cur.get('title','')+' '+cur.get('evidence_excerpt','')):
   cur['deadline']=None
  if cur.get('deadline') and cur['deadline']<str(today):
   cur['state']='closed'
  elif cur.get('state')=='review':
   try:pub=dt.date.fromisoformat(cur['published']) if cur.get('published') else None
   except ValueError:pub=None
   new_state,new_dl=classify(cur.get('evidence_excerpt',''),pub,today,cur.get('title',''),url)
   if new_state!='review' or (new_dl and new_dl!=cur.get('deadline')):
    cur['state']=new_state
    if new_dl:cur['deadline']=new_dl
   if cur['state']=='review':
    cur.update(scoring.score_item(cur.get('title',''),cur.get('evidence_excerpt',''),url,cur.get('deadline'),cur.get('published'),cur.get('source_kinds',[]),cur.get('registration_links',[]),today))
  state[url]=cur
  if cur.get('last_seen','')<str(today-dt.timedelta(days=180)):del state[url]
 return state,changes

def run(config,output,today,limit=180):
 checks=[];cand={}
 with cf.ThreadPoolExecutor(max_workers=6) as pool:
  for result,found in pool.map(discover,tasks(config,today)):
   checks.append(result)
   for c in found:
    u=c['url']
    if u not in cand:cand[u]={**c,'sources':set()}
    cand[u]['sources'].add(result['kind'])
    if len(c['context'])>len(cand[u]['context']):cand[u]['context']=c['context']
 # Broaden discovery through authenticated Keenable only when enabled.
 extra,keen_stats,keen_checks=keen.collect(config,today,os.getenv('KEENABLE_MODE','disabled'),canonical)
 checks.extend(keen_checks)
 for c in extra:
  u=c['url']
  if u not in cand:cand[u]={**c,'sources':set()}
  cand[u]['sources'].add('keenable')
  if len(c['context'])>len(cand[u]['context']):cand[u]['context']=c['context']
  if c.get('keenable_content'):cand[u]['keenable_content']=c['keenable_content']
 if not any(c['count'] for c in checks):
  write_json(output/'health.json',{'date':str(today),'status':'no_usable_results','checks':checks});raise SystemExit('No usable results; previous catalogue preserved')
 ranked=sorted(cand.values(),key=lambda c:(0 if c['sources']&{'hacklist','codenrock','telegram'} else 1, -int((c['published'] or '2000-01-01').replace('-','')[:8]) if (c['published'] or '').replace('-','').isdigit() else 0,c['url']))
 with cf.ThreadPoolExecutor(max_workers=6) as pool:items=list(pool.map(lambda c:detail(c,today),ranked[:limit]))
 # Already-fetched Keenable pages do not require a second network read.
 fetched=[c for c in ranked[limit:] if c.get('keenable_content')]
 items.extend(detail(c,today) for c in fetched)
 usable=[i for i in items if not i['detail_error'] or i['evidence_excerpt']]
 if not usable:
  write_json(output/'health.json',{'date':str(today),'status':'no_usable_details','checks':checks});raise SystemExit('No usable details; previous catalogue preserved')
 # Limit additional requests; a fetched registration page is evidence, not proof of eligibility.
 shortlist=sorted((x for x in usable if x['state']=='review' and x['registration_links']),key=lambda x:(x['priority']!='high',x['deadline'] or '9999'))[:25]
 with cf.ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(check_registration,shortlist))
 history=output/'history.json';old=json.loads(history.read_text()) if history.exists() else {}
 state,changes=merge(old,usable,today);review=sorted((x for x in state.values() if x['state']=='review'),key=lambda x:(-x.get('roi_score',0),x['deadline'] or '9999',x['title']))
 status='partial' if any(x['error'] for x in checks) or any(x['detail_error'] for x in items) or len(cand)>len(items) or keen_stats['status']!='checked' or not sum(x['count'] for x in checks if x['kind']=='google_news') else 'configured_sources_checked'
 report={'date':str(today),'status':status,'checks':checks,'keenable':keen_stats,'discovered':len(cand),'detail_attempted':len(items),'detail_errors':sum(bool(i['detail_error']) for i in items),'registration_pages_checked':sum(len(x.get('registration_checks',[])) for x in shortlist),'review_count':len(review),'changes':[x for x in changes if x['state']=='review'],'review':review}
 write_json(history,state);write_json(output/'catalog.json',report);write_json(output/'health.json',{k:v for k,v in report.items() if k not in ('review','changes')});print(json.dumps({k:v for k,v in report.items() if k not in ('review','changes','checks')},ensure_ascii=False));return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,default=ROOT/'docs');p.add_argument('--limit',type=int,default=180);a=p.parse_args();run(json.loads((ROOT/'sources.json').read_text()),a.output,dt.datetime.now(MOSCOW).date(),a.limit)
