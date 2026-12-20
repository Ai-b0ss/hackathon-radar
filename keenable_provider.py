"""Keenable discovery with an organization-wide free-credit budget.

Never buy credits, use payment endpoints, or print API credentials. Fail closed
on billing/usage ambiguity. All credit accounting uses integer upper bounds.
"""
import calendar
import concurrent.futures as cf
import datetime as dt
import math
import os
import re
import threading
import time
from decimal import Decimal
from urllib.parse import urlsplit
import requests

BASE = "https://api.keenable.ai/v1"
TARGET = 80_000
FREE = 100_000
RESERVE = FREE - TARGET
RESET_DAY = 29
DAILY_MAX = 4000
FETCH_BATCH_SIZE = 5
UNIT = Decimal("0.004")
TOPIC = re.compile(
    r"хакатон|hackathon|вайбатон|vibe[- ]?a?thon|"
    r"вайб[- ]?кодинг.{0,25}(?:хакатон|конкурс|баттл|челлендж)|"
    r"vibe[- ]?coding.{0,25}(?:hack|contest|challenge)|"
    r"(?:промт|промпт|ии)[- ]?хакатон|ai[- ]?hack(?:athon)?|"
    r"геймтон|геймджем|game\s*jam|ml\s*cup|дататон|datathon|"
    r"кейс[- ]чемпионат|хак[- ]контест|киберчемпионат|кибербитв|лига\s+цтф|"
    r"(?:^|[^a-zа-яё0-9_])ctf(?:$|[^a-zа-яё0-9_])|kaggle|каггл|"
    r"соревновани.{0,30}(?:программирован|машинн|разработ|ml|ai|ии)|(?:ai|ии)[- ]челлендж",
    re.I,
)
SIGNAL = re.compile(
    r"регистрац|при[её]м заяв|заявк|участв|дедлайн|призов|приз|грант|₽|рубл|"
    r"участник|команд|финал|студент|кейс|прототип|register|deadline|prize|apply|submit|upcoming",
    re.I,
)
PAST = re.compile(
    r"подвели итоги|итоги хакатона|наградили победителей|хакатон (?:уже )?завершил(?:ся| работу)|"
    r"завершился хакатон|победители хакатона|названы победители|определены победители|"
    r"стали победителями|выиграли хакатон|состоялось награждение|финишировал хакатон|"
    r"прош[её]л .{0,35}хакатон|состоялся .{0,35}хакатон|хакатон прош[её]л|хакатон состоялся|"
    r"получили .{0,25}(?:млн|тыс|рубл|₽).{0,35}(?:за разработ|на хакатон)|"
    r"выбирает финалистов|отобрали финалистов|определены финалисты|"
    r"вебинар для организаторов",
    re.I,
)
JUNK_PATH = re.compile(
    r"/media/foto-video/|/events/tags/|/marketplace/|/applicants/notifications|"
    r"/(?:novosti|news)/?$|otchet.*\.pdf|programma_razvitiya.*\.pdf",
    re.I,
)
TG_MIRRORS = ("xn--r1a.website", "tgstat.ru", "telemetr.me")
JUNK_HOSTS = ("consent.google.com", "consent.youtube.com")

def junk_url(url):
    try:
        p = urlsplit(url)
    except (ValueError, TypeError):
        return True
    host = (p.hostname or "").lower()
    path = p.path or ""
    if host in TG_MIRRORS or host in JUNK_HOSTS:
        return True
    if host == "t.me" and (path.startswith("/s/") and not re.fullmatch(r"/s/[^/]+/\d+/?", path)):
        return True
    if JUNK_PATH.search(path):
        return True
    return False

def stale_year(text_or_url, today):
    years = [int(y) for y in re.findall(r"(?<!\d)(20(?:1\d|2\d|3\d))(?!\d)", text_or_url or "")]
    return bool(years) and max(years) < today.year

def has_future_year(text, today):
    years = [int(y) for y in re.findall(r"(?<!\d)(20(?:2\d|3\d))(?!\d)", text or "")]
    return any(y > today.year for y in years)

def target_years(today):
    return (today.year, today.year + 1) if today.month >= 10 else (today.year,)

OPEN_WEB_TEMPLATES = (
    "хакатон {y} регистрация",
    "ИИ хакатон {y}",
    "вайбатон OR вайбкодинг хакатон {y}",
    "онлайн хакатон {y} призовой фонд",
    "студенческий хакатон {y} регистрация",
    "AI hackathon {y} online prize",
    "vibecoding hackathon {y}",
    "дататон OR геймтон OR CTF {y} регистрация",
    "ML соревнование OR AI challenge {y} призы",
)
QUERIES = (
    "студенческий IT-хакатон открыта регистрация",
    "хакатон по искусственному интеллекту призовой фонд",
    "хакатон машинное обучение соревнование",
    "хакатон AI agents LLM RAG",
    "хакатон программирование денежные призы",
    "хакатон индустриальный партнёр кейсы",
    "хакатон цифровые технологии студенты",
    "хакатон онлайн регистрация команды",
    "хакатон очный финал призовой фонд",
    "хакатон кейс-чемпионат разработка",
    "хакатон инженерный IT разработка",
    "хакатон аналитика данных data science",
    "хакатон компьютерное зрение",
    "хакатон бизнес автоматизация",
    "хакатон ТОП-ИТ ТОП-ДС ТОП-ИИ",
    "хакатон приём заявок дедлайн",
    "хакатон организатор положение правила",
    "hackathon Russia students registration AI",
)
REGIONS = ("Москва", "Санкт-Петербург", "Татарстан", "Новосибирск", "Томск", "Екатеринбург", "Нижний Новгород", "Самара", "Пермь", "Владивосток", "Красноярск", "Уфа", "Ростов-на-Дону", "Воронеж", "Тюмень", "Челябинск", "Иркутск")
def period(today):
    def anchor(y,m):
        return dt.date(y,m,min(RESET_DAY,calendar.monthrange(y,m)[1]))
    a=anchor(today.year,today.month)
    if today<a:
        p=today.replace(day=1)-dt.timedelta(days=1)
        return anchor(p.year,p.month),a
    n=(today.replace(day=1)+dt.timedelta(days=32)).replace(day=1)
    return a,anchor(n.year,n.month)

def money(obj):
    if obj["currency"].lower()!="usd":
        raise ValueError("unexpected_currency")
    value=Decimal(str(obj["amount_decimal"]))
    if not value.is_finite() or value<0:
        raise ValueError("invalid_money")
    return value

def plan(billing,usage,today,mode="daily"):
    """Reserve 20% for other callers, allocating the remaining 80% over the cycle."""
    start,end=period(today)
    if usage.get("from")!=str(start) or usage.get("to")!=str(today):
        raise ValueError("unexpected_usage_window")
    prices={p["sku"]:money(p["unit_price"]) for p in billing["prices"]}
    if any(prices.get(k)!=UNIT for k in ("search.pro","fetch","fetch.live")) or prices.get("search.extra_result")!=0:
        raise ValueError("unexpected_prices")
    balance=money(billing["account"]["balance"]["available"])/UNIT
    spent=Decimal(0);today_spent=Decimal(0)
    for key in usage["keys"]:
        total=Decimal(str(key["credits_total"]))
        if not total.is_finite() or total<0:raise ValueError("invalid_usage")
        spent+=total
        for row in key["daily"]:
            if row["date"]==str(today):
                today_spent+=sum(Decimal(str(x)) for x in row["credits"].values())
    if not today_spent.is_finite() or not 0<=today_spent<=spent:
        raise ValueError("invalid_daily_usage")
    # Billing reports combined free + prepaid. Reject inconsistent balances
    # rather than mistaking a top-up for additional free allowance.
    if abs(balance+spent-FREE)>100:
        raise ValueError("billing_usage_mismatch")
    days=max(1,(end-today).days)
    daily=math.ceil(max(Decimal(0),TARGET-spent+today_spent)/days)
    env_cap=DAILY_MAX
    raw_cap=os.environ.get("KEENABLE_DAILY_MAX","").strip()
    if raw_cap:
        try:
            env_cap=max(0,min(DAILY_MAX,int(raw_cap)))
        except ValueError:
            env_cap=DAILY_MAX
    permitted=max(0,min(env_cap,daily-math.ceil(today_spent),
                        TARGET-math.ceil(spent),math.floor(balance)-RESERVE-100))
    if mode=="smoke":
        permitted=min(permitted,12)
    return {"period_start":str(start),"period_end":str(end),"days_left":days,
            "target":TARGET,"reserve":RESERVE,"account_used_estimate":math.ceil(spent),
            "available_estimate":math.floor(balance),"daily_budget":permitted}

def public_url(url):
    try:
        p=urlsplit(url)
        return (p.scheme in ("https","http") and p.hostname and not p.username and
                not p.password and p.port in (None,80,443) and "." in p.hostname and
                not p.hostname.endswith((".local",".internal",".localhost")) and
                not re.fullmatch(r"[0-9.]+",p.hostname))
    except (ValueError,TypeError):
        return False

def jobs(config,today):
    """Distinct searches prioritizing open-web discovery across current/upcoming seasons."""
    recent=str(today-dt.timedelta(days=35))
    years=target_years(today)
    primary_year=years[-1]
    # 1. Undated high-recall open-web queries first: catches standalone & evergreen
    #    event landings (which often lack publication dates or reuse older domains).
    open_web=[{"query":tpl.format(y=y)} for y in reversed(years) for tpl in OPEN_WEB_TEMPLATES]
    # 2. Broad topical & regional queries, alternating undated and recent so neither
    #    fresh posts nor evergreen landings are starved.
    broad=[]
    for i,q in enumerate(QUERIES):
        for y in reversed(years):
            job={"query":f"{q} Россия {y}"}
            if i%2==0 and y==today.year:
                job["published_after"]=recent
            broad.append(job)
    for i,r in enumerate(REGIONS):
        for j,q in enumerate(QUERIES[:4]):
            job={"query":f"{q} {r} {primary_year}"}
            if (i+j)%2==0:
                job["published_after"]=recent
            broad.append(job)
    broad += [{"query":q,"site":site,"published_after":recent}
              for site in ("t.me","vk.com","hacklist.ru","codenrock.com","leader-id.ru","timepad.ru")
              for q in QUERIES[:8]]
    # 3. Known organizer domains (capped to top 8 queries so open-web & /fetch get budget).
    specific=[dict({"query":q,"site":d},**({"published_after":recent} if i%2==0 else {}))
              for i,q in enumerate(QUERIES[:8]) for d in config["domains"]]
    return open_web+broad+specific

class Client:
    def __init__(self,key,budget):
        self.key=key;self.budget=budget;self.attempted=0;self.successful=0
        self.credits=0;self.errors={};self.stopped=None
        self.lock=threading.Lock();self.next_at=0;self.pause_until=0
        self.deadline=time.monotonic()+840
    def error(self,kind,stop=False):
        with self.lock:
            self.errors[kind]=self.errors.get(kind,0)+1
            if stop:self.stopped=kind
    def request(self,endpoint,payload,units):
        # Count attempted units even if a timeout leaves their billing unknown.
        with self.lock:
            if self.stopped or time.monotonic()>=self.deadline or self.attempted+units>self.budget:
                return None
            self.attempted+=units
            delay=max(0,self.next_at-time.monotonic(),self.pause_until-time.monotonic())
            if delay:time.sleep(delay)
            self.next_at=time.monotonic()+0.25
        try:
            read_timeout=45 if endpoint=="/fetch" else 25
            with requests.Session() as session:
                session.trust_env=False
                r=session.post(BASE+endpoint,json=payload,headers={"X-API-Key":self.key},
                               timeout=(5,read_timeout),allow_redirects=False)
            if r.status_code!=200:
                status=r.status_code
                self.error("HTTP_"+str(status),status in (400,401,402,403))
                if status==429:
                    try:delay=max(1,min(30,float(r.headers.get("Retry-After","5"))))
                    except ValueError:delay=5
                    with self.lock:self.pause_until=max(self.pause_until,time.monotonic()+delay)
                return None
            obj=r.json()
            if not isinstance(obj.get("results"),list):
                self.error("invalid_results",True);return None
            billed=[obj.get("usage")] if endpoint=="/search" else [p.get("usage") for p in obj["results"] if p.get("content") or p.get("usage")]
            for u in billed:
                if not isinstance(u,dict) or u.get("paid") is not False or Decimal(str(u.get("credits",-1)))!=1:
                    self.error("unverified_free_usage",True);return None
                with self.lock:self.credits+=1
                remaining=u.get("credits_remaining")
                if not isinstance(remaining,(int,float)):
                    self.error("missing_balance",True);return None
                if remaining<=RESERVE+100:
                    self.error("reserve_reached",True);return None
            with self.lock:self.successful+=len(billed)
            return obj["results"]
        except (requests.RequestException,ValueError,TypeError,KeyError,ArithmeticError):
            self.error("network_or_schema_error");return None
    def search(self,job):
        return self.request("/search",{"mode":"pro","max_results":20,"snippet_max_length":600,**job},1) or []
    def fetch(self,urls):
        return self.request("/fetch",{"urls":urls,"content":{"max_chars":12000},
                                     "retrieval":{"max_age_hours":24}},len(urls)) or []
    def report(self):
        return {"attempted_units":self.attempted,"confirmed_free_credits":self.credits,
                "successful_units":self.successful,"errors":self.errors,"stop_reason":self.stopped}

def read_free_api(key,path,params=None):
    with requests.Session() as s:
        s.trust_env=False
        r=s.get(BASE+path,params=params,headers={"X-API-Key":key},
                timeout=(5,20),allow_redirects=False)
        if r.status_code!=200:raise ValueError("account_api_http_"+str(r.status_code))
        return r.json()

def collect(config,today,mode,canonical,*,client_sink=None):
    key=os.environ.get("KEENABLE_API_KEY","").strip()
    if not key or mode not in ("daily","smoke"):
        stats={"status":"disabled","reason":"key_missing_or_mode_disabled"}
        if isinstance(client_sink,dict):
            client_sink.update({"client":None,"budget":{},"stats":stats,"mode":mode})
        return [],stats,[]
    # Quota accounting follows UTC, not the catalogue's Moscow date.
    utc_today=dt.datetime.now(dt.timezone.utc).date()
    start,_=period(utc_today)
    try:
        billing=read_free_api(key,"/billing")
        usage=read_free_api(key,"/usage",{"from":str(start),"to":str(utc_today)})
        budget=plan(billing,usage,utc_today,mode)
    except Exception as e:
        stats={"status":"blocked","reason":"billing_or_usage_unverified","error_type":type(e).__name__}
        if isinstance(client_sink,dict):
            client_sink.update({"client":None,"budget":{},"stats":stats,"mode":mode,"utc_today":str(utc_today)})
        return [],stats,[]
    client=Client(key,budget["daily_budget"])
    if not client.budget:
        stats={"status":"budget_exhausted",**budget,**client.report()}
        if isinstance(client_sink,dict):
            client_sink.update({"client":client,"budget":budget,"stats":stats,"mode":mode,"utc_today":str(utc_today)})
        return [],stats,[]
    # Leave about half of the budget for unique source pages.
    searches=jobs(config,today)[:max(1,client.budget//2)]
    rows={}
    with cf.ThreadPoolExecutor(max_workers=6) as pool:
        for hits in pool.map(client.search,searches):
            for hit in hits:
                url=hit.get("url","")
                if not public_url(url) or junk_url(url):continue
                title=str(hit.get("title") or "")[:220]
                context=" ".join(str(hit.get(k) or "") for k in ("description","snippet"))[:2500]
                if not TOPIC.search(title+" "+context) or not SIGNAL.search(title+" "+context) or PAST.search(title):continue
                if stale_year(title+" "+urlsplit(url).path, today):continue
                pub=str(hit.get("published_at") or "")[:10] or None
                if pub:
                    try:
                        if dt.date.fromisoformat(pub)<today-dt.timedelta(days=40):
                            # Preserve evergreen/multi-season landings that announce a future year.
                            if not has_future_year(title+" "+context, today):
                                continue
                    except ValueError:pub=None
                u=canonical(url)
                old=rows.get(u)
                if old and len(old["context"])>=len(context):continue
                rows[u]={"url":u,"title":title,"context":context,"published":pub}
    def rank(row):
        t=row["title"]+" "+row["context"]
        return (bool(re.search(r"млн|[1-9]\s?\d{5,}\s*(?:₽|руб)|призов",t,re.I)),
                bool(re.search(r"регистрац|при[её]м заяв",t,re.I)),row["published"] or "")
    ordered=sorted(rows.values(),key=rank,reverse=True)
    fetch_count=max(0,client.budget-client.attempted)
    selected=ordered[:fetch_count]
    chunks=[[x["url"] for x in selected[i:i+FETCH_BATCH_SIZE]] for i in range(0,len(selected),FETCH_BATCH_SIZE)]
    with cf.ThreadPoolExecutor(max_workers=4) as pool:
        for pages in pool.map(client.fetch,chunks):
            for page in pages:
                u=page.get("url","")
                if not public_url(u):continue
                c=rows.get(canonical(u))
                if c and isinstance(page.get("content"),str) and page["content"].strip():
                    c["keenable_content"]=page["content"][:12000]
    stats={"status":"partial" if client.errors or client.stopped else "checked",
           **budget,**client.report(),"search_queries_planned":len(searches),
           "unique_candidates":len(rows),"pages_with_content":sum("keenable_content" in x for x in rows.values())}
    if isinstance(client_sink,dict):
        client_sink.update({"client":client,"budget":budget,"stats":stats,"mode":mode,"utc_today":str(utc_today)})
    check={"kind":"keenable","url":BASE+"/search","count":len(rows),
           "error":client.stopped or ("provider_errors" if client.errors else None)}
    return ordered,stats,[check]
