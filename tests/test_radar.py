import datetime as dt
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import radar as r
TODAY=dt.date(2026,12,8)
class RadarTest(unittest.TestCase):
 def test_urls(self):
  self.assertEqual(r.canonical('https://example.com/a?utm_source=x&amp;id=4#x'),'https://example.com/a?id=4')
 def test_http_response(self):
  import requests
  from unittest.mock import MagicMock
  response=requests.Response();response.status_code=200;response.headers['Content-Type']='text/html';response._content=b'<html>OK</html>';response._content_consumed=True
  session=MagicMock();session.__enter__.return_value=session
  session.get.return_value.__enter__.return_value=response
  with patch('radar.requests.Session',return_value=session),patch('radar.validate'):
   self.assertEqual(r.fetch('https://example.com/'),('https://example.com/',b'<html>OK</html>'))
 def test_private(self):
  with self.assertRaises(ValueError):r.validate('http://127.0.0.1/a')
  with self.assertRaises(ValueError):r.validate('file:///etc/passwd')
 def test_dates(self):
  self.assertEqual(r.classify('Регистрация: до 7 декабря 2026 г. Мероприятие: 9 декабря 2026 г.',None,TODAY),('closed','2026-12-07'))
  self.assertEqual(r.classify('Регистрация: до 8 декабря 2026 г. Мероприятие: 9 декабря 2026 г.',None,TODAY),('review','2026-12-08'))
  self.assertEqual(r.classify('Регистрация открыта до 12 января 2027 г.',None,TODAY),('review','2027-01-12'))
  self.assertEqual(r.classify('Регистрация закрыта',None,TODAY)[0],'closed')
  self.assertEqual(r.classify('Для школьников',None,TODAY)[0],'restricted')
  self.assertEqual(r.classify('Хакатон',TODAY-dt.timedelta(days=60),TODAY)[0],'old')
 def test_hacklist(self):
  a=r.parse_listing('hacklist','https://hacklist.ru/',b'<a href="/itevents/hack/">Hackathon Alpha</a><a href="/events/calendar/">Calendar</a>');self.assertEqual(len(a),1)
 def test_codenrock(self):
  a=r.parse_listing('codenrock','https://codenrock.com/','<a href="/contests/test">Хакатон. Регистрация до 10 декабря 2026 г.</a>'.encode());self.assertIn('Регистрация',a[0]['context'])
 def test_telegram(self):
  raw='<div class="tgme_widget_message" data-post="hackathons/123"><div class="tgme_widget_message_text">Хакатон AI. Регистрация до 10 декабря 2026</div><time datetime="2026-12-07T09:00:00Z"></time></div>'
  a=r.parse_listing('telegram','https://t.me/s/hackathons',raw.encode());self.assertEqual(a[0]['published'],'2026-12-07');self.assertEqual(a[0]['url'],'https://t.me/hackathons/123')
 def test_rss(self):
  raw=b'<rss><channel><item><title>Hackathon</title><link>https://example.com/a</link><pubDate>Mon, 07 Dec 2026 00:00:00 GMT</pubDate></item></channel></rss>'
  self.assertEqual(r.parse_rss(raw)[0]['published'],'2026-12-07')
 def test_merge(self):
  i={'url':'https://example.com/a','fingerprint':'x','deadline':'2026-12-10','state':'review','detail_error':None};state,c=r.merge({},[i],TODAY);self.assertEqual(len(c),1)
  state,c=r.merge(state,[i],TODAY);self.assertEqual(len(c),0)
  state,c=r.merge(state,[{**i,'fingerprint':'y','detail_error':'network'}],TODAY);self.assertEqual(state[i['url']]['fingerprint'],'x')
  state,c=r.merge(state,[],TODAY+dt.timedelta(days=3));self.assertEqual(state[i['url']]['state'],'closed')
 def test_tasks(self):
  t=r.tasks({'direct':[],'domains':['misis.ru']},TODAY);self.assertTrue(any('2027-01' in x[1] for x in t));self.assertTrue(any('misis.ru' in x[1] for x in t))
 def test_failure_keeps_history(self):
  with TemporaryDirectory() as d:
   p=Path(d);(p/'history.json').write_text('{"old":1}')
   with patch('radar.discover',return_value=({'kind':'test','url':'https://example.com','count':0,'error':'offline'},[])):
    with self.assertRaises(SystemExit):r.run({'direct':[],'domains':[]},p,TODAY)
   self.assertEqual(json.loads((p/'history.json').read_text()),{'old':1});self.assertEqual(json.loads((p/'health.json').read_text())['status'],'no_usable_results')
 def test_integration_mock(self):
  with TemporaryDirectory() as d:
   p=Path(d);candidate=r.entry('https://example.com/hack','Хакатон', 'Регистрация до 12 декабря 2026 г.');check={'kind':'hacklist','url':'https://example.com','count':1,'error':None}
   with patch('radar.discover',return_value=(check,[candidate])),patch('radar.fetch',return_value=('https://example.com/hack','<main><h1>Хакатон</h1><p>Регистрация до 12 декабря 2026 г.</p></main>'.encode())):
    report=r.run({'direct':[],'domains':[]},p,TODAY);self.assertEqual(report['review_count'],1);self.assertEqual(len(report['changes']),1)
    report=r.run({'direct':[],'domains':[]},p,TODAY);self.assertEqual(len(report['changes']),0)
 def test_freshness_and_noise_filters(self):
  self.assertEqual(r.classify('Приём заявок на хакатон продлён до 15 ноября.',dt.date(2026,11,5),TODAY),('closed','2026-11-15'))
  self.assertEqual(r.classify('Регистрация до 04.12 — Хакатон MCP',dt.date(2026,11,21),TODAY),('closed','2026-12-04'))
  self.assertEqual(r.classify('Регистрация открыта до 15 января',dt.date(2026,12,8),TODAY),('review','2027-01-15'))
  self.assertEqual(r.classify('Хакатон пройдёт 5-6 декабря онлайн',dt.date(2026,11,13),TODAY)[0],'closed')
  self.assertEqual(r.classify('Data Fusion Contest 2024',None,TODAY,'Data Fusion Contest 2024','https://t1.ru/contest-2024')[0],'old')
  self.assertEqual(r.classify('Календарь хакатонов 29 мая — 12 июня 2026 года',None,TODAY,'Календарь хакатонов 29 мая — 12 июня 2026 года','https://codenrock.com/blog/x')[0],'old')
  self.assertEqual(r.classify('Названы победители регионального хакатона',dt.date(2026,12,7),TODAY)[0],'closed')
  self.assertEqual(r.classify('ГК Softline выбирает финалистов хакатона',dt.date(2026,12,5),TODAY)[0],'closed')
  self.assertEqual(r.classify('Хакатон AI',dt.date(2026,12,5),TODAY,'IT Events','https://t.me/s/iteventsru?after=2360')[0],'not_competition')
  self.assertEqual(r.classify('Хакатон AI',dt.date(2026,12,5),TODAY,'Пост','https://t.me/s/iteventsru/2360')[0],'review')
 def test_merge_reclassifies_cached_noise(self):
  old={'https://t.me/s/chan?before=10':{'url':'https://t.me/s/chan?before=10','title':'Chan','published':'2026-11-01','deadline':None,'state':'review','evidence_excerpt':'Хакатон до 15 ноября','fingerprint':'a','detail_error':None,'first_seen':'2026-12-08','last_seen':'2026-12-08'}}
  state,_=r.merge(old,[],TODAY)
  self.assertNotEqual(state['https://t.me/s/chan?before=10']['state'],'review')
 def test_spring_dates_not_bumped_to_next_year(self):
  self.assertEqual(r.classify('Регистрация открыта до 10 апреля',None,TODAY,'МТС True Tech Hack 2026','https://tech.mts.ru/events/1'),('closed','2026-04-10'))
  self.assertEqual(r.classify('Приём заявок до 5 марта',None,TODAY,'IT Purple Hack','https://kf.bmstu.ru/events/1'),('closed','2026-03-05'))
  self.assertEqual(r.classify('Регистрация до 28 июля',None,TODAY,'A!Hack Summer','https://cs.msu.ru/news/1'),('closed','2026-07-28'))
  self.assertEqual(r.classify('Регистрация открыта до 15 февраля',dt.date(2026,12,5),TODAY,'Зимний хакатон','https://example.com/1'),('review','2027-02-15'))
  self.assertEqual(r.classify('Регистрация открыта до 15 февраля',None,TODAY,'Старый хакатон','https://example.com/1'),('closed','2026-02-15'))
  self.assertEqual(r.classify('Хакатон пройдет с 15 ноября по 15 декабря 2025 года. Регистрация до 19 декабря',None,TODAY,'ДвижОК','http://dvizhok.ssau.ru/h'),('closed','2025-12-19'))
  self.assertEqual(r.classify('Регистрация открыта до 15 февраля',None,TODAY,'Зимний хакатон 2026','https://example.com/2'),('closed','2026-02-15'))
if __name__=='__main__':unittest.main()
