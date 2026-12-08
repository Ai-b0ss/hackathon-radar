"""Optional notification. Secrets remain in the runner environment, not public output."""
import json, os
from pathlib import Path
import requests

def main():
 token=os.getenv('TELEGRAM_BOT_TOKEN');chat=os.getenv('TELEGRAM_CHAT_ID')
 if not token or not chat:print('Telegram not configured');return
 r=json.loads(Path('docs/catalog.json').read_text());changes=r['changes']
 if not changes:return
 lines=['Hackathon Radar — '+r['date'], 'Новые/изменённые кандидаты (условия требуют проверки):']
 for e in sorted(changes,key=lambda x:x['priority']!='high')[:12]:
  lines += ['',e['title'][:160], 'Дедлайн: '+(e['deadline'] or 'не подтверждён'), e['url'][:220]]
 msg='\n'.join(lines)[:3900]
 try:
  res=requests.post('https://api.telegram.org/bot'+token+'/sendMessage',json={'chat_id':chat,'text':msg,'link_preview_options':{'is_disabled':True}},timeout=15)
  if not res.ok or not res.json().get('ok'):raise RuntimeError('Telegram delivery failed')
 except Exception:raise SystemExit('Telegram delivery failed (details suppressed to protect credentials)')
 print('Telegram delivered')
if __name__=='__main__':main()
