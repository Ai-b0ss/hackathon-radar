# Hackathon Radar (v2 / v3)

Независимый открытый каталог IT/AI-хакатонов, дататонов, CTF и кейс-чемпионатов (РФ + международные) с математическим ROI-ранжированием, межисточниковой дедупликацией и ежедневным обновлением через GitHub Actions (`09:17 МСК` / `06:17 UTC`).

## Архитектура v2 / v3

1. **Конкурентный Go-фетчер (`go/cmd/radar-fetcher` + `go_bridge.py`):**
   - Встроенный RU-CA bundle (НУЦ Минцифры + GlobalSign intermediates), SSRF-защита (с поддержкой `RADAR_ALLOW_TUN_FAKEIP=1` для локальных TUN-прокси), per-host rate limiter, пагинация Telegram (`max_pages`) и прозрачный Python-фолбэк.
   - Прямые структурированные коннекторы (`sources.json`, `source_parsers.py`): Codenrock API + `/stats`, Leader-ID v4, ODS.ai `__NEXT_DATA__`, ICT.Moscow, Devpost API, Kaggle RPC, CTFtime API, Zindi API, All Cups API, Hacklist Sitemap, MLH Microdata, 51+ seed-каналов Telegram + Snowball auto-discovery (`telegram_discovery.py`), VK keyless SSR и OR-батчи Google News RSS.
   - `hackathons.lotva.ru` (`lotva_api`): коннектор OpenAPI готов, источник отключён (`enabled: false`), пока апстрим отдаёт `HTTP 500` / `SSL EOF`.
2. **Anti-WAF FetchCascade и верификация регистрации (`providers/`, `registration_verifier.py`):**
   - Каскад: Direct Go HTTP/2 → HTTP/1.1 retry → `curl_cffi` Tier 1.5 (`providers/waf_fetch.py`) → `r.jina.ai` → `markdown.new` → опциональные `$0` API.
   - Строгий fail-closed на CAPTCHA/anti-bot (`captcha_blocked`, без обхода) и структурная проверка до 25 страниц регистрации за прогон.
3. **5-стадийный NLP-экстрактор (`extractor/`):**
   - Двуязычное (RU/EN) извлечение дедлайнов, дат, призовых фондов с различением `cash` / `in_kind_gadgets` / `cloud_or_edu_grant` / `trading_credit`, стека и организаторов.
4. **Граф дедупликации `EventCluster v2` (`dedup.py` + `url_canon.py`):**
   - Канонизация URL, разворачивание редиректов, 5 жёстких вето (год/издание, дедлайн >60д, приз, same-host boilerplate, раздельные ID на одной платформе), мульти-источниковый расчёт достоверности и анти-зомби реконсиляция.
5. **Математическая модель ранжирования `HGB-LCB v2.0` (`scoring.py`):**
   - Некомпенсаторный гейт валидности `v_gate = p_event * p_active * p_fit` (отсев новостей, подборок, прогнозов, B2B-страниц, архивов, школьных/узких цензов).
   - Учёт конкуренции (гибрид Tullock + Plackett-Luce + live API счётчики), CRRA/Sharpe дисконтирование, логнормальные квантили (`ci_low <= rank_score <= median <= ucb <= ci_high`) и пометка выплат в РФ (`ru_payout_eligible`).
6. **Локальный LLM-судья и MTProto (`llm_judge.py`, `run_local_llm_radar.py`, `tg_mtproto_radar.py`):**
   - Опциональная локальная курация через `GeminiTaskGateway` (`GEMINI_GATEWAY_URL`, `$0`, кэш в `docs/llm_cache.json`, детерминированный offline-replay в CI).
   - Доменно-агностичная политика отбора: допускаются любые реальные хакатоны/кейс-чемпионаты/CTF (AI, бизнес, логистика, робототехника и т.д.), где можно использовать ИИ; исключаются прокторинговые no-AI контесты (ФСП, CodeRun), не-события, прошедшие/закрытые и жёсткие цензы допуска.
   - Опциональный локальный MTProto-поиск через `TelegramBridge` (`TG_RADAR_BRIDGE_URL` с автоматическим read-only фолбэком на `TG_PRIMARY_BRIDGE_URL`, graceful no-op при офлайне).
7. **Дашборд и дайджест (`docs/index.html`, `notify.py`):**
   - Автономный SPA без внешних CDN и `innerHTML`, строгий CSP, интерактивный SVG-квадрант, экспорт `.ics`, фильтры выплат в РФ и кэш-призов, адаптив под мобильные экраны (`390×844`).
   - Ежедневный дайджест `docs/digest.md` и умные алерты (`notify.py`).

## Бенчмарк `benchmarks/r10` и гейты качества

- Эталонный датасет `benchmarks/r10/` (`N = 50`, `ground_truth.json`, замороженная `baseline_history.json`) с **13 автоматическими QA-гейтами** (Precision, Recall, F1, FPR, Noise, Duplicates, Deadline Exact/Near/F1, Phantom Years = 0, Prize Recall, Precision@5, NDCG@10).
- Автоматический регрессионный тест: `tests/test_r10_benchmark.py`.
- Комплексная живая проверка (zero-mock): `verify_live.py`.

## Локальная разработка и проверка

```powershell
# Python тесты (включая 13/13 R10 benchmark gate)
.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q
.venv\Scripts\python.exe -m unittest discover -s tests

# Go тесты и сборка бинарника
cd go
go vet ./...
go test -count=1 ./...
$env:CGO_ENABLED="0"; go build -buildvcs=false -trimpath -ldflags="-s -w" -o bin/radar-fetcher.exe ./cmd/radar-fetcher
cd ..

# Живой $0 прогон (без расхода Keenable и без браузера)
$env:RADAR_ALLOW_TUN_FAKEIP="1"; $env:KEENABLE_MODE="disabled"; $env:ENABLE_BROWSER_WAF_FALLBACK="0"
.venv\Scripts\python.exe radar.py --profile ru-local --allow-tun-fakeip --output docs
.venv\Scripts\python.exe notify.py --dry-run --digest docs/digest.md

# Полный zero-mock live gate
.venv\Scripts\python.exe verify_live.py
```

Локальный предпросмотр дашборда: `python -m http.server 8000 --directory docs` → `http://localhost:8000`.

## Keenable: бесплатная квота и защита резерва

- Ежедневный GitHub Actions workflow (`schedule`) проверяет read-only `/v1/billing` и `/v1/usage` перед любым запросом.
- Неприкосновенный резерв **20 000 кредитов** зарезервирован за другими проектами; лимит Hackathon Radar — до 80 000 бесплатных кредитов/период.
- На `push` и локальных прогонах по умолчанию используется `KEENABLE_MODE=disabled` (`$0`).
