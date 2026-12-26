# Отчёт об аудите и полной интеграции `swarm-v2/*` в `K:\hackathon-radar`

- **Дата выполнения:** `2026-12-26`
- **Репозиторий и ветка:** `K:\hackathon-radar` (`main`)
- **Исходный HEAD до работ:** `6264988` (`chore(ops): ignore ops logs/patches and track local radar ops scripts`)
- **Резервные точки отката (созданы до любых изменений):**
  - ветка `backup/pre-swarm-v2-audit-20261226` → `6264988`
  - аннотированный тег `pre-swarm-v2-audit-20261226` → `6264988`
- **Среда верификации:** Windows (`WIN-2LK6007IEBP`), изолированный `.venv` Python `3.12.10` (`pytest 9.2.0`, `curl_cffi 0.17.1`, `lxml 6.2.1`, `trafilatura 2.4.0`, `dateparser 1.5.1`, `RapidFuzz 4.0.1`), Go `go1.27.4 windows/amd64`, Node.js `v24.22.1`.
- **Инварианты безопасности:** `$0` платных API-списаний (`KEENABLE_MODE=disabled`, `PROVIDER_MODE=disabled`), резерв Keenable `20 000` кредитов не затронут, CAPTCHA/anti-bot челленджи не обходятся (fail-closed `captcha_blocked`), браузерные окна не открывались (`ENABLE_BROWSER_WAF_FALLBACK=0`), `0` секретов в изменённых файлах, ни одна ветка или worktree не удалялись вслепую.

---

## 1. Аудит веток `swarm-v2/*`, worktree и истории `main`

### 1.1. Ключевой вывод по истории Git
Ветки `swarm-v2/*` выглядели «неслитыми» в `git branch --no-merged` **только из-за способа публикации релиза v2**: скрипт `K:\AgentInfra\Hackathon-Radar-Goal-Swarm-v2-20261208\push_v2.py` загрузил дерево коммита `3873ce0` (`swarm-v2/W01-waf-and-reg-modules`) напрямую через GitHub REST API как единый squash-коммит **`e990047`** поверх `834aad4` (`origin/main`), сохранив Windows CRLF в blob-объектах.

Побайтовая проверка деревьев Git (`3873ce0` vs `e990047`) с нормализацией CRLF→LF подтвердила:
- **Всего файлов:** `82` (`1` совпадающий SHA, `81` отличие исключительно в CRLF, **`0` содержательных отличий**).
- **Потерянных файлов из `I01`, `I02`, `I03`, `M01`, `Q01`/`Q02`, `W01` относительно `main`:** `0`.
- Поверх `e990047` ветка `main` прошла **44 дополнительных продакшн-коммита** (`e990047..6264988`, вплоть до `0974bb1` и `6264988`), добавивших Discovery v3 (`MaxPages`, Telegram Snowball `telegram_discovery.py`, MTProto `tg_mtproto_radar.py`, 51 seed-канал), локальный LLM-судья `llm_judge.py` + `run_local_llm_radar.py` + `docs/llm_cache.json`, скидку на гаджеты и cash-only фильтр в UI, доменно-агностичную курацию, гейт международных площадок без выплат в РФ и скрипты `ops/`.

Поэтому слепое слияние `swarm-v2/*` поверх `main` откатило бы 44 более новых коммита; вместо этого был выполнен построчный аудит всех веток, проверка сохранности всех улучшений и доинтеграция реально отсутствовавших в репозитории артефактов + починка багов, обнаруженных в живом контуре `main`.

### 1.2. Сводная карта веток и worktree `swarm-v2/*`

| Ветка / Worktree | Коммит | Что содержала | Статус в `main` |
|---|---|---|---|
| `swarm-v2/I01-go-fetcher-and-sources` | `9bf9c3e` | Go concurrent fetcher (`go/`), встроенный RU-CA + GlobalSign bundle, SSRF guard, per-host rate limiter, R02/R05 парсеры (`source_parsers.py`, `sources.json`), `go_bridge.py`, `source_contracts.py`, `$0` multi-provider роутер (`providers/`) | **Влито в `e990047`**, развито в `bf828e2`, `a272419`; локальный `go/bin/radar-fetcher.exe` пересобран до актуального состояния (`9.54 MB`) |
| `swarm-v2/I02-math-ranking-and-dedup` | `6dbbfcf` | `scoring.py` (`HGB-LCB v2.0`), 5-стадийный `extractor/` (R07), граф дедупликации `dedup.py` (`EventCluster v2`) + `url_canon.py` (R08), `--replay` в `radar.py`, 53 теста | **Влито в `e990047`**, дополнительно усилено в `dd6b5af` (защита от WAF/платформенных/англоязычных ложных склеек и агрегаторов-календарей) |
| `swarm-v2/I03-ui-dashboard-and-notify` | `e6566b1` | Аналитический UI-дашборд `docs/index.html` (zero-CDN, zero-`innerHTML`, CSP, SVG-квадрант, `.ics`), `notify.py` v2, `docs/digest.md`, полиглотный CI `.github/workflows/radar.yml`, `tests/test_notify.py` | **Влито в `e990047`**, дополнительно исправлена коллизия `sig` бездатовых ежегодных изданий (`dd6b5af`) |
| `swarm-v2/M01-integrator` | `ebaf8e5` | Слияние `I01+I02+I03`, выравнивание интерфейсов (`competition_metrics`, `filtered_noise`, `health.json` v2), `tests/test_m01_integration.py` | **Влито в `e990047`** |
| `swarm-v2/Q01-qa-verifier` & `swarm-v2/Q02-goal-refiner` | `ce52a8a` | Закрытие 8 QA-дефектов (`DEF-01..DEF-08`), прохождение `13/13` гейтов R10, `tests/test_q02_regressions.py`, независимый `VERDICT = PASS` | **Влито в `e990047`** |
| `swarm-v2/W01-waf-and-reg-modules` | `3873ce0` | Anti-WAF стек `providers/waf_fetch.py` (`curl_cffi` Tier 1.5 + RU-CA + опциональный headless `browser_waf`), структурный `registration_verifier.py`, `tests/test_waf_and_reg.py` | **Влито в `e990047`** (100% идентично дереву `e990047`), проверено вживую |
| `swarm-v2/R10-ground-truth-benchmark` | `d3db640` + sibling-артефакты | В самом git-коммите изменений не было; эталонные файлы `evaluate_benchmark.py`, `ground_truth.json` (N=50), `baseline_catalog.json` и `baseline_history.json` лежали **вне репозитория** в `K:\AgentInfra\...\R10-ground-truth-benchmark\` | **Интегрировано в `main` (`baef0b5`)** в `benchmarks/r10/` + автоматический 13-гейтовый тест `tests/test_r10_benchmark.py` |
| `swarm-v2/R01..R09, R11` и `swarm/01..10` | `d3db640` | Исследовательские worktree (все на базе `d3db640`, чистые; отчёты `REPORT.md` лежат вне worktree) | Все инженерные выводы реализованы через `I01..W01`; ветки сохранены нетронутыми |
| `backup/local-20261217` | `bc09f64` | Локальный бэкап ветки от 17.12 (эквивалентен `20f3ae8` на `main`, отличия только в старых `docs/{digest,health,history}`) | Сохранён без изменений |

### 1.3. Незакоммиченные файлы на момент старта
В `K:\hackathon-radar` на старте были:
- 5 изменённых файлов в `docs/` (`catalog.json`, `channel_state.json`, `discovered_channels.json`, `health.json`, `history.json`) — результат локального запуска `ops/run_local_llm_radar.vbs` (`2026-12-26 12:15`), у которого упал шаг `--push` из-за отсутствующей авторизации `gh auth token` (зафиксировано в `ops/local_llm_radar.log`), причём `docs/digest.md` остался устаревшим от `2026-12-24`.
- Неотслеживаемый лог запуска сессии `neon_xhigh_integration.log` (не удалялся; добавлено правило `*.log` в `.gitignore`).

---

## 2. Что интегрировано и какие баги/регрессии исправлены

### 2.1. Интеграция `R10-ground-truth-benchmark` (`baef0b5`)
Перенесены с проверкой контрольных сумм (`SHA-256[:16]`):
- `benchmarks/r10/evaluate_benchmark.py` (`6cbfa240b158148c`, 26 969 байт)
- `benchmarks/r10/ground_truth.json` (`f67386c03ecd8f4c`, 70 761 байт)
- `benchmarks/r10/baseline_catalog.json` (`86c891608d796755`, 500 724 байт)
- `benchmarks/r10/baseline_history.json` (`7a372357e3cc1cf2`, 1 317 187 байт)
- Новый автоматический регрессионный тест `tests/test_r10_benchmark.py`: прогоняет `radar.replay_history()` на замороженной базе `baseline_history.json` (`--today 2026-12-08`, `$0`, без сети) и проверяет прохождение всех **13 из 13 QA-гейтов R10** при каждом запуске `pytest` / `unittest` / GitHub Actions CI.

### 2.2. Пересборка локального Go-фетчера (`go/bin/radar-fetcher.exe`)
Локальный бинарник `go/bin/radar-fetcher.exe` был устаревшим от `2026-12-17 14:55` (до коммитов `bf828e2` с Discovery v3 `MaxPages` pagination и Telegram Snowball parsing и `a272419` с тримом `RADAR_ALLOW_TUN_FAKEIP`). Пересобран статически (`CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w'`) — **`9.54 MB`**, `go1.27.4 windows/amd64`.

### 2.3. Шесть реальных багов/регрессий, найденных и исправленных в `main` (`dd6b5af`)

1. **Нарушение монотонности квантилей HGB-LCB в `llm_judge.py` (P1, 7 сломанных карточек в живом каталоге):**
   - *Причина:* `_apply_honest_no_prior_economics()` ограничивал `rank_score` (`26.0`/`20.0`/`16.0` для верифицированных событий без приза и `19.0` для бездатовых `unknown`), но оставлял `score_ci_low`, `score_median`, `score_ucb`, `score_ci_high` и `roi_breakdown["quantiles"]` на старых значениях (например, `rank_score = 26.0` при `score_ci_low = 56.66`, `score_ci_high = 91.16`), ломая Теорему 2 модели `HGB-LCB v2.0` и шкалу 90% ДИ в `docs/index.html`.
   - *Исправление:* добавлен хелпер `_cap_score_with_quantiles(item, cap)`, пропорционально масштабирующий все 5 квантилей с гарантией `0 <= score_ci_low <= rank_score <= score_median <= score_ucb <= score_ci_high <= 100` и синхронизирующий `roi_breakdown["quantiles"]` и `roi_breakdown["tier"]`. Добавлен тест в `tests/test_llm_judge.py`.
2. **Ложное склеивание 6 несвязанных событий в кластер `"Just a moment..."` (P0, найдено в живом прогоне):**
   - *Причина:* при получении Cloudflare Managed Challenge (`"Just a moment..."` / `"Performing security verification. This website uses a security service to protect against malicious bots"`) через `jina_anon` заголовок не отбрасывался `providers/quality.py` (если длина > 1500 или новая фраза) и `_pick_better_title()` в `radar.py`, а в `dedup.py` две карточки с одинаковым мусорным заголовком давали `s_title = 1.0`.
   - *Исправление:* добавлен `WAF_INTERSTITIAL_TITLE_RE` и новые сигнатуры в `providers/quality.py`, расширен `_GENERIC_TG_TITLE_RE` в `radar.py`, добавлены WAF-заголовки в `GENERIC_TITLE_RE` + `WAF_BOILERPLATE_RE` в `dedup.py` и занулён вклад заголовка в `_score_pair()` при `is_generic_title`. Добавлены тесты в `tests/test_providers.py` и `tests/test_dedup.py`.
3. **Ложные склейки по шаблонным/платформенным и англоязычным заголовочным словам в `dedup.py` (P0, найдено в живом прогоне):**
   - *Причина:* `COMMON_EN_WORDS` не содержал `"organizer"` (было только `"organizers"`), названия платформ-агрегаторов (`devpost`, `kaggle`, `ctftime`, `zindi`, `codenrock`, `hacklist`, `dorahacks`, `taikai` и т.д.) и частые английские заголовки разделов (`applications`, `details`, `eligibility`, `credits`, `submission`, `developers`, `connect` и т.д.). В результате `shehacks.ca` (Лондон, Канада, заголовок `"|Connect With Us"`) склеился с `AI Vibecoding Hackathon 2027` (Бангалор) по фальшивому бренду `proper_brand:applications`, а Devpost-события — по `devpost` + `organizer`.
   - *Исправление:* расширены `COMMON_EN_WORDS` и `GENERIC_TITLE_RE` (`|connect with us`) в `dedup.py`, добавлены тесты `test_19` и `test_20` в `tests/test_dedup.py`. На живых данных это расклеило ложные кластеры и вернуло в активную витрину `review` 15 ранее поглощённых реальных хакатонов (`62 → 77`).
4. **Коллизия дедупликации `sig` в `notify.py` для бездатовых ежегодных изданий (P1):**
   - *Причина:* `SIG_STOPWORDS` вырезал `2025..2028` всегда, поэтому `DevNetwork [API + Cloud + AI] Hackathon 2026` и `... 2027` (оба с `deadline=None`) давали одинаковый `sig:b07371b82fdc8777` и схлопывались (`57 → 56`).
   - *Исправление:* годы `2025..2029` сохраняются в `core_tokens`, когда `dl_part == "none"`, при полном сохранении дедупликации зеркал с совпадающим дедлайном. Добавлен тест в `tests/test_notify.py`.
5. **Пропуск агрегатора-календаря в TOP-6 витрины (`url_canon.py` + `scoring.py`, P1):**
   - *Причина:* страница `https://nikalimp.ru/events` с заголовком `"Календарь IT и маркетинг-мероприятий России и СНГ"` обходила `CONTAINER_TITLE_RE` (проверявший только `"календарь хакатонов"`) и попадала на `#6` (`Tier A 54.98`, `3 000 000 ₽`).
   - *Исправление:* добавлен паттерн `календарь\s+[^.!?\n]{0,40}мероприят\w*` в `url_canon.py` и `scoring.py` + регрессионный тест в `tests/test_pipeline_audit_fixes.py`.
6. **Рассинхрон `docs/health.json` / `docs/digest.md` в `run_local_llm_radar.py` и гигиена `.gitignore` (P2):**
   - После `llm_judge.curate_catalog()` скрипт `run_local_llm_radar.py` теперь синхронизирует `review_count`, `filtered_noise_count`, `llm_judge` в `docs/health.json`, детерминированно пересобирает `docs/digest.md` через `notify.main(["--digest-only", ...])` и включает оба файла в `--push`. В `.gitignore` добавлено `*.log`.

---

## 3. Результаты всех автотестов, бенчмарка R10 и живых проверок

### 3.1. Юнит- и интеграционные тесты Python и Go
| Набор проверок | Команда | Результат |
|---|---|---|
| **Python `pytest`** | `.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q` | **`169 / 169 PASS`** (`13.64s`, `0` failed, `0` skipped, включая `test_r10_benchmark.py`) |
| **Python `unittest`** | `.venv\Scripts\python.exe -m unittest discover -s tests` | **`169 / 169 PASS`** (`UNITTEST_EXIT=0`) |
| **Go `vet`** | `go vet ./...` (в `go/`) | **`0` warnings** (`GO_VET=0`) |
| **Go `test`** | `go test -count=1 ./...` (в `go/`) | **`13 / 13 PASS`** по 5 пакетам (`certs`, `fetch`, `parse`, `ratelimit`, `ssrf`) |
| **Go static build** | `CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' -o bin/radar-fetcher.exe ./cmd/radar-fetcher` | **`BUILD_EXIT=0`**, размер **`9.54 MB`** (`<= 15 MB`) |
| **CI YAML** | `yaml.safe_load('.github/workflows/radar.yml')` | **VALID** (`jobs: ['refresh', 'pages']`, `steps: 11 / 1`) |
| **Secret scan** | Regex-скан по всем изменённым и добавленным файлам | **`0` совпадений** |

### 3.2. Эталонный бенчмарк `R10` (`benchmarks/r10/evaluate_benchmark.py --gate`)
Команда:
```powershell
radar.py --replay --history benchmarks\r10\baseline_history.json --output <tmp> --today 2026-12-08
benchmarks\r10\evaluate_benchmark.py --gt benchmarks\r10\ground_truth.json --before benchmarks\r10\baseline_catalog.json --after <tmp>\catalog.json --gate
```
**Итог:** **`R10_CLI_GATE_EXIT=0` — пройдены ВСЕ `13 / 13` гейтов** (`819` записей → `540` канонических кластеров, `review=27`, `filtered_noise=33`):

| Метрика (`R10`, N = 50) | Baseline v1 | Текущий `main` | Дельта | Целевой Gate | Итог |
|---|---:|---:|---:|---:|:---:|
| Precision (Active / Retained) | 8.0% | **80.0%** | +72.0 pp | ≥ 70.0% | **PASS** |
| Recall (Active Hackathons) | 100.0% | **100.0%** | +0.0 pp | ≥ 75.0% | **PASS** |
| F1 Score | 14.8% | **88.9%** | +74.1 pp | ≥ 72.0% | **PASS** |
| Classifier FPR (`FP / 46 negs`) | 100.0% | **2.2%** | −97.8 pp | ≤ 15.0% | **PASS** |
| Noise Rate in Review (`1 − Prec`) | 92.0% | **20.0%** | −72.0 pp | ≤ 30.0% | **PASS** |
| Duplicate Rate (total detected) | 12.0% | **0.0%** | −12.0 pp | ≤ 2.0% | **PASS** |
| Deadline Precision (exact `±0d`) | 20.0% | **75.0%** | +55.0 pp | ≥ 75.0% | **PASS** |
| Deadline Precision (near `±2d`) | 33.3% | **100.0%** | +66.7 pp | ≥ 85.0% | **PASS** |
| Deadline F1 (near `±2d`) | 23.3% | **88.9%** | +65.6 pp | ≥ 75.0% | **PASS** |
| Prize Recall | 72.0% | **75.0%** | +3.0 pp | ≥ 70.0% | **PASS** |
| Precision@5 | 40.0% | **80.0%** | +40.0 pp | ≥ 60.0% | **PASS** |
| NDCG@10 (graded) | 65.2% | **87.8%** | +22.5 pp | ≥ 80.0% | **PASS** |
| Phantom Future-Year Deadlines (`2027+`) | 7 | **0** | −7 | == 0 | **PASS** |

### 3.3. Реальный живой прогон сбора, дедупликации, ранжирования и дайджеста (`2026-12-26`)
Команда живого прогона (`$0` API, `KEENABLE_MODE=disabled`, `PROVIDER_MODE=disabled`, `ENABLE_BROWSER_WAF_FALLBACK=0`, `RADAR_ALLOW_TUN_FAKEIP=1`):
```powershell
radar.py --profile ru-local --allow-tun-fakeip --output docs
```
- **Длительность и статус:** `548s`, `RADAR_EXIT=0`, движок **`go-fetcher/go1.27.4`**, `ru_ca_bundle_loaded=true`, `aia_pool_loaded=true`.
- **Покрытие и каскад доступности:**
  - Проверено `133` источника (включая `51` seed-канал и `61` Snowball-канал Telegram, `91` TG-джобов, `15` OR-батчей Google News с `0` HTTP 429).
  - Собрано `631` записей, прочитано `260` страниц деталей и `25` страниц регистрации (`registration_verifier.py`).
  - Каскад: `tier1_direct_go = 250`, `tier1_5_curl_cffi = 8` (из 35 попыток, 25 soft-blocked переданы дальше в каскад, `0` обходов CAPTCHA), `tier2_jina = 25` (`32` OK), `markdown_new = 2` OK; детектированы WAF: `Cloudflare: 73`, `Qrator: 13`.
  - Квота Keenable: `disabled`, `attempted_units = 0`, `confirmed_units = 0` (`$0`, резерв `20 000` не затронут).
- **Итоговая дедупликация и ранжирование после применения всех фиксов (`--replay` на сегодняшнем `docs/history.json` + `llm_judge.py --offline` + `notify.py --dry-run`):**
  - `EventCluster v2`: **`2 478`** записей в истории → **`1 165`** канонических кластеров (**`−1 313` дублей**, **`260`** мульти-источниковых кластеров, `19` в активной витрине).
  - Офлайн-применение кэша `llm_judge`: `applied=75`, `rejected=53`, `errors=[]`.
  - Витрина: **`77` активных событий (`review`)** (`S: 6, A: 15, B: 32, C: 24`) + **`93` в `filtered_noise`**; `docs/health.json` полностью синхронизирован (`review_count=77`, `filtered_noise_count=93`).
  - Аудит инвариантов каталога: **`0`** нарушений монотонности квантилей (было `7`), **`0`** коллизий `notify.py` (`77/77` уникальных), **`0`** противоречий `deadline` vs `summary_ru`, **`0`** карточек `"Just a moment..."` и `nikalimp.ru/events`.
- **Живой зонд W01 (`providers/waf_fetch.py`, `curl_cffi` + RU-CA bundle, `$0`):**
  - `https://mai.ru/` (НУЦ Минцифры RU-CA) → `status=ok`, `HTTP 200`, `1 780` симв., `500 ms`.
  - `https://news.itmo.ru/ru/` → `status=ok`, `HTTP 200`, `2 087` симв., `78 ms`.
  - `https://ozon.tech/` (Ozon-Antibot) → `status=captcha_blocked`, `HTTP 403`, `waf=Ozon-Antibot`, `retryable=False`, `234 ms` (строгий fail-closed).
- **UI (`docs/index.html`) — синтаксис, безопасность и Node.js runtime на всех 170 живых кластерах:**
  - `node --check`: `exit 0` на обоих `<script>`-блоках; `0` вызовов `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`; `0` внешних CDN; строгий CSP присутствует.
  - Node.js runtime (`170` кластеров = `77 active + 93 noise`): `allV2=true`, `badNum=0`, `ciBroken=0`, `unsafeUrls=0`, `xssBlocked=true`, `golden_vein=10`, `activeWithDl=49`, `icsEvents=5`, `health_v2_ok=true`.
- **Уведомления и дайджест (`notify.py --dry-run --digest docs/digest.md`):**
  - `NOTIFY_EXIT=0`, `state/notify_state.json` не создан (`False`), `77/77` уникальных кандидатов, отобрано `8` алертов (`dl_24h: 1`, `initial_high_roi: 7`), `1` UTF-16 чанк (`2 993 ≤ 3 900`), обновлён `docs/digest.md`.

---

## 4. Чистые коммиты на `main`

1. **`baef0b5`** — `feat(benchmark): integrate R10 ground-truth benchmark suite and 13-gate regression test`
   - `benchmarks/r10/{evaluate_benchmark.py,ground_truth.json,baseline_catalog.json,baseline_history.json}`, `tests/test_r10_benchmark.py`
2. **`dd6b5af`** — `fix(pipeline): preserve quantile monotonicity in llm_judge, guard WAF/boilerplate dedup false-merges, fix notify year-sig and calendar filter`
   - `llm_judge.py`, `dedup.py`, `providers/quality.py`, `radar.py`, `notify.py`, `url_canon.py`, `scoring.py`, `run_local_llm_radar.py`, `.gitignore`, плюс 5 обновлённых тестовых модулей (`tests/test_{llm_judge,dedup,providers,notify,pipeline_audit_fixes}.py`)
3. **`7ae234a`** — `chore(catalog): refresh live 2026-12-26 catalog, health, history, channels and digest`
   - `docs/{catalog.json,health.json,digest.md,history.json,channel_state.json,discovered_channels.json}`
4. *(следующий коммит)* — `docs(report): add swarm-v2 audit and integration report` (`swarm_v2_integration_report.md`)

---

## 5. Что осталось на будущее (Backlog)

1. **Публикация в `origin/main` и починка `gh auth` для локального планировщика:**
   - Локальная ветка `main` сейчас опережает `origin/main` на новые коммиты; в `ops/local_llm_radar.log` видно, что ежедневный `ops/run_local_llm_radar.vbs` 25–26 декабря падал на `gh auth token` (exit 1). Требуется выполнить `gh auth login` под учётной записью планировщика и запушить `main`.
2. **Обновление `README.md`:**
   - Текущий `README.md` всё ещё описывает v1-архитектуру (упоминает Bing, отсутствие VK/дедупликации, таймаут 25 мин). Стоит синхронизировать его с v2/v3-стеком (Go fetcher, `HGB-LCB v2.0`, `EventCluster v2`, anti-WAF/reg verifier, `benchmarks/r10`, локальный LLM-судья).
3. **Нормализация окончаний строк (CRLF-долг из `push_v2.py`):**
   - 73 текстовых файла в git index хранятся с CRLF после API-загрузки `push_v2.py`. Рекомендуется отдельным чисто-техническим коммитом добавить `.gitattributes` (`* text=auto eol=lf`) и выполнить `git add --renormalize .`.
4. **Уборка архивных worktree и веток `swarm/*` и `swarm-v2/*`:**
   - После проверки отчёта владельцем и пуша в `origin/main` можно безопасно вычистить 28 завершённых worktree в `K:\AgentInfra\Hackathon-Radar-Goal-Swarm-*` и локальные ветки `swarm/*`, `swarm-v2/*` (сохранив резервный тег `pre-swarm-v2-audit-20261226`).
5. **Точечные улучшения качества данных:**
   - Восстановить локальные сервисы `TelegramBridge (:39087)` и `GeminiTaskGateway (:21476)` для живого MTProto-поиска и онлайн-оценки новых кандидатов (сейчас `ops/local_llm_radar.log` фиксирует таймаут/offline на обоих портах).
   - Повторно проверить отключённый источник `hackathons.lotva.ru` (`lotva_api`, `enabled: false` в `sources.json`) — включить, когда их бэкенд `hackathons.sabirov.tech` восстановит TLS и перестанет отдавать HTTP 500.
   - Усилить эвристику заголовков/фильтрации Telegram-дайджестов и обзорных постов без конкурса (например, прогнозных новогодних заметок вида `t.me/ctfnews/1733` или буллит-описаний вида `t.me/russianhackers_channel/1951`).
