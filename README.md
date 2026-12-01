# 🛡️ Щит-Антиловушка (Anti-Dark-Patterns / SaveHumanity) v0.2

Интеллектуальная система защиты пожилых и уязвимых пользователей от **скрытых регулярных подписок**, **агрегаторов микрозаймов и навязанных страховок**, **фишинга и тайпсквоттинга**, а также **манипулятивного UI («тёмных паттернов»)** в браузере.

**Ключевой принцип:** 100% Pure Rust-стек (WASM + Axum + HuggingFace Candle + Leptos + Pure-Rust PDF/Telegram/Auditor, без Python в рантайме и без C++-зависимостей для ML), **Privacy-by-Design** (строгое маскирование ПДн в браузере *до* любой сетевой отправки) и **кроссбраузерность** (Chrome-подобные, Firefox-подобные, Safari-подобные, включая мобильные браузеры).

---

## 🎯 Целевые угрозы и реакция системы

| Класс угрозы | Как выявляется | Автоматическая защита |
|---|---|---|
| **1. Скрытые регулярные подписки** | DOM/CSS-эвристики (шрифт ≤ 11.5px, низкий контраст WCAG < 3.5), `aho-corasick` + `regex` + `candle` ML | Увеличение и подсветка скрытой оферты, блокировка кнопки «Оплатить», **период охлаждения 60–120 сек**, крупный баннер с реальной суммой и периодичностью |
| **2. Агрегаторы микрозаймов и страховки** | Поиск предвыбранных (`checked`) чекбоксов («страхование», «подбор займа», «СМС-информирование», «Теледоктор») | **Автоматическое снятие галочек** допуслуг, визуальная маркировка, предупреждение |
| **3. Фишинг и тайпсквоттинг** | `psl` (Public Suffix List), расстояние Дамерау-Левенштейна (`strsim`), Punycode, динамический белый/чёрный списки доменов | Критическое предупреждение, блокировка отправки формы на 120 сек, маскирование карты/паспорта/СНИЛС в WASM |
| **4. Манипулятивный UI** | Детекция фейковых кнопок «Закрыть [X] / Скачать», высокий `z-index`, таймеры ложной срочности | Подсветка фейковых элементов, спокойное объяснение простым языком |

---

## 🚀 Реализованное масштабирование (v0.2 — B2C, B2B, Mobile, Accessibility)

### 1. B2C-масштабирование
- **Telegram-бот «Цифровой внук» ([`crates/telegram-guardian`](crates/telegram-guardian/)):**
  - Отправляет доверенному родственнику строго **обезличенные** алерты при High/Critical угрозах (домен, уровень риска, расшифровка условий подписки) с двойной защитой от утечки ПДн (`sanitize_no_pii`) — без переписок, номеров карт и паспортов.
  - Интерактивный long-polling бот с командами `/start` (выдаёт `Chat ID` для привязки в настройках расширения), `/status`, `/test`, `/help` и inline-кнопкой «🚩 Пожаловаться на сайт».
- **Краудсорсинговая база угроз с автоматической ML-модерацией (`POST /api/v1/report`, `GET /api/v1/reports`):**
  - Жалобы пользователей автоматически оцениваются через `CandleOfferEngine` + `RegistrySecurityChecker` + кворум.
  - Подтверждённые ловушки (`auto_approved`) **мгновенно попадают в живой чёрный список** и системные фильтры, а официальные домены (Госуслуги, банки) защищены от отравления (`rejected_whitelisted`).
- **Мобильные браузеры и системные фильтры:**
  - Адаптивный мобильный bottom-sheet баннер (`@media (max-width: 640px)`, touch-кнопки ≥ 48px) для **Firefox Android**, **Kiwi Browser** и **Safari iOS**.
  - Динамические системные фильтры для AdGuard / Pi-hole / DNS-блокировщиков:
    - `GET /api/v1/blocklist.txt` (формат AdGuard `||domain^`)
    - `GET /api/v1/blocklist/hosts` (формат `/etc/hosts` / Pi-hole `0.0.0.0 domain`)

### 2. B2B-масштабирование
- **Публичный Scanner API / Headless-аудитор ([`crates/site-auditor`](crates/site-auditor/)):**
  - Поддерживает как Pure-Rust HTTP + HTML/CSS DOM-аудит (`reqwest` + `scraper`), так и опциональный реальный Headless Chromium через `chromiumoxide` (`--features headless-cdp`).
  - `POST /api/v1/audit` — полный JSON-отчёт (`SiteAuditReport`) с вердиктом ML, найденными тёмными паттернами и рекомендациями регулятору/банку.
  - `POST /api/v1/audit/pdf` — генерация и скачивание специфицированного **PDF 1.4 отчёта** на 100% Pure Rust (`pdf-writer`).

### 3. Accessibility (Доступность для слабовидящих)
- **Голосовой ИИ-помощник (`PlainRussianVoiceFormatter` + Web Speech API + Local TTS):**
  - Подробное пошаговое проговаривание реальных условий оферты простым русским языком прямо в браузере (кнопки «🔊 Озвучить», «⏹ Стоп», выбор скорости речи `0.75× / 0.9× / 1.05×`).
  - Локальный серверный TTS-фолбэк `POST /api/v1/tts` (`espeak-ng` на `ru` или Pure-Rust PCM WAV сигнал, если в браузере нет голосовых пакетов).
  - Режим супер-крупного шрифта **«🔍 Крупнее» (24px)** и полная поддержка ARIA (`role="alertdialog"`, `aria-live="assertive"`).

---

## 📦 Установка браузерного расширения (v0.2.0)

Готовые сборки лежат в [`extension/dist/`](extension/dist/) (и в [GitHub Releases](https://github.com/B10Sreg/SaveHumanity/releases)):

### 1. Хромподобные браузеры (Chrome, Edge, Brave, Opera, Vivaldi, Яндекс.Браузер, Kiwi Android)
- **Папка:** `extension/dist/chrome/` • **Архив:** `extension/dist/shield-antidark-chrome.zip`
- Откройте `chrome://extensions/` → «Режим разработчика» → «Загрузить распакованное расширение» → выберите `extension/dist/chrome/` (в Kiwi Browser на Android можно загрузить `.zip` напрямую).

### 2. Фаерфоксподобные браузеры (Firefox, LibreWolf, Zen, Waterfox, Firefox Android)
- **Папка:** `extension/dist/firefox/` • **Пакет:** `extension/dist/shield-antidark-firefox.xpi`
- Откройте `about:debugging#/runtime/this-firefox` → «Загрузить временное дополнение…» → выберите `manifest.json` или `.xpi`.

### 3. Сафариподобные браузеры (Safari macOS/iOS, Orion Browser)
- **Папка:** `extension/dist/safari/` • **Архив:** `extension/dist/shield-antidark-safari.zip`
- **Orion Browser:** загрузите `extension/dist/safari/` напрямую.
- **Apple Safari (macOS + iOS):** на macOS с Xcode 15+ выполните `./extension/safari-wrapper/build-safari-xcode.sh` и откройте сгенерированный проект в Xcode (`Cmd+R`).

---

## 🏗️ Архитектура Cargo Workspace (8 крейтов)

```text
SaveHumanity/
├── crates/
│   ├── shared-types/       # DTO, политика охлаждения, PlainRussianVoiceFormatter, трейты
│   ├── extension-wasm/     # Ядро расширения (Rust -> WASM): PII-маскирование, DOM/CSS-эвристики, Shadow DOM
│   ├── security-checker/   # url, psl, strsim (Дамерау-Левенштейн), Punycode, живой потокобезопасный чёрный список
│   ├── ml-engine/          # 100% Pure Rust ML: aho-corasick + regex + HuggingFace Candle + tokenizers
│   ├── telegram-guardian/  # B2C Telegram-бот «Цифровой внук» (клиент + long-polling бинарник)
│   ├── site-auditor/       # B2B Scanner API / Headless-аудитор (scraper / chromiumoxide) + Pure-Rust PDF 1.4
│   ├── backend-api/        # Axum + Tokio REST API, PostgreSQL (sqlx + миграции), Redis, локальный TTS
│   └── dashboard-leptos/   # Панель аналитики, B2B-аудитор и модерация краудсорсинга на Leptos WASM
├── extension/              # Кроссбраузерные скрипты, манифесты MV3, Swift-обёртка Safari и сборки dist/
├── sandbox/sites/          # 4 тестовых сайта-ловушки + эталонная безопасная страница
├── docker/                 # Multi-stage Dockerfiles (backend, dashboard, telegram-bot, sandbox)
├── scripts/                # build-extensions.sh, e2e_smoke_test.sh, generate_icons.py
└── docker-compose.yml      # Полный стек: postgres + redis + backend-api + dashboard-leptos + sandbox (+ профиль bot)
```

---

## 🧪 Сборка, тестирование и запуск

```bash
# 1. Все юнит- и интеграционные тесты Rust workspace
cargo test --workspace --exclude dashboard-leptos

# 2. Пересборка расширений для Chrome, Firefox и Safari
./scripts/build-extensions.sh

# 3. Полный живой E2E-тест (v1 + v2: ML, краудсорсинг, блоклисты, B2B JSON/PDF аудит, Telegram, TTS)
./scripts/e2e_smoke_test.sh

# 4. Запуск полного демо-стенда Docker Compose
docker compose up --build

# 5. Запуск с активным Telegram-ботом «Цифровой внук»
TELEGRAM_BOT_TOKEN=<ваш_токен> docker compose --profile bot up --build
```
