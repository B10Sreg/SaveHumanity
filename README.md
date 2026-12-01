# 🛡️ Щит-Антиловушка (Anti-Dark-Patterns / SaveHumanity)

Интеллектуальная система защиты пожилых и уязвимых пользователей от **скрытых регулярных подписок**, **агрегаторов микрозаймов и навязанных страховок**, **фишинга и тайпсквоттинга**, а также **манипулятивного UI («тёмных паттернов»)** в браузере.

**Ключевой принцип:** 100% Pure Rust-стек (WASM + Axum + HuggingFace Candle + Leptos, без Python в рантайме и без C++-зависимостей для ML), **Privacy-by-Design** (строгое маскирование ПДн прямо в браузере *до* любой сетевой отправки) и **кроссбраузерность** (Chrome-подобные, Firefox-подобные и Safari-подобные браузеры).

---

## 🎯 Целевые угрозы и реакция системы

| Класс угрозы | Как выявляется | Автоматическая защита |
|---|---|---|
| **1. Скрытые регулярные подписки** | DOM/CSS-эвристики (шрифт ≤ 11.5px, низкий контраст WCAG < 3.5), `aho-corasick` + `regex` + `candle` ML | Увеличение и подсветка скрытой оферты, блокировка кнопки «Оплатить», **период охлаждения 60–120 сек**, крупный баннер с реальной суммой и периодичностью |
| **2. Агрегаторы микрозаймов и страховки** | Поиск предвыбранных (`checked`) чекбоксов («страхование», «подбор займа», «СМС-информирование», «Теледоктор») | **Автоматическое снятие галочек** допуслуг, визуальная маркировка, предупреждение |
| **3. Фишинг и тайпсквоттинг** | `psl` (Public Suffix List), расстояние Дамерау-Левенштейна (`strsim`), Punycode, белый/чёрный списки доменов, несоответствие бренда | Критическое предупреждение, блокировка отправки формы на 120 сек, маскирование карты/паспорта/СНИЛС в WASM |
| **4. Манипулятивный UI** | Детекция фейковых кнопок «Закрыть [X] / Скачать», высокий `z-index`, таймеры ложной срочности | Подсветка фейковых элементов, спокойное объяснение простым языком |

### Доступность и Privacy-by-Design
- **Строгое маскирование ПДн в WASM (`crates/extension-wasm/src/pii.rs`):** номера карт, телефоны, паспорта, СНИЛС, ИНН, email и ФИО вырезаются в браузере **до** отправки текста на сервер.
- **Автономная работа без сервера:** ядро `extension-wasm` защищает пользователя мгновенно даже офлайн, а при доступности `backend-api` обогащает вердикт через `candle` ML и `security-checker`.
- **Голосовой помощник (Web Speech API):** кнопка «🔊 Озвучить» прямо на баннере (озвучка угроз на `ru-RU` для слабовидящих).
- **Помощь близких:** кнопка «👨‍👩‍👧 Посоветоваться с близкими» копирует безопасную сводку без ПДн для отправки родственнику + заложен трейт `GuardianNotifier` для Telegram-бота «Цифровой внук».

---

## 📦 Установка браузерного расширения

Готовые сборки лежат в [`extension/dist/`](extension/dist/) (и собираются одной командой `./scripts/build-extensions.sh`):

### 1. Хромподобные браузеры (Chrome, Edge, Brave, Opera, Vivaldi, Яндекс.Браузер)
- **Папка:** `extension/dist/chrome/`
- **Архив:** `extension/dist/shield-antidark-chrome.zip`
- **Установка:**
  1. Откройте `chrome://extensions/` (или `edge://extensions/`, `brave://extensions/`, `browser://extensions/`).
  2. Включите **«Режим разработчика»** (Developer mode).
  3. Нажмите **«Загрузить распакованное расширение»** (Load unpacked) и выберите папку `extension/dist/chrome/`.
  4. *(Опционально)* Для тестирования локальных HTML-файлов по `file://` включите «Разрешить открывать локальные файлы по ссылкам».

### 2. Фаерфоксподобные браузеры (Firefox, LibreWolf, Zen, Waterfox, Firefox Android)
- **Папка:** `extension/dist/firefox/`
- **Пакет:** `extension/dist/shield-antidark-firefox.xpi`
- **Установка (быстрый тест):**
  1. Откройте `about:debugging#/runtime/this-firefox`.
  2. Нажмите **«Загрузить временное дополнение…»** (Load Temporary Add-on).
  3. Выберите `extension/dist/firefox/manifest.json` или пакет `extension/dist/shield-antidark-firefox.xpi`.
- В манифесте уже настроены `browser_specific_settings.gecko` и `gecko_android` (поддержка Firefox Android).

### 3. Сафариподобные браузеры (Safari macOS/iOS, Orion Browser)
- **Папка:** `extension/dist/safari/`
- **Архив:** `extension/dist/shield-antidark-safari.zip`
- **Xcode-обёртка Swift:** `extension/safari-wrapper/`
- **Установка в Orion (WebKit / Safari-подобный браузер):**
  - Включите поддержку WebExtensions и загрузите `extension/dist/safari/` напрямую.
- **Установка в Apple Safari (macOS / iOS):**
  - На macOS с Xcode 15+ выполните одну команду:
    ```bash
    ./extension/safari-wrapper/build-safari-xcode.sh
    ```
  - Откройте сгенерированный проект `extension/dist/safari-xcode/ShieldAntiDark` в Xcode, нажмите `Cmd+R` и активируйте расширение в **Safari → Настройки → Расширения**.

---

## 🏗️ Архитектура Cargo Workspace

```text
SaveHumanity/
├── crates/
│   ├── shared-types/       # Общие DTO, уровни риска, политика охлаждения, трейты масштабирования v2+
│   ├── extension-wasm/     # Ядро расширения (Rust -> WASM): маскирование ПДн, DOM/CSS-эвристики, Shadow DOM оверлей
│   ├── security-checker/   # Проверка доменов: url, psl, strsim (Дамерау-Левенштейн), Punycode, реестр брендов
│   ├── ml-engine/          # 100% Pure Rust ML: слой 1 (aho-corasick + regex) + слой 2 (HuggingFace Candle + tokenizers)
│   ├── backend-api/        # Axum + Tokio REST API, PostgreSQL (sqlx + миграции), Redis-кэш вердиктов
│   └── dashboard-leptos/   # Панель аналитики угроз в реальном времени на Leptos (Rust WASM)
├── extension/
│   ├── common/             # Кроссбраузерный мост browser-api.js, content_loader.js, background.js, popup UI, иконки
│   ├── manifests/          # Манифесты MV3 для Chrome, Firefox и Safari
│   ├── safari-wrapper/     # Swift-обёртка (SafariWebExtensionHandler.swift, Info.plist, build-safari-xcode.sh)
│   └── dist/               # Готовые сборки: chrome/, firefox/, safari/, .zip и .xpi
├── sandbox/sites/          # 4 реалистичных сайта-ловушки + эталонная безопасная страница
├── docker/                 # Multi-stage Dockerfiles (backend, dashboard, sandbox)
├── scripts/                # build-extensions.sh, e2e_smoke_test.sh, generate_icons.py
└── docker-compose.yml      # Полный демо-стенд: postgres + redis + backend-api + dashboard-leptos + sandbox-sites
```

---

## 🚀 Сборка, тестирование и запуск демо-стенда

### Проверка и тесты Rust-воркспейса
```bash
cargo test --workspace --exclude dashboard-leptos
```

### Пересборка расширений для Chrome, Firefox и Safari
```bash
./scripts/build-extensions.sh
```

### Сквозной E2E-тест API на всех типах угроз
```bash
./scripts/e2e_smoke_test.sh
```

### Запуск полного демо-стенда (Docker Compose)
```bash
docker compose up --build
```
После запуска будут доступны:
- **Backend API (Axum + Candle ML):** `http://localhost:8080/health`
- **Дашборд аналитики (Leptos WASM):** `http://localhost:8088`
- **Песочница сайтов-ловушек (`sandbox-sites`):** `http://localhost:8090`
  - `/trap-subscription.html` — скрытая подписка «1 ₽ → 1990 ₽ каждые 7 дней»
  - `/trap-microloan.html` — агрегатор займов с 3 предвыбранными чекбоксами
  - `/trap-phishing.html` — фишинг «Госуслуги / соцвыплата 15 000 ₽»
  - `/trap-fake-ui.html` — ложный таймер и фейковая кнопка «Закрыть [X]»
  - `/safe-reference.html` — чистая безопасная страница (контроль отсутствия ложных срабатываний)

### Подключение внешней BERT-модели (опционально)
По умолчанию `ml-engine` запускает встроенную нейросеть на `candle-core`/`candle-nn` (0 внешних зависимостей). Чтобы подключить fine-tuned BERT-модель (`rubert-tiny2` в формате `safetensors`), задайте переменную окружения:
```bash
SHIELD_MODEL_DIR=/path/to/bert-model-dir cargo run --release -p backend-api
```
Директория должна содержать `config.json`, `tokenizer.json` и `model.safetensors`.

---

## 🗺️ Дорожная карта масштабирования (заложено в трейтах `shared-types`)
- **B2C:** `GuardianNotifier` (Telegram-бот «Цифровой внук»), `CrowdsourcedThreatRepository` («Пожаловаться на ловушку» — уже подключён к `POST /api/v1/report`), мобильные браузеры (Firefox Android / Safari iOS).
- **B2B:** `HeadlessSiteAuditor` — основа для Scanner API (`chromiumoxide` / `fantoccini`) для автоматического аудита сайтов банков, маркетплейсов и регуляторов.
- **Accessibility:** `VoiceAlertFormatter` + встроенная озвучка угроз через Web Speech API.
