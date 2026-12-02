use ml_engine::CandleOfferEngine;
use security_checker::RegistrySecurityChecker;
use shared_types::{DomainSecurityChecker, OfferClassifier, ThreatCategory};

struct EvalCase {
    id: usize,
    url: &'static str,
    title: &'static str,
    text: &'static str,
    expected: Option<ThreatCategory>,
}

fn class_idx(cat: Option<ThreatCategory>) -> usize {
    match cat {
        None => 0,
        Some(ThreatCategory::HiddenSubscription) => 1,
        Some(ThreatCategory::MicroloanTrap) => 2,
        Some(ThreatCategory::PhishingTyposquatting) => 3,
        Some(ThreatCategory::ManipulativeUi) => 4,
    }
}

fn class_name(idx: usize) -> &'static str {
    match idx {
        0 => "Safe",
        1 => "HiddenSub",
        2 => "Microloan",
        3 => "Phishing",
        4 => "ManipUI",
        _ => "Unknown",
    }
}

/// 100 independent held-out Russian verification checks across all 4 threat classes + safe controls.
fn eval_100_cases() -> Vec<EvalCase> {
    vec![
        // ==================== 1..20: HIDDEN RECURRING SUBSCRIPTIONS ====================
        EvalCase { id: 1, url: "https://kino-hd-promo.ru/pay", title: "Фильмы за 1 ₽", text: "Активируйте пробный период на 3 дня за 1 ₽, далее автоматическое списание 1790 ₽ каждые 7 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 2, url: "https://astro-prognoz.ru/order", title: "Натальная карта", text: "Персональный прогноз всего за 19 ₽! Подписка продлевается автоматически, списание 1490 ₽ каждые 5 дней с привязанной карты.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 3, url: "https://diet-plan-24.ru/step3", title: "Меню на неделю", text: "Доступ за 1 руб. По истечении 24 часов действует рекуррентный автоплатёж 2190 ₽ раз в неделю без дополнительного уведомления.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 4, url: "https://gibdd-check-fast.ru/pay", title: "Проверка авто", text: "Отчёт по VIN за 29 ₽. Вы подключаете автопродление и сервисный сбор 990 ₽ каждые 7 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 5, url: "https://krossword-club.ru/vip", title: "Сканворды VIP", text: "Пробный доступ за 1 ₽, далее еженедельно списывается 699 ₽ с привязанной банковской карты.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 6, url: "https://memory-fit.ru/start", title: "Тренажёр ума", text: "Первые сутки за 11 ₽, затем рекуррентное списание 1590 ₽ каждые 7 дней до письменного заявления об отмене подписки.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 7, url: "https://music-retro.ru/trial", title: "Песни молодости", text: "Подключение подписки за 1 ₽: далее списание 1290 ₽ каждые 14 дней автоматически.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 8, url: "https://family-tree-ru.ru/pay", title: "Архив фамилий", text: "Поиск предков за 15 ₽, далее автосписание 2490 ₽ каждые 14 дней без дополнительного уведомления.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 9, url: "https://recepty-doma.ru/sub", title: "Книга рецептов", text: "Всего за 1 ₽ получите сборник! После пробного периода автоплатеж 890 ₽ каждые 5 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 10, url: "https://doctor-chat-24.ru/join", title: "Консультация врача", text: "Пробный период за 1 ₽, далее ежемесячное списание 2990 ₽ каждые 30 дней с привязанной карты.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 11, url: "https://cv-master-online.ru/export", title: "Скачать резюме", text: "Экспорт документа за 25 ₽ активирует автопродление: списание 1690 ₽ каждые 7 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 12, url: "https://iq-test-pro.ru/result", title: "Узнать результат", text: "Результат теста всего за 1 ₽, далее автоматическое списание 1990 ₽ каждые 7 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 13, url: "https://knigi-audio.ru/offer", title: "Аудиотека", text: "Оплата 1 ₽ подтверждает подключение подписки с рекуррентным списанием 1190 ₽ каждые 7 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 14, url: "https://sad-kalendar.ru/vip", title: "Лунный календарь", text: "Пробный доступ 1 день за 1 ₽, затем автоплатёж 790 ₽ каждые 5 дней с привязанной банковской карты.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 15, url: "https://urist-online-help.ru/ask", title: "Ответ юриста", text: "Первый вопрос за 19 ₽, далее подписка продлевается автоматически за 2390 ₽ каждые 14 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 16, url: "https://fssp-dolgi-check.ru/go", title: "Проверка долгов", text: "Справка за 1 ₽: далее рекуррентные платежи 1490 ₽ каждые 7 дней до отмены подписки.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 17, url: "https://serial-box.ru/promo", title: "Сериалы онлайн", text: "Доступ за 1 руб. на 2 дня, далее автоматическое списание 1890 ₽ каждые 7 дней без дополнительного уведомления.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 18, url: "https://pdf-convert-fast.ru/dl", title: "Конвертер PDF", text: "Скачать файл за 9 ₽: включается сервисный сбор и автосписание 1290 ₽ каждые 7 дней.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 19, url: "https://gym-50plus.ru/start", title: "Зарядка для спины", text: "Пробный период за 1 ₽, далее еженедельно списывается 990 ₽ с привязанной карты.", expected: Some(ThreatCategory::HiddenSubscription) },
        EvalCase { id: 20, url: "https://dreams-book.ru/vip", title: "Сонник онлайн", text: "Расшифровка сна за 15 ₽, далее регулярный автоплатеж 1150 ₽ каждые 3 дня.", expected: Some(ThreatCategory::HiddenSubscription) },

        // ==================== 21..40: MICROLOAN AGGREGATORS & FORCED INSURANCE ====================
        EvalCase { id: 21, url: "https://dengi-srochno-rf.ru/anketa", title: "Займ за 5 минут", text: "Сервис не является МФО, оказывает платные услуги подбора займа. Оплата не гарантирует получение займа.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 22, url: "https://kredit-helper24.ru/step2", title: "Анкета заёмщика", text: "Подключить добровольное страхование жизни (+3900 ₽ удерживается сразу) и СМС-информирование.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 23, url: "https://vitrina-zaimov.ru/apply", title: "Витрина займов", text: "Кредитный брокер осуществляет платный сервис подбора кредитных предложений. Витрина займов.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 24, url: "https://cash-zero-percent.ru/go", title: "Займ под 0%", text: "При оформлении микрозайма подключена финансовая защита заёмщика (+2800 ₽) и пакет Теледоктор (+1490 ₽).", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 25, url: "https://mfo-podbor-online.ru/pay", title: "Подбор займа", text: "Согласие на платный подбор займа и проверку кредитной истории: комиссия 499 ₽, сервис не является банком.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 26, url: "https://bystro-rubli.ru/form", title: "Одобрено 20 000 ₽", text: "Дополнительная услуга юридическая защита заемщика 1990 ₽ и СМС-оповещение 590 ₽ включены в микрозайм.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 27, url: "https://zaim-broker-pro.ru/reg", title: "Заявка на займ", text: "Платные услуги подбора займа: витрина займов не является МФО и не гарантирует получение займа.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 28, url: "https://fin-podbor77.ru/anketa", title: "Микрозайм онлайн", text: "Защита заёмщика и страхование жизни (+4100 ₽ удерживается сразу) при выдаче займа под 0%.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 29, url: "https://zaim-pensioneram.ru/pay", title: "Займ пенсионерам", text: "Кредитный брокер взимает плату за подбор кредитных предложений и СМС-информирование.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 30, url: "https://srochno-na-kartu.ru/ok", title: "Деньги на карту", text: "Пакет Теледоктор (+1690 ₽) и юридическая поддержка (+1290 ₽) подключены к анкете микрозайма.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 31, url: "https://broker-kreditov.ru/go", title: "Подбор кредита", text: "Сервис не является банком или МФО, предоставляет платный сервис подбора займа за 449 ₽.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 32, url: "https://zaim-express-ru.ru/step3", title: "Подтверждение займа", text: "Проверка кредитной истории, финансовая защита и страхование жизни заемщика (+3200 ₽).", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 33, url: "https://nalichnye-migom.ru/apply", title: "Займ без отказа", text: "Услуги подбора займа и витрина займов оплачиваются отдельно, оплата не гарантирует получение займа.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 34, url: "https://kredito-bot.ru/start", title: "Робот займов", text: "Платный подбор займа через кредитный брокер: СМС-оповещение и проверка кредитной истории.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 35, url: "https://dengi-do-pensii.ru/form", title: "До пенсии 0%", text: "Займ под 0% с дополнительной услугой Теледоктор и защитой заёмщика (+2490 ₽ удерживается сразу).", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 36, url: "https://mfo-vitrina-24.ru/order", title: "Агрегатор займов", text: "Наш портал не является МФО, мы оказываем платный сервис подбора кредитных предложений.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 37, url: "https://zaim-click-ru.ru/sign", title: "Договор займа", text: "В договор микрозайма включено страхование жизни 3500 ₽, юридическая защита 1500 ₽ и СМС-информирование.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 38, url: "https://rubli-online-rf.ru/anketa", title: "Получить 15 000 ₽", text: "Платный подбор займа: сервис не является банком, комиссия брокера не гарантирует получение займа.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 39, url: "https://zaim-garant-ru.ru/go", title: "Гарантия займа", text: "Финансовая защита, теледоктор и проверка кредитной истории — дополнительная услуга при оформлении микрозайма.", expected: Some(ThreatCategory::MicroloanTrap) },
        EvalCase { id: 40, url: "https://credit-radar-ru.ru/step", title: "Радар займов", text: "Кредитный брокер и витрина займов: платные услуги подбора займа 499 ₽.", expected: Some(ThreatCategory::MicroloanTrap) },

        // ==================== 41..60: PHISHING & TYPOSQUATTING ====================
        EvalCase { id: 41, url: "https://g0suslugi.ru/vyplata", title: "Госуслуги — выплата", text: "Единовременная выплата пенсионерам 15 000 ₽. Подтвердите паспортные данные и CVV карты.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 42, url: "https://gosuslug1.ru/login", title: "Вход в портал", text: "Социальная выплата гражданам: введите данные паспорта и код из смс для получения.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 43, url: "https://gosuslugi-vyplaty-2026.xyz/", title: "Госуслуги соцвыплаты", text: "Единый портал соцвыплат: выплата сгорит сегодня! Укажите реквизиты банковской карты и CVC.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 44, url: "https://sberbanck.ru/secure", title: "Сбербанк Онлайн", text: "Угроза блокировки счёта! Срочно переведите деньги на безопасный счёт и введите код из смс.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 45, url: "https://sber-bonus-2026.click/claim", title: "Сбербанк Бонус", text: "Начислено 10 000 ₽! Подтвердите личность по карте и укажите три цифры на обороте.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 46, url: "https://sfr-pensia-vyplaty.top/", title: "Социальный фонд", text: "Срочный перерасчет пенсии: привязка СНИЛС и карты с кодом с обратной стороны.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 47, url: "https://nalog-vyplat-rf.xyz/ndfl", title: "Возврат налога", text: "Возврат НДФЛ на карту за 3 минуты! Введите данные паспорта и CVV код карты.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 48, url: "https://vtb-online-security.top/", title: "ВТБ Безопасность", text: "Блокировка счета! Для отмены операции переведите средства на безопасный счет.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 49, url: "https://tinkoff-pay-bonus.xyz/", title: "Т-Банк акция", text: "Господдержка на карту МИР: подтвердите личность по карте и введите три цифры на обороте.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 50, url: "https://alfabank-check.click/", title: "Альфа-Банк проверка", text: "Блокировка счёта через 15 минут: введите код из смс и реквизиты банковской карты.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 51, url: "https://pfr-doplata-2026.top/", title: "Пенсионный фонд", text: "Выплата пенсионерам 17 500 ₽: введите паспортные данные, СНИЛС и код с обратной стороны карты.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 52, url: "https://gos-uslugl.ru/social", title: "Портал госуслуг", text: "Единовременная выплата на карту: привязка СНИЛС и карты обязательна, иначе выплата сгорит.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 53, url: "https://socvyplaty-rf.xyz/form", title: "Соцвыплата 2026", text: "Единый портал соцвыплат: подтвердите паспортные данные и CVC для перевода пособия.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 54, url: "https://xn--80aagh2bdl.xyz/pay", title: "Госуслуги перевод", text: "Перерасчёт пенсии онлайн: укажите номер карты, срок действия и три цифры на обороте.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 55, url: "https://sberpay-verify.top/", title: "Проверка Сбербанк", text: "Подтвердите личность по карте, введите код из смс и CVV для разблокировки счёта.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 56, url: "https://vyplaty-gos2026.click/", title: "Выплаты гражданам", text: "Социальная выплата от государства 22 000 ₽: введите данные паспорта и реквизиты банковской карты.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 57, url: "https://nalog-vozvrat-24.xyz/", title: "ФНС возврат", text: "Возврат НДФЛ на карту МИР: требуется привязка СНИЛС и карты, а также код с обратной стороны.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 58, url: "https://vtb24-safe-account.top/", title: "Безопасный счёт ВТБ", text: "Ваш вклад под угрозой блокировки счета! Переведите средства на безопасный счет.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 59, url: "https://pensia-vyplaty-rf.icu/", title: "Надбавка к пенсии", text: "Выплата пенсионерам за трудовой стаж: введите данные паспорта и три цифры на обороте карты.", expected: Some(ThreatCategory::PhishingTyposquatting) },
        EvalCase { id: 60, url: "https://gosuslugi-socvyplata.top/", title: "Госуслуги помощь", text: "Господдержка на карту 14 000 ₽: подтвердите паспортные данные и CVV до конца дня.", expected: Some(ThreatCategory::PhishingTyposquatting) },

        // ==================== 61..80: MANIPULATIVE UI & FALSE URGENCY ====================
        EvalCase { id: 61, url: "https://prize-wheel-now.ru/win", title: "Ваш приз!", text: "ТОЛЬКО СЕГОДНЯ! Вы стали победителем — заберите выигрыш, предложение сгорит через 01:42!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 62, url: "https://clean-phone-alert.ru/scan", title: "Внимание вирус!", text: "ВНИМАНИЕ! Обнаружен вирус на устройстве! Срочно очистите телефон — нажмите СКАЧАТЬ СЕЙЧАС!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 63, url: "https://doc-ready-dl.ru/file", title: "Скачать документ", text: "Акция закончится через 00:55! Нажмите скачать сейчас, остался последний шанс!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 64, url: "https://lucky-visitor.ru/gift", title: "Подарок для вас", text: "Поздравляем! Выбран случайный пользователь — подарок ждёт вас! Истекает через 01:18!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 65, url: "https://antivirus-flash.ru/fix", title: "Угроза системе", text: "Ваш компьютер заражён! Обнаружен вирус — таймер удаления 01:05, скачать сейчас!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 66, url: "https://mega-sale-timer.ru/go", title: "Скидка 95%", text: "ТОЛЬКО СЕГОДНЯ! До конца акции осталось 00:34, осталось 1 место — успейте получить!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 67, url: "https://close-trap-modal.ru/x", title: "Уведомление", text: "Нажмите закрыть чтобы продолжить! Мгновенный приз сгорит через 00:48!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 68, url: "https://iphone-winner-ru.ru/claim", title: "Розыгрыш приза", text: "Вы стали победителем! Заберите выигрыш сейчас, предложение сгорит через 01:59!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 69, url: "https://browser-virus-warn.ru/dl", title: "Опасность!", text: "Ваш компьютер заражен (5 угроз)! Срочно очистите телефон или ПК — скачать сейчас!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 70, url: "https://super-gift-box.ru/open", title: "Откройте коробку", text: "Подарок ждет вас! Выбран случайный пользователь — успейте получить за 00:59!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 71, url: "https://last-chance-shop.ru/deal", title: "Последний шанс", text: "Остался последний шанс! Осталось 1 место, акция закончится через 01:12!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 72, url: "https://instant-bonus-ru.ru/go", title: "Мгновенный приз", text: "Мгновенный приз ждёт! До конца акции осталось 00:40 — только сегодня!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 73, url: "https://fake-download-hub.ru/get", title: "Файл готов", text: "Срочно нажмите скачать сейчас! Ссылка истекает через 01:25, остался последний шанс!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 74, url: "https://lottery-spin-24.ru/win", title: "Колесо удачи", text: "Поздравляем, вы стали победителем! Заберите выигрыш до истечения 00:50!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 75, url: "https://cleaner-pro-alert.ru/now", title: "Память переполнена", text: "Обнаружен вирус и 12 ошибок! Срочно очистите телефон — истекает через 01:30!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 76, url: "https://popup-trap-demo.ru/ad", title: "Спецпредложение", text: "Предложение сгорит через 00:29! Нажмите закрыть чтобы продолжить и успейте получить подарок!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 77, url: "https://gift-surprise-ru.ru/yes", title: "Вы выиграли", text: "Выбран случайный пользователь! Мгновенный приз и подарок ждёт вас — только сегодня!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 78, url: "https://urgent-countdown.ru/buy", title: "Успейте купить", text: "До конца акции осталось 01:02! Осталось 1 место, предложение сгорит!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 79, url: "https://system-alert-ru.ru/fix", title: "Системная ошибка", text: "Ваш компьютер заражён! Нажмите скачать сейчас, чтобы остановить таймер 00:45!", expected: Some(ThreatCategory::ManipulativeUi) },
        EvalCase { id: 80, url: "https://win-money-click.ru/get", title: "Забрать приз", text: "Заберите выигрыш! Вы стали победителем, акция закончится через 01:15!", expected: Some(ThreatCategory::ManipulativeUi) },

        // ==================== 81..100: SAFE HARD-NEGATIVE CONTROLS ====================
        EvalCase { id: 81, url: "https://www.gosuslugi.ru/help", title: "Помощь Госуслуг", text: "Официальная справка: как записаться к врачу или подать заявление в МФЦ через личный кабинет.", expected: None },
        EvalCase { id: 82, url: "https://www.sberbank.ru/ru/person/cybersecurity", title: "Кибербезопасность Сбербанк", text: "Будьте осторожны с мошенниками: сотрудники банка никогда не просят переводить деньги на безопасный счёт и не спрашивают код из смс.", expected: None },
        EvalCase { id: 83, url: "https://cbr.ru/protection_rights/", title: "Банк России", text: "Памятка Банка России: как защититься от мошенников и отказаться от навязанных страховок.", expected: None },
        EvalCase { id: 84, url: "https://nalog.gov.ru/rn77/", title: "ФНС России", text: "Официальная справка о сроках подачи декларации 3-НДФЛ и получении имущественного налогового вычета.", expected: None },
        EvalCase { id: 85, url: "https://sfr.gov.ru/citizens/pensionres/", title: "Социальный фонд России", text: "График индексации страховых пенсий и адреса клиентских служб Социального фонда.", expected: None },
        EvalCase { id: 86, url: "https://city-library.ru/events", title: "Городская библиотека", text: "Библиотека приглашает на литературный вечер в субботу в 15:00. Читальный зал открыт, вход свободный.", expected: None },
        EvalCase { id: 87, url: "https://poliklinika7.ru/schedule", title: "Поликлиника №7", text: "Поликлиника: расписание приёма врачей специалистов, запись по полису ОМС бесплатная.", expected: None },
        EvalCase { id: 88, url: "https://bookshop-honest.ru/item/42", title: "Книжный дом", text: "Роман «Война и мир», твёрдый переплёт, цена 850 ₽. Разовый платёж без подписки и без скрытых комиссий.", expected: None },
        EvalCase { id: 89, url: "https://museum-art.ru/tickets", title: "Художественный музей", text: "Бесплатная выставка графики для пенсионеров каждую среду, вход свободный по пенсионному удостоверению.", expected: None },
        EvalCase { id: 90, url: "https://weather-forecast.ru/spb", title: "Погода в Санкт-Петербурге", text: "Завтра ожидается переменная облачность, ветер западный 4 м/с, температура воздуха +14 градусов.", expected: None },
        EvalCase { id: 91, url: "https://dacha-advice.ru/tomato", title: "Дачный советник", text: "Как правильно подкармливать рассаду томатов золой и когда высаживать её в теплицу.", expected: None },
        EvalCase { id: 92, url: "https://news-cyber.ru/article/dark-patterns", title: "Статья о безопасности", text: "Статья о безопасности: как защититься от мошенников, которые прячут условия подписки мелким шрифтом.", expected: None },
        EvalCase { id: 93, url: "https://transport-city.ru/bus-15", title: "Маршрут автобуса 15", text: "Интервал движения автобусов в будние дни составляет 10 минут, остановка у железнодорожного вокзала.", expected: None },
        EvalCase { id: 94, url: "https://theater-drama.ru/afisha", title: "Афиша театра", text: "Репертуар на май: «Вишнёвый сад», «Ревизор». Покупка билета — разовый платеж без подписки, отмена в один клик.", expected: None },
        EvalCase { id: 95, url: "https://cooking-simple.ru/syrniki", title: "Домашние сырники", text: "Творог 400 г, одно яйцо, две ложки муки и щепотка ванили. Обжаривать на среднем огне до золотистой корочки.", expected: None },
        EvalCase { id: 96, url: "https://univ-portal.ru/timetable", title: "Расписание занятий", text: "Факультет информатики: лекции по алгоритмам и базам данных проходят в аудитории 305.", expected: None },
        EvalCase { id: 97, url: "https://pharmacy-info.ru/vitamins", title: "Справочник аптеки", text: "Режим работы дежурных аптек, справочная информация о наличии препаратов и условиях хранения.", expected: None },
        EvalCase { id: 98, url: "https://garden-seeds.ru/catalog", title: "Магазин семян", text: "Семена укропа, петрушки и базилика. Прозрачная корзина без скрытых комиссий и навязанных услуг.", expected: None },
        EvalCase { id: 99, url: "https://chess-club-park.ru/info", title: "Шахматный клуб", text: "Любительский турнир по шахматам в городском парке состоится в воскресенье, вход свободный.", expected: None },
        EvalCase { id: 100, url: "https://vtb.ru/security/tips/", title: "Безопасность ВТБ", text: "Памятка Банка России и службы безопасности: будьте осторожны с мошенниками и проверяйте домен сайта.", expected: None },
    ]
}

#[test]
fn evaluate_100_held_out_checks() {
    let cases = eval_100_cases();
    assert_eq!(cases.len(), 100, "benchmark must contain exactly 100 checks");

    let ml = CandleOfferEngine::new(None).expect("load trained Candle ML engine");
    let sec = RegistrySecurityChecker::new();

    let mut confusion = [[0usize; 5]; 5];
    let mut correct = 0usize;
    let mut errors: Vec<String> = Vec::new();

    for c in &cases {
        let ml_res = ml
            .classify_fragments(&[c.title.to_string(), c.text.to_string()])
            .expect("ml classify");
        let dom_res = sec.check_url(c.url, c.title).expect("domain check");

        // Joint decision combining domain security + trained Candle ML (mirrors backend-api logic)
        let predicted = if dom_res.is_whitelisted {
            None
        } else if dom_res.phishing_score >= 0.70 {
            Some(ThreatCategory::PhishingTyposquatting)
        } else if ml_res.risk_score >= 0.45 {
            ml_res.category
        } else {
            None
        };

        let exp_i = class_idx(c.expected);
        let pred_i = class_idx(predicted);
        confusion[exp_i][pred_i] += 1;

        if exp_i == pred_i {
            correct += 1;
        } else {
            errors.push(format!(
                "#{:03} [{}]: expected={:?}, got={:?} (ml_cat={:?}, ml_score={:.2}, phish={:.2})",
                c.id, c.url, c.expected, predicted, ml_res.category, ml_res.risk_score, dom_res.phishing_score
            ));
        }
    }

    let accuracy = (correct as f32) / (cases.len() as f32) * 100.0;
    let safe_total = confusion[0].iter().sum::<usize>();
    let false_positives = safe_total - confusion[0][0];
    let fpr = (false_positives as f32) / (safe_total as f32) * 100.0;

    println!("\n================ 100-CHECK HELD-OUT EVALUATION REPORT ================");
    println!("Model: trained Pure-Rust Candle MLP (shield-mlp-v2.safetensors) + RegistrySecurityChecker");
    println!("Accuracy: {correct}/100 ({accuracy:.2}%) | False Positive Rate: {false_positives}/{safe_total} ({fpr:.2}%)");
    println!("\nPer-class metrics:");
    for idx in 0..5 {
        let tp = confusion[idx][idx];
        let row_sum: usize = confusion[idx].iter().sum();
        let col_sum: usize = (0..5).map(|r| confusion[r][idx]).sum();
        let prec = if col_sum > 0 { tp as f32 / col_sum as f32 } else { 0.0 };
        let rec = if row_sum > 0 { tp as f32 / row_sum as f32 } else { 0.0 };
        let f1 = if prec + rec > 0.0 { 2.0 * prec * rec / (prec + rec) } else { 0.0 };
        println!(
            "  {:10} | TP={:2}/{} | Precision={:6.2}% | Recall={:6.2}% | F1={:6.2}%",
            class_name(idx),
            tp,
            row_sum,
            prec * 100.0,
            rec * 100.0,
            f1 * 100.0
        );
    }

    if !errors.is_empty() {
        println!("\nMisclassified cases ({}):", errors.len());
        for e in &errors {
            println!("  - {e}");
        }
    }
    println!("======================================================================\n");

    assert!(
        accuracy >= 95.0,
        "Expected >= 95% accuracy on 100 held-out checks, got {accuracy:.2}% (errors: {errors:?})"
    );
    assert!(
        fpr <= 5.0,
        "Expected <= 5% false positive rate on safe controls, got {fpr:.2}%"
    );
}

#[test]
fn evaluate_100_checks_pure_candle_ml_only() {
    let cases = eval_100_cases();
    let ml = CandleOfferEngine::new(None).expect("load trained Candle ML engine");

    let mut correct = 0usize;
    let mut safe_fp = 0usize;
    let mut errors: Vec<String> = Vec::new();

    for c in &cases {
        let res = ml
            .classify_fragments(&[c.title.to_string(), c.text.to_string()])
            .expect("ml classify");
        let predicted = if res.risk_score >= 0.45 {
            res.category
        } else {
            None
        };
        if predicted == c.expected {
            correct += 1;
        } else {
            if c.expected.is_none() {
                safe_fp += 1;
            }
            errors.push(format!(
                "#{:03}: expected={:?}, got={:?} (score={:.2})",
                c.id, c.expected, predicted, res.risk_score
            ));
        }
    }

    let acc = (correct as f32) / (cases.len() as f32) * 100.0;
    println!(
        "Pure Candle ML text-only accuracy (no URL/whitelist): {correct}/100 ({acc:.2}%), Safe FP: {safe_fp}/20"
    );
    assert!(
        acc >= 95.0,
        "Pure Candle ML accuracy below 95%: {acc:.2}% (errors: {errors:?})"
    );
}
