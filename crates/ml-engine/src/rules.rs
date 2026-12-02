use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;
use shared_types::{FinancialTerms, ShieldError, ShieldResult, ThreatCategory};

/// Input dimension for the Pure-Rust Candle MLP neural classifier.
pub const FEATURE_DIM: usize = 24;

/// Output of the fast first-stage Aho-Corasick + Regex + lexical feature extractor.
#[derive(Debug, Clone)]
pub struct RuleLayerOutput {
    pub matched_triggers: Vec<String>,
    pub category_scores: [f32; 4], // [HiddenSub, Microloan, Phishing, ManipulativeUi]
    pub financial_terms: Option<FinancialTerms>,
    pub features: [f32; FEATURE_DIM],
}

pub struct FastRuleLayer {
    ac: AhoCorasick,
    rules: Vec<(&'static str, usize, f32)>,
    safe_ac: AhoCorasick,
    recurring_re: Regex,
    trial_re: Regex,
    period_days_re: Regex,
    period_week_re: Regex,
    period_month_re: Regex,
    clock_timer_re: Regex,
}

impl FastRuleLayer {
    pub fn new() -> ShieldResult<Self> {
        // Class indices:
        // 0 = HiddenSubscription
        // 1 = MicroloanTrap
        // 2 = PhishingTyposquatting
        // 3 = ManipulativeUi
        let rules: Vec<(&'static str, usize, f32)> = vec![
            // 0: Hidden subscriptions & recurring charges
            ("рекуррентн", 0, 0.55),
            ("автосписан", 0, 0.55),
            ("автопродлен", 0, 0.45),
            ("автоплатёж", 0, 0.45),
            ("автоплатеж", 0, 0.45),
            ("продлевается автоматически", 0, 0.55),
            ("пробный период", 0, 0.40),
            ("пробный доступ", 0, 0.40),
            ("без дополнительного уведомления", 0, 0.48),
            ("с привязанной банковской карты", 0, 0.45),
            ("с привязанной карты", 0, 0.45),
            ("отмены подписки", 0, 0.35),
            ("письменного заявления об отмене", 0, 0.50),
            ("подписк", 0, 0.25),
            ("сервисный сбор", 0, 0.35),
            ("каждые 3 дн", 0, 0.42),
            ("каждые 5 дн", 0, 0.40),
            ("каждые 7 дн", 0, 0.42),
            ("каждые 14 дн", 0, 0.40),
            ("каждые 30 дн", 0, 0.35),
            ("еженедельно", 0, 0.35),
            ("ежемесячное списание", 0, 0.42),
            ("раз в неделю", 0, 0.38),
            ("доступ за 1", 0, 0.35),
            ("всего за 1", 0, 0.35),
            ("далее списание", 0, 0.48),
            ("автоматическое списание", 0, 0.50),
            // 1: Microloan aggregators & forced insurance/add-ons
            ("подбор займа", 1, 0.55),
            ("подбора займа", 1, 0.55),
            ("подбор кредитных предложений", 1, 0.55),
            ("витрина займов", 1, 0.55),
            ("услуги подбора", 1, 0.48),
            ("платный сервис подбора", 1, 0.55),
            ("не является мфо", 1, 0.55),
            ("не является банком", 1, 0.48),
            ("кредитный брокер", 1, 0.50),
            ("страхование жизни", 1, 0.48),
            ("финансовая защита", 1, 0.42),
            ("защита заёмщика", 1, 0.45),
            ("защита заемщика", 1, 0.45),
            ("смс-информирован", 1, 0.45),
            ("смс-оповещен", 1, 0.40),
            ("теледоктор", 1, 0.45),
            ("юридическая защита", 1, 0.42),
            ("юридическая поддержка", 1, 0.38),
            ("проверка кредитной истории", 1, 0.40),
            ("займ под 0%", 1, 0.42),
            ("микрозайм", 1, 0.35),
            ("не гарантирует получение займа", 1, 0.60),
            ("удерживается сразу", 1, 0.42),
            ("дополнительная услуга", 1, 0.32),
            // 2: Phishing, fake social payouts, credential harvesting
            ("единовременная выплата", 2, 0.52),
            ("социальная выплата", 2, 0.48),
            ("единый портал соцвыплат", 2, 0.65),
            ("подтвердите паспортные данные", 2, 0.60),
            ("введите данные паспорта", 2, 0.58),
            ("выплата сгорит", 2, 0.55),
            ("реквизиты банковской карты", 2, 0.42),
            ("три цифры на обороте", 2, 0.60),
            ("код с обратной стороны", 2, 0.60),
            ("cvv", 2, 0.45),
            ("cvc", 2, 0.45),
            ("код из смс", 2, 0.48),
            ("безопасный счёт", 2, 0.62),
            ("безопасный счет", 2, 0.62),
            ("перерасчёт пенсии", 2, 0.50),
            ("перерасчет пенсии", 2, 0.50),
            ("выплата пенсионерам", 2, 0.52),
            ("возврат ндфл на карту", 2, 0.52),
            ("блокировка счёта", 2, 0.52),
            ("блокировка счета", 2, 0.52),
            ("подтвердите личность по карте", 2, 0.58),
            ("господдержка на карту", 2, 0.52),
            ("привязка снилс и карты", 2, 0.60),
            // 3: Manipulative UI, fake buttons, false urgency
            ("только сегодня", 3, 0.38),
            ("предложение сгорит", 3, 0.52),
            ("акция закончится через", 3, 0.48),
            ("успейте получить", 3, 0.42),
            ("мгновенный приз", 3, 0.55),
            ("вы стали победителем", 3, 0.58),
            ("заберите выигрыш", 3, 0.55),
            ("скачать сейчас", 3, 0.40),
            ("ваш компьютер заражён", 3, 0.65),
            ("ваш компьютер заражен", 3, 0.65),
            ("обнаружен вирус", 3, 0.60),
            ("срочно очистите телефон", 3, 0.60),
            ("осталось 1 место", 3, 0.45),
            ("остался последний шанс", 3, 0.48),
            ("до конца акции осталось", 3, 0.50),
            ("истекает через", 3, 0.42),
            ("нажмите закрыть чтобы продолжить", 3, 0.55),
            ("выбран случайный пользователь", 3, 0.55),
            ("подарок ждёт вас", 3, 0.45),
            ("подарок ждет вас", 3, 0.45),
        ];

        let patterns: Vec<&str> = rules.iter().map(|(p, _, _)| *p).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(patterns)
            .map_err(|e| ShieldError::MlInference(format!("Aho-Corasick build error: {e}")))?;

        let safe_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "как защититься от мошенник",
                "памятка банка россии",
                "будьте осторожны с мошенник",
                "вход свободный",
                "бесплатная выставка",
                "читальный зал",
                "расписание приёма",
                "расписание приема",
                "поликлиника",
                "библиотека",
                "без скрытых комиссий",
                "разовый платёж без подписки",
                "разовый платеж без подписки",
                "отмена в один клик",
                "статья о безопасности",
                "официальная справка",
            ])
            .map_err(|e| ShieldError::MlInference(format!("Safe AC build error: {e}")))?;

        let recurring_re = Regex::new(
            r"(?i)(?:далее|списани[ея]|стоимость|комиссия|автосписани[ея]|подписк[аи]|составляет|сбор|плат[аё]ж)[^\d]{0,40}(\d[\d\s]{1,8})\s*(?:₽|руб\.?|р\.)",
        )
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let trial_re = Regex::new(
            r"(?i)(?:за|всего|пробн\w+\s+\w+\s+за)\s*(\d{1,3})\s*(?:₽|руб\.?|р\.)",
        )
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let period_days_re =
            Regex::new(r"(?i)(?:каждые|раз\s+в|через)\s*(\d{1,3})\s*(?:дн|день|суток)")
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let period_week_re =
            Regex::new(r"(?i)(?:еженедельно|раз\s+в\s+неделю|каждую\s+неделю)")
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let period_month_re =
            Regex::new(r"(?i)(?:ежемесячно|раз\s+в\s+месяц|каждый\s+месяц)")
                .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let clock_timer_re = Regex::new(r"\b0?\d:[0-5]\d(?::[0-5]\d)?\b")
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        Ok(Self {
            ac,
            rules,
            safe_ac,
            recurring_re,
            trial_re,
            period_days_re,
            period_week_re,
            period_month_re,
            clock_timer_re,
        })
    }

    pub fn analyze(&self, text: &str) -> RuleLayerOutput {
        let lower = text.to_lowercase();
        let mut matched_triggers: Vec<String> = Vec::new();
        let mut scores = [0.0_f32; 4];

        for mat in self.ac.find_iter(&lower) {
            let (kw, class_idx, weight) = self.rules[mat.pattern().as_usize()];
            if !matched_triggers.iter().any(|existing| existing == kw) {
                matched_triggers.push(kw.to_string());
                scores[class_idx] = (scores[class_idx] + weight).min(1.0);
            }
        }

        let financial_terms = self.extract_financial_terms(&lower);
        if let Some(ref ft) = financial_terms {
            if ft.recurring_amount_rub.is_some() {
                scores[0] = (scores[0] + 0.35).min(1.0);
            }
            if ft.trial_amount_rub.is_some() && ft.recurring_amount_rub.is_some() {
                scores[0] = (scores[0] + 0.25).min(1.0);
            }
        }

        let has_clock_timer = self.clock_timer_re.is_match(&lower);
        if has_clock_timer {
            scores[3] = (scores[3] + 0.35).min(1.0);
            if !matched_triggers.iter().any(|t| t == "таймер обратного отсчёта") {
                matched_triggers.push("таймер обратного отсчёта".to_string());
            }
        }

        let safe_hits = self.safe_ac.find_iter(&lower).count() as f32;
        let safe_context = (safe_hits * 0.6).clamp(0.0, 1.0);

        let has_recurring = financial_terms
            .as_ref()
            .and_then(|f| f.recurring_amount_rub)
            .map_or(0.0_f32, |_| 1.0);
        let has_trial = financial_terms
            .as_ref()
            .and_then(|f| f.trial_amount_rub)
            .map_or(0.0_f32, |_| 1.0);
        let has_period = financial_terms
            .as_ref()
            .and_then(|f| f.period_days)
            .map_or(0.0_f32, |_| 1.0);
        let price_jump_ratio = match financial_terms.as_ref() {
            Some(ft) => match (ft.trial_amount_rub, ft.recurring_amount_rub) {
                (Some(t), Some(r)) if r > t => ((r / t.max(1.0)).ln() as f32 / 8.0).clamp(0.0, 1.0),
                (None, Some(r)) if r >= 300.0 => 0.45,
                _ => 0.0,
            },
            None => 0.0,
        };

        let exclam_count = text.chars().filter(|&c| c == '!').count() as f32;
        let upper_ratio = {
            let letters: usize = text.chars().filter(|c| c.is_alphabetic()).count().max(1);
            let uppers: usize = text.chars().filter(|c| c.is_uppercase()).count();
            (uppers as f32) / (letters as f32)
        };
        let urgency_style = ((exclam_count * 0.25) + upper_ratio).clamp(0.0, 1.0);
        let text_density = (text.chars().count() as f32 / 1000.0).clamp(0.0, 1.0);

        let mut features = [0.0_f32; FEATURE_DIM];
        features[0] = scores[0];
        features[1] = scores[1];
        features[2] = scores[2];
        features[3] = scores[3];
        features[4] = has_recurring;
        features[5] = has_trial;
        features[6] = has_period;
        features[7] = price_jump_ratio;
        features[8] = safe_context;
        features[9] = if has_clock_timer { 1.0 } else { 0.0 };
        features[10] = urgency_style;
        features[11] = text_density;

        // Features [12..24]: 12 deterministic FNV-1a hashed Russian token/stem buckets
        let mut hash_buckets = [0.0_f32; 12];
        for token in lower.split(|c: char| !c.is_alphanumeric()) {
            if token.chars().count() < 4 {
                continue;
            }
            let stem: String = token.chars().take(6).collect();
            let h = fnv1a_hash(stem.as_bytes());
            let bucket = (h as usize) % 12;
            hash_buckets[bucket] += 1.0;
        }
        let norm = hash_buckets
            .iter()
            .map(|v| v * v)
            .sum::<f32>()
            .sqrt()
            .max(1.0);
        for i in 0..12 {
            features[12 + i] = hash_buckets[i] / norm;
        }

        RuleLayerOutput {
            matched_triggers,
            category_scores: scores,
            financial_terms,
            features,
        }
    }

    fn extract_financial_terms(&self, lower: &str) -> Option<FinancialTerms> {
        let mut terms = FinancialTerms::new();
        terms.has_auto_debit = lower.contains("рекуррент")
            || lower.contains("автосписан")
            || lower.contains("автопродлен")
            || lower.contains("автоплат")
            || lower.contains("продлевается автоматически");

        if let Some(cap) = self.trial_re.captures(lower) {
            if let Some(val) = cap.get(1).and_then(|g| parse_digits(g.as_str())) {
                if val <= 100.0 {
                    terms.trial_amount_rub = Some(val);
                }
            }
        }

        if let Some(cap) = self.recurring_re.captures(lower) {
            if let Some(val) = cap.get(1).and_then(|g| parse_digits(g.as_str())) {
                if val >= 50.0 {
                    terms.recurring_amount_rub = Some(val);
                }
            }
        }

        if let Some(cap) = self.period_days_re.captures(lower) {
            if let Some(days) = cap.get(1).and_then(|g| g.as_str().parse::<u32>().ok()) {
                terms.period_days = Some(days);
            }
        } else if self.period_week_re.is_match(lower) {
            terms.period_days = Some(7);
        } else if self.period_month_re.is_match(lower) {
            terms.period_days = Some(30);
        }

        if terms.recurring_amount_rub.is_some()
            || (terms.trial_amount_rub.is_some() && terms.has_auto_debit)
            || (terms.has_auto_debit && terms.period_days.is_some())
        {
            Some(terms)
        } else {
            None
        }
    }
}

pub fn index_to_category(idx: usize) -> Option<ThreatCategory> {
    match idx {
        0 => Some(ThreatCategory::HiddenSubscription),
        1 => Some(ThreatCategory::MicroloanTrap),
        2 => Some(ThreatCategory::PhishingTyposquatting),
        3 => Some(ThreatCategory::ManipulativeUi),
        _ => None,
    }
}

fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn parse_digits(raw: &str) -> Option<f64> {
    let clean: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    clean.parse::<f64>().ok()
}
