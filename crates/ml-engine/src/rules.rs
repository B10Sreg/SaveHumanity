use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;
use shared_types::{FinancialTerms, ShieldError, ShieldResult, ThreatCategory};

/// Output of the fast first-stage Aho-Corasick + Regex layer.
#[derive(Debug, Clone)]
pub struct RuleLayerOutput {
    pub matched_triggers: Vec<String>,
    pub category_scores: [f32; 4], // [HiddenSub, Microloan, Phishing, ManipulativeUi]
    pub financial_terms: Option<FinancialTerms>,
}

pub struct FastRuleLayer {
    ac: AhoCorasick,
    rules: Vec<(&'static str, usize, f32)>,
    recurring_re: Regex,
    trial_re: Regex,
    period_days_re: Regex,
    period_week_re: Regex,
    period_month_re: Regex,
}

impl FastRuleLayer {
    pub fn new() -> ShieldResult<Self> {
        // Class indices:
        // 0 = HiddenSubscription
        // 1 = MicroloanTrap
        // 2 = PhishingTyposquatting
        // 3 = ManipulativeUi
        let rules: Vec<(&'static str, usize, f32)> = vec![
            // Hidden subscriptions
            ("рекуррентн", 0, 0.55),
            ("автосписан", 0, 0.55),
            ("автопродлен", 0, 0.45),
            ("пробный период", 0, 0.40),
            ("без дополнительного уведомления", 0, 0.45),
            ("с привязанной банковской карты", 0, 0.45),
            ("отмены подписки", 0, 0.35),
            ("подписк", 0, 0.25),
            ("каждые 7 дн", 0, 0.40),
            ("каждые 5 дн", 0, 0.40),
            ("еженедельно", 0, 0.35),
            // Microloan traps & forced insurance
            ("подбор займа", 1, 0.55),
            ("подбора займа", 1, 0.55),
            ("услуги подбора", 1, 0.45),
            ("не является мфо", 1, 0.50),
            ("страхование жизни", 1, 0.45),
            ("смс-информирован", 1, 0.40),
            ("теледоктор", 1, 0.40),
            ("юридическая защита", 1, 0.35),
            ("займ под 0%", 1, 0.40),
            ("одобрено", 1, 0.25),
            ("не гарантирует получение займа", 1, 0.55),
            // Phishing / social benefits bait
            ("единовременная выплата", 2, 0.50),
            ("социальная выплата", 2, 0.45),
            ("единый портал соцвыплат", 2, 0.60),
            ("подтвердите паспортные данные", 2, 0.55),
            ("выплата сгорит", 2, 0.55),
            ("реквизиты банковской карты", 2, 0.40),
            ("cvv", 2, 0.40),
            // Manipulative UI / false urgency
            ("только сегодня", 3, 0.35),
            ("предложение сгорит", 3, 0.50),
            ("успейте получить", 3, 0.40),
            ("мгновенный приз", 3, 0.50),
            ("акция закончится через", 3, 0.45),
            ("скачать сейчас", 3, 0.35),
        ];

        let patterns: Vec<&str> = rules.iter().map(|(p, _, _)| *p).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(patterns)
            .map_err(|e| ShieldError::MlInference(format!("Aho-Corasick build error: {e}")))?;

        let recurring_re = Regex::new(
            r"(?i)(?:далее|списани[ея]|стоимость|комиссия|автосписани[ея]|подписк[аи]|составляет)[^\d]{0,36}(\d[\d\s]{1,8})\s*(?:₽|руб\.?|р\.)",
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

        Ok(Self {
            ac,
            rules,
            recurring_re,
            trial_re,
            period_days_re,
            period_week_re,
            period_month_re,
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

        RuleLayerOutput {
            matched_triggers,
            category_scores: scores,
            financial_terms,
        }
    }

    fn extract_financial_terms(&self, lower: &str) -> Option<FinancialTerms> {
        let mut terms = FinancialTerms::new();
        terms.has_auto_debit = lower.contains("рекуррент")
            || lower.contains("автосписан")
            || lower.contains("автопродлен");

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

fn parse_digits(raw: &str) -> Option<f64> {
    let clean: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    clean.parse::<f64>().ok()
}
