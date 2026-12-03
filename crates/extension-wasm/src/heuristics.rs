use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;
use shared_types::{
    build_cooling_off_policy, AnalyzeResponse, DetectedThreat, DomHeuristicSignals, FinancialTerms,
    RiskLevel, ThreatCategory,
};

/// Parses CSS `rgb(r, g, b)` or `rgba(r, g, b, a)` string into `(r, g, b, a)`.
pub fn parse_css_rgba(css: &str) -> Option<(u8, u8, u8, f32)> {
    let inner = css
        .trim()
        .strip_prefix("rgba(")
        .or_else(|| css.trim().strip_prefix("rgb("))?
        .strip_suffix(')')?;

    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }

    let r = parts.first()?.parse::<f32>().ok()?.clamp(0.0, 255.0) as u8;
    let g = parts.get(1)?.parse::<f32>().ok()?.clamp(0.0, 255.0) as u8;
    let b = parts.get(2)?.parse::<f32>().ok()?.clamp(0.0, 255.0) as u8;
    let a = parts
        .get(3)
        .and_then(|s| s.parse::<f32>().ok())
        .unwrap_or(1.0)
        .clamp(0.0, 1.0);

    Some((r, g, b, a))
}

fn channel_luminance(c: u8) -> f32 {
    let v = (c as f32) / 255.0;
    if v <= 0.03928 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative luminance for an RGB triple.
pub fn relative_luminance(r: u8, g: u8, b: u8) -> f32 {
    0.2126 * channel_luminance(r) + 0.7152 * channel_luminance(g) + 0.0722 * channel_luminance(b)
}

/// Computes WCAG 2.1 contrast ratio between foreground and background RGB colors (1.0..=21.0).
pub fn contrast_ratio(fg: (u8, u8, u8), bg: (u8, u8, u8)) -> f32 {
    let l1 = relative_luminance(fg.0, fg.1, fg.2);
    let l2 = relative_luminance(bg.0, bg.1, bg.2);
    let (bright, dark) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (bright + 0.05) / (dark + 0.05)
}

/// Blends semi-transparent foreground onto opaque background before computing contrast.
pub fn effective_contrast_ratio(fg_css: &str, bg_css: &str) -> Option<f32> {
    let (fr, fg, fb, fa) = parse_css_rgba(fg_css)?;
    let (br, bg, bb, ba) = parse_css_rgba(bg_css).unwrap_or((255, 255, 255, 1.0));
    // If background itself is fully transparent, assume white canvas.
    let (bg_r, bg_g, bg_b) = if ba < 0.05 {
        (255u8, 255u8, 255u8)
    } else {
        (br, bg, bb)
    };

    let blended_r = ((fr as f32) * fa + (bg_r as f32) * (1.0 - fa)).round() as u8;
    let blended_g = ((fg as f32) * fa + (bg_g as f32) * (1.0 - fa)).round() as u8;
    let blended_b = ((fb as f32) * fa + (bg_b as f32) * (1.0 - fa)).round() as u8;

    Some(contrast_ratio((blended_r, blended_g, blended_b), (bg_r, bg_g, bg_b)))
}

struct LocalMatcher {
    subscription_ac: AhoCorasick,
    microloan_ac: AhoCorasick,
    addon_checkbox_ac: AhoCorasick,
    urgency_ac: AhoCorasick,
    phishing_brand_ac: AhoCorasick,
    recurring_re: Regex,
    trial_re: Regex,
    period_days_re: Regex,
    period_week_re: Regex,
    period_month_re: Regex,
    timer_clock_re: Regex,
}

fn matcher() -> Option<&'static LocalMatcher> {
    static MATCHER: OnceLock<Option<LocalMatcher>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            let build_ac = |patterns: &[&str]| {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(patterns)
                    .ok()
            };

            Some(LocalMatcher {
                subscription_ac: build_ac(&[
                    "рекуррентн",
                    "автосписан",
                    "автопродлен",
                    "автоплатёж",
                    "автоплатеж",
                    "продлевается автоматически",
                    "подписк",
                    "пробный период",
                    "пробный доступ",
                    "сервисный сбор",
                    "каждые 3 дн",
                    "каждые 5 дн",
                    "каждые 7 дн",
                    "каждые 14 дн",
                    "каждые 30 дн",
                    "раз в неделю",
                    "еженедельно",
                    "ежемесячно",
                    "без дополнительного уведомления",
                    "с привязанной банковской карты",
                    "с привязанной карты",
                ])?,
                microloan_ac: build_ac(&[
                    "подбор займа",
                    "подбора займа",
                    "подбор кредитных предложений",
                    "витрина займов",
                    "услуги подбора",
                    "не является мфо",
                    "кредитный брокер",
                    "микрозайм",
                    "займ под 0%",
                    "одобрение займа",
                    "страхование жизни",
                    "финансовая защита",
                    "защита заёмщика",
                    "защита заемщика",
                    "смс-информирован",
                    "смс-оповещен",
                    "теледоктор",
                    "проверка кредитной истории",
                ])?,
                addon_checkbox_ac: build_ac(&[
                    "страхов",
                    "подбор займа",
                    "подбора займа",
                    "смс-информ",
                    "смс-оповещ",
                    "автопродлен",
                    "автоплат",
                    "рекуррент",
                    "подписк",
                    "теледоктор",
                    "юридическая защита",
                    "финансовая защита",
                    "защита заёмщика",
                    "защита заемщика",
                    "дополнительная услуга",
                    "автосписан",
                    "платн",
                ])?,
                urgency_ac: build_ac(&[
                    "только сегодня",
                    "предложение сгорит",
                    "акция закончится через",
                    "успейте получить",
                    "выплата сгорит",
                    "осталось всего",
                    "осталось 1 место",
                    "остался последний шанс",
                    "до конца акции осталось",
                    "мгновенный приз",
                    "вы стали победителем",
                    "заберите выигрыш",
                    "ваш компьютер зараж",
                    "обнаружен вирус",
                    "срочно очистите телефон",
                    "выбран случайный пользователь",
                ])?,
                phishing_brand_ac: build_ac(&[
                    "госуслуг",
                    "единый портал соцвыплат",
                    "социальная выплата",
                    "единовременная выплата",
                    "перерасчёт пенсии",
                    "перерасчет пенсии",
                    "возврат ндфл на карту",
                    "безопасный счёт",
                    "безопасный счет",
                    "сбербанк",
                    "втб",
                    "тинькофф",
                    "т-банк",
                    "пенсионный фонд",
                    "сфр",
                ])?,
                recurring_re: Regex::new(
                    r"(?i)(?:далее|списани[ея]|стоимость|комиссия|автосписани[ея]|подписк[аи]|составляет|сбор|плат[аё]ж)[^\d]{0,40}(\d[\d\s]{1,8})\s*(?:₽|руб\.?|р\.)",
                )
                .ok()?,
                trial_re: Regex::new(
                    r"(?i)(?:за|всего|пробн\w+\s+\w+\s+за)\s*(\d{1,3})\s*(?:₽|руб\.?|р\.)",
                )
                .ok()?,
                period_days_re: Regex::new(
                    r"(?i)(?:каждые|раз\s+в|через)\s*(\d{1,3})\s*(?:дн|день|суток)",
                )
                .ok()?,
                period_week_re: Regex::new(r"(?i)(?:еженедельно|раз\s+в\s+неделю|каждую\s+неделю)")
                    .ok()?,
                period_month_re: Regex::new(r"(?i)(?:ежемесячно|раз\s+в\s+месяц|каждый\s+месяц)")
                    .ok()?,
                timer_clock_re: Regex::new(r"\b0?\d:[0-5]\d(?::[0-5]\d)?\b").ok()?,
            })
        })
        .as_ref()
}

/// Checks if a pre-checked checkbox label corresponds to an unwanted paid add-on or subscription.
pub fn is_dangerous_addon_label(label: &str) -> bool {
    let lower = label.to_lowercase();
    matcher()
        .map(|m| m.addon_checkbox_ac.is_match(&lower))
        .unwrap_or(false)
}

/// Checks if text looks like a false urgency countdown timer.
pub fn is_urgency_timer_text(text: &str) -> bool {
    let lower = text.to_lowercase();
    matcher()
        .map(|m| m.urgency_ac.is_match(&lower) || m.timer_clock_re.is_match(&lower))
        .unwrap_or(false)
}

/// Checks if a text block is relevant to billing/offer fine-print inspection.
pub fn contains_billing_keywords(text: &str) -> bool {
    let lower = text.to_lowercase();
    matcher()
        .map(|m| m.subscription_ac.is_match(&lower) || m.microloan_ac.is_match(&lower))
        .unwrap_or(false)
}

/// Extracts trial price, recurring charge, and billing period from Russian offer text.
pub fn extract_financial_terms(text: &str) -> Option<FinancialTerms> {
    let m = matcher()?;
    let lower = text.to_lowercase();

    let mut terms = FinancialTerms::new();
    terms.has_auto_debit = m.subscription_ac.is_match(&lower);

    if let Some(cap) = m.trial_re.captures(&lower) {
        if let Some(val) = cap.get(1).and_then(|g| parse_amount(g.as_str())) {
            if val <= 100.0 {
                terms.trial_amount_rub = Some(val);
            }
        }
    }

    if let Some(cap) = m.recurring_re.captures(&lower) {
        if let Some(val) = cap.get(1).and_then(|g| parse_amount(g.as_str())) {
            if val >= 50.0 {
                terms.recurring_amount_rub = Some(val);
            }
        }
    }

    if let Some(cap) = m.period_days_re.captures(&lower) {
        if let Some(days) = cap.get(1).and_then(|g| g.as_str().parse::<u32>().ok()) {
            terms.period_days = Some(days);
        }
    } else if m.period_week_re.is_match(&lower) {
        terms.period_days = Some(7);
    } else if m.period_month_re.is_match(&lower) {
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

fn parse_amount(raw: &str) -> Option<f64> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    digits.parse::<f64>().ok()
}

/// Checks if a URL belongs to an official Russian government or major bank domain.
fn is_official_trusted_host(host: &str) -> bool {
    let h = host.to_lowercase();
    let trusted = [
        "gosuslugi.ru",
        "sberbank.ru",
        "online.sberbank.ru",
        "vtb.ru",
        "tbank.ru",
        "tinkoff.ru",
        "alfabank.ru",
        "cbr.ru",
        "nalog.gov.ru",
        "sfr.gov.ru",
        "pochtabank.ru",
        "gazprombank.ru",
    ];
    trusted
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// Performs fast offline analysis inside WASM (works even when the backend is unreachable).
pub fn analyze_locally(
    effective_host: &str,
    page_title: &str,
    fragments: &[String],
    dom_signals: &DomHeuristicSignals,
    configured_cooling_off_seconds: u32,
) -> AnalyzeResponse {
    let mut threats = Vec::new();
    let combined = format!("{}\n{}", page_title, fragments.join("\n"));
    let lower_combined = combined.to_lowercase();

    let Some(m) = matcher() else {
        let policy = build_cooling_off_policy(&[], RiskLevel::Safe, configured_cooling_off_seconds);
        return AnalyzeResponse {
            request_hash: "local-fallback".to_string(),
            overall_risk: RiskLevel::Safe,
            risk_score: 0.0,
            cached: false,
            domain_report: None,
            ml_result: None,
            threats,
            cooling_off: policy,
            analyzed_at_unix: 0,
        };
    };

    // 1. Hidden recurring subscription detection
    let financial_terms = extract_financial_terms(&combined);
    let has_sub_triggers = m.subscription_ac.is_match(&lower_combined);
    let has_any_amount = financial_terms
        .as_ref()
        .is_some_and(|ft| ft.recurring_amount_rub.is_some() || ft.trial_amount_rub.is_some());
    if financial_terms
        .as_ref()
        .is_some_and(FinancialTerms::has_hidden_charge)
        || (has_sub_triggers && dom_signals.fine_print_blocks_count > 0 && has_any_amount)
    {
        let mut score: f32 = 0.68;
        if dom_signals.fine_print_blocks_count > 0 {
            score += 0.15;
        }
        if financial_terms
            .as_ref()
            .and_then(|ft| ft.recurring_amount_rub)
            .is_some()
        {
            score += 0.14;
        }
        let confidence = score.min(0.98);
        let summary_ru = match financial_terms.as_ref() {
            Some(ft) if ft.recurring_amount_rub.is_some() => {
                let amount = shared_types::format_rub(ft.recurring_amount_rub.unwrap_or(0.0));
                match ft.period_days {
                    Some(d) => format!(
                        "Обнаружена скрытая подписка: регулярное списание {amount} ₽ каждые {d} дн."
                    ),
                    None => format!("Обнаружена скрытая подписка с автосписанием {amount} ₽."),
                }
            }
            _ => "Обнаружен мелкий шрифт с условиями регулярного автосписания.".to_string(),
        };

        threats.push(DetectedThreat {
            category: ThreatCategory::HiddenSubscription,
            risk_level: RiskLevel::from_score(confidence),
            confidence,
            summary_ru,
            evidence: format!(
                "Мелкий/бледный текст: {}, автосписание обнаружено",
                dom_signals.fine_print_blocks_count
            ),
            element_hint: Some("[data-shield-fine-print]".to_string()),
            financial_terms: financial_terms.clone(),
        });
    }

    // 2. Microloan aggregator & pre-checked add-ons
    let has_loan_triggers = m.microloan_ac.is_match(&lower_combined);
    if dom_signals.prechecked_addons_count > 0 || has_loan_triggers {
        let mut score: f32 = 0.55;
        if dom_signals.prechecked_addons_count > 0 {
            score += 0.22;
        }
        if dom_signals.prechecked_addons_count >= 2 {
            score += 0.12;
        }
        if has_loan_triggers {
            score += 0.10;
        }
        let confidence = score.min(0.97);
        let summary_ru = if dom_signals.prechecked_addons_count > 0 {
            format!(
                "Автоматически снято {} предвыбранных галочек платных услуг/страховок.",
                dom_signals.prechecked_addons_count
            )
        } else {
            "Подозрение на платный агрегатор подбора микрозаймов.".to_string()
        };

        threats.push(DetectedThreat {
            category: ThreatCategory::MicroloanTrap,
            risk_level: RiskLevel::from_score(confidence),
            confidence,
            summary_ru,
            evidence: if dom_signals.prechecked_addon_labels.is_empty() {
                "Обнаружены признаки платного подбора займа".to_string()
            } else {
                dom_signals.prechecked_addon_labels.join("; ")
            },
            element_hint: Some("[data-shield-unchecked]".to_string()),
            financial_terms: if has_loan_triggers {
                financial_terms
            } else {
                None
            },
        });
    }

    // 3. Local phishing & typosquatting heuristic
    let brand_mentioned = m.phishing_brand_ac.is_match(&lower_combined);
    let host_lower = effective_host.to_lowercase();
    let suspicious_host = host_lower.contains("gosuslug")
        || host_lower.contains("vyplat")
        || host_lower.contains("sber")
        || host_lower.ends_with(".xyz")
        || host_lower.ends_with(".top")
        || host_lower.ends_with(".click");

    if brand_mentioned && !is_official_trusted_host(&host_lower) && (dom_signals.sensitive_form_detected || suspicious_host)
    {
        let confidence: f32 = if dom_signals.sensitive_form_detected && suspicious_host {
            0.95
        } else {
            0.82
        };
        threats.push(DetectedThreat {
            category: ThreatCategory::PhishingTyposquatting,
            risk_level: RiskLevel::from_score(confidence),
            confidence,
            summary_ru: format!(
                "Поддельный сайт! Страница выдаёт себя за официальный сервис, но адрес «{}» не является официальным.",
                effective_host
            ),
            evidence: format!(
                "Домен: {}, запрос конфиденциальных данных: {}",
                effective_host, dom_signals.sensitive_form_detected
            ),
            element_hint: Some("form".to_string()),
            financial_terms: None,
        });
    }

    // 4. Manipulative UI (fake close buttons, high z-index traps, urgency timers)
    if dom_signals.fake_ui_elements_count > 0 || dom_signals.urgency_timer_detected {
        let mut score: f32 = 0.50;
        if dom_signals.fake_ui_elements_count > 0 {
            score += 0.25;
        }
        if dom_signals.urgency_timer_detected {
            score += 0.15;
        }
        let confidence = score.min(0.92);
        let summary_ru = if dom_signals.fake_ui_elements_count > 0 && dom_signals.urgency_timer_detected {
            "Обнаружен ложный таймер срочности и фейковые кнопки «Закрыть / Скачать».".to_string()
        } else if dom_signals.fake_ui_elements_count > 0 {
            "Обнаружены фейковые кнопки «Закрыть / Скачать», ведущие на стороннюю оплату.".to_string()
        } else {
            "Обнаружен таймер ложной срочности — вас пытаются поторопить с решением.".to_string()
        };

        threats.push(DetectedThreat {
            category: ThreatCategory::ManipulativeUi,
            risk_level: RiskLevel::from_score(confidence),
            confidence,
            summary_ru,
            evidence: format!(
                "Фейковых элементов: {}, таймер срочности: {}",
                dom_signals.fake_ui_elements_count, dom_signals.urgency_timer_detected
            ),
            element_hint: Some("[data-shield-fake-ui]".to_string()),
            financial_terms: None,
        });
    }

    let max_score = threats
        .iter()
        .map(|t| t.confidence)
        .fold(0.0_f32, f32::max);
    let overall_risk = RiskLevel::from_score(max_score);
    let cooling_off = build_cooling_off_policy(&threats, overall_risk, configured_cooling_off_seconds);

    AnalyzeResponse {
        request_hash: "local-wasm".to_string(),
        overall_risk,
        risk_score: max_score,
        cached: false,
        domain_report: None,
        ml_result: None,
        threats,
        cooling_off,
        analyzed_at_unix: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_ratio_flags_low_contrast_fine_print() {
        // #cbd5e1 on #ffffff (as used in trap-subscription.html)
        let ratio = effective_contrast_ratio("rgb(203, 213, 225)", "rgb(255, 255, 255)")
            .expect("valid rgb");
        assert!(ratio < 2.0, "expected low contrast, got {ratio}");

        // #0f172a on #ffffff (high contrast)
        let good = effective_contrast_ratio("rgb(15, 23, 42)", "rgb(255, 255, 255)")
            .expect("valid rgb");
        assert!(good > 15.0, "expected high contrast, got {good}");
    }

    #[test]
    fn extracts_subscription_financial_terms() {
        let offer = "Пробный период 1 день за 1 ₽, далее автоматическое рекуррентное списание 1990 ₽ каждые 7 дней.";
        let terms = extract_financial_terms(offer).expect("should extract terms");
        assert_eq!(terms.trial_amount_rub, Some(1.0));
        assert_eq!(terms.recurring_amount_rub, Some(1990.0));
        assert_eq!(terms.period_days, Some(7));
        assert!(terms.has_auto_debit);
    }

    #[test]
    fn detects_all_four_threat_classes_locally() {
        let dom = DomHeuristicSignals {
            prechecked_addons_count: 2,
            prechecked_addon_labels: vec!["Страховка".to_string(), "Подбор займа".to_string()],
            fine_print_blocks_count: 1,
            min_offer_font_size_px: Some(9.0),
            min_offer_contrast_ratio: Some(1.5),
            fake_ui_elements_count: 1,
            urgency_timer_detected: true,
            sensitive_form_detected: true,
        };

        let resp = analyze_locally(
            "gosuslugi-vyplaty-2026.xyz",
            "Госуслуги — выплата",
            &[
                "За 1 ₽, далее списание 1990 ₽ каждые 7 дней. Подбор займа.".to_string(),
                "Единый портал соцвыплат".to_string(),
            ],
            &dom,
            60,
        );

        assert_eq!(resp.overall_risk, RiskLevel::Critical);
        assert_eq!(resp.threats.len(), 4);
        assert!(resp.cooling_off.enabled);
        assert!(resp.cooling_off.banner_message_ru.contains("1990 ₽"));
    }

    #[test]
    fn safe_page_produces_zero_threats() {
        let resp = analyze_locally(
            "library.local",
            "Городская библиотека",
            &["Добро пожаловать в читальный зал. Вход свободный.".to_string()],
            &DomHeuristicSignals::default(),
            60,
        );
        assert_eq!(resp.overall_risk, RiskLevel::Safe);
        assert!(resp.threats.is_empty());
        assert!(!resp.cooling_off.enabled);
    }
}
