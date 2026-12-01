pub mod api;
pub mod error;
pub mod threats;
pub mod traits;

pub use api::*;
pub use error::*;
pub use threats::*;
pub use traits::*;

/// Accessible plain-Russian voice alert formatter for visually impaired and elderly users.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainRussianVoiceFormatter;

impl VoiceAlertFormatter for PlainRussianVoiceFormatter {
    fn format_voice_script(&self, threats: &[DetectedThreat], cooling_off_seconds: u32) -> String {
        if threats.is_empty() {
            return "Щит-Антиловушка проверил страницу. Опасных ловушек не обнаружено.".to_string();
        }

        let mut parts: Vec<String> = Vec::new();
        parts.push("Внимание! Говорит голосовой помощник Щит-Антиловушка.".to_string());

        for threat in threats.iter().take(3) {
            if let Some(ft) = &threat.financial_terms {
                if let Some(recurring) = ft.recurring_amount_rub {
                    let rec_str = format_rub(recurring);
                    let trial_prefix = match ft.trial_amount_rub {
                        Some(t) => format!(
                            "Вам предлагают пробный вход за {} рублей, но на самом деле ",
                            format_rub(t)
                        ),
                        None => "На странице спрятано автосписание: ".to_string(),
                    };
                    let period_suffix = match ft.period_days {
                        Some(7) => "каждую неделю".to_string(),
                        Some(30) => "каждый месяц".to_string(),
                        Some(d) => format!("каждые {d} дней"),
                        None => "регулярно".to_string(),
                    };
                    parts.push(format!(
                        "{trial_prefix}с вашей карты будут списывать {rec_str} рублей {period_suffix}."
                    ));
                    continue;
                }
            }

            match threat.category {
                ThreatCategory::PhishingTyposquatting => {
                    parts.push(format!(
                        "Опасность поддельного сайта! {} Ни в коем случае не вводите номер паспорта, СНИЛС и код с обратной стороны карты.",
                        threat.summary_ru
                    ));
                }
                ThreatCategory::MicroloanTrap => {
                    parts.push(format!(
                        "Найдены навязанные платные услуги. {} Мы уже сняли лишние галочки за вас.",
                        threat.summary_ru
                    ));
                }
                ThreatCategory::ManipulativeUi => {
                    parts.push(
                        "На странице есть ложный таймер срочности или обманные кнопки. Не торопитесь нажимать на яркие кнопки и крестики."
                            .to_string(),
                    );
                }
                ThreatCategory::HiddenSubscription => {
                    parts.push(threat.summary_ru.clone());
                }
            }
        }

        if cooling_off_seconds > 0 {
            parts.push(format!(
                "Кнопки оплаты временно заблокированы на {cooling_off_seconds} секунд для вашей безопасности. Пожалуйста, не спешите и посоветуйтесь с близкими."
            ));
        }

        parts.join(" ")
    }
}

/// Builds a calm, plain-Russian cooling-off policy and voice script from detected threats.
pub fn build_cooling_off_policy(
    threats: &[DetectedThreat],
    overall_risk: RiskLevel,
    configured_cooling_off_seconds: u32,
) -> CoolingOffPolicy {
    if threats.is_empty() || overall_risk <= RiskLevel::Low {
        return CoolingOffPolicy {
            enabled: false,
            duration_seconds: 0,
            lock_payment_buttons: false,
            uncheck_addons: false,
            banner_title_ru: "Страница проверена".to_string(),
            banner_message_ru: "Опасных ловушек не обнаружено.".to_string(),
            voice_script_ru: PlainRussianVoiceFormatter.format_voice_script(&[], 0),
        };
    }

    let base_duration = overall_risk.recommended_cooling_off_seconds();
    let duration_seconds = configured_cooling_off_seconds.clamp(60, 120).max(base_duration);

    let recurring_terms = threats
        .iter()
        .find_map(|t| t.financial_terms.as_ref())
        .filter(|ft| ft.recurring_amount_rub.is_some());

    let primary_message = if let Some(terms) = recurring_terms {
        let amount = terms.recurring_amount_rub.unwrap_or(0.0);
        let amount_str = format_rub(amount);
        match terms.period_days {
            Some(days) => format!(
                "Осторожно! С вас будут списывать {amount_str} ₽ каждые {days} дн. Подождите {duration_seconds} секунд или посоветуйтесь с близкими."
            ),
            None => format!(
                "Осторожно! Найдено регулярное автосписание на сумму {amount_str} ₽. Подождите {duration_seconds} секунд или посоветуйтесь с близкими."
            ),
        }
    } else if let Some(first) = threats.first() {
        format!(
            "Осторожно! {} Подождите {} секунд или посоветуйтесь с близкими.",
            first.summary_ru, duration_seconds
        )
    } else {
        format!(
            "Осторожно! На странице обнаружены признаки ловушки. Подождите {duration_seconds} секунд или посоветуйтесь с близкими."
        )
    };

    let banner_title_ru = match overall_risk {
        RiskLevel::Critical => "Внимание! Обнаружена опасная ловушка".to_string(),
        RiskLevel::High => "Осторожно! Высокий риск скрытых списаний или обмана".to_string(),
        _ => "Проверьте условия перед оплатой".to_string(),
    };

    let voice_script_ru =
        PlainRussianVoiceFormatter.format_voice_script(threats, duration_seconds);

    CoolingOffPolicy {
        enabled: true,
        duration_seconds,
        lock_payment_buttons: overall_risk >= RiskLevel::Medium,
        uncheck_addons: true,
        banner_title_ru,
        banner_message_ru: primary_message,
        voice_script_ru,
    }
}

/// Formats a ruble amount without unnecessary decimal zeros.
pub fn format_rub(amount: f64) -> String {
    if (amount.fract()).abs() < 0.005 {
        format!("{}", amount.round() as i64)
    } else {
        format!("{:.2}", amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooling_off_formats_recurring_subscription_message() {
        let threat = DetectedThreat {
            category: ThreatCategory::HiddenSubscription,
            risk_level: RiskLevel::Critical,
            confidence: 0.95,
            summary_ru: "Обнаружена скрытая регулярная подписка.".to_string(),
            evidence: "1 ₽, далее 1990 ₽ каждые 7 дней".to_string(),
            element_hint: Some(".fine-print".to_string()),
            financial_terms: Some(FinancialTerms {
                trial_amount_rub: Some(1.0),
                recurring_amount_rub: Some(1990.0),
                period_days: Some(7),
                has_auto_debit: true,
                currency: "₽".to_string(),
            }),
        };

        let policy = build_cooling_off_policy(&[threat], RiskLevel::Critical, 60);
        assert!(policy.enabled);
        assert!(policy.lock_payment_buttons);
        assert_eq!(policy.duration_seconds, 120);
        assert!(policy.banner_message_ru.contains("1990 ₽"));
        assert!(policy.banner_message_ru.contains("7 дн."));
        assert!(policy.voice_script_ru.contains("1990 рублей каждую неделю"));
        assert!(policy.voice_script_ru.contains("120 секунд"));
    }

    #[test]
    fn analyze_request_roundtrips_json() {
        let req = AnalyzeRequest {
            url: "https://example-trap.ru/pay".to_string(),
            page_title: "Оформление доступа".to_string(),
            redacted_text_fragments: vec!["Доступ за 1 ₽, далее 1990 ₽ каждые 7 дней".to_string()],
            dom_signals: DomHeuristicSignals {
                prechecked_addons_count: 2,
                prechecked_addon_labels: vec!["Страховка".to_string()],
                fine_print_blocks_count: 1,
                min_offer_font_size_px: Some(8.5),
                min_offer_contrast_ratio: Some(1.8),
                fake_ui_elements_count: 0,
                urgency_timer_detected: true,
                sensitive_form_detected: true,
            },
            pii_stats: PiiRedactionStats {
                cards_redacted: 1,
                phones_redacted: 1,
                ..Default::default()
            },
            local_threats: vec![],
            guardian_channel_id: Some("123456789".to_string()),
        };

        let json = serde_json::to_string(&req).expect("serialize AnalyzeRequest");
        let parsed: AnalyzeRequest =
            serde_json::from_str(&json).expect("deserialize AnalyzeRequest");
        assert_eq!(req, parsed);
    }

    #[test]
    fn risk_level_from_score_thresholds() {
        assert_eq!(RiskLevel::from_score(0.05), RiskLevel::Safe);
        assert_eq!(RiskLevel::from_score(0.25), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(0.50), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(0.75), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(0.92), RiskLevel::Critical);
    }
}
