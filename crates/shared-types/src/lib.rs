pub mod api;
pub mod error;
pub mod threats;
pub mod traits;

pub use api::*;
pub use error::*;
pub use threats::*;
pub use traits::*;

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
            voice_script_ru: "Страница проверена. Опасных ловушек не обнаружено.".to_string(),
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

    let voice_script_ru = format!(
        "Щит-Антиловушка предупреждает. {} Не торопитесь вводить данные карты.",
        primary_message
    );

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
