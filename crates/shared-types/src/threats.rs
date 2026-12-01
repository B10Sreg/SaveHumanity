use serde::{Deserialize, Serialize};

/// The four core MVP threat classes targeted by «Щит-Антиловушка».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    /// Hidden recurring subscriptions (e.g., "1 RUB trial -> 1990 RUB every 7 days").
    HiddenSubscription,
    /// Micro-loan aggregators, pre-checked insurance/SMS add-ons, paid loan matching.
    MicroloanTrap,
    /// Phishing & typosquatting (fake Gosuslugi, banks, social benefit portals).
    PhishingTyposquatting,
    /// Manipulative UI: fake Close/Download buttons, high z-index traps, false urgency timers.
    ManipulativeUi,
}

impl ThreatCategory {
    /// Human-readable Russian title for banners and dashboards.
    pub fn display_name_ru(self) -> &'static str {
        match self {
            Self::HiddenSubscription => "Скрытая регулярная подписка",
            Self::MicroloanTrap => "Навязанные услуги / агрегатор займов",
            Self::PhishingTyposquatting => "Подозрение на фишинг или поддельный сайт",
            Self::ManipulativeUi => "Манипулятивный интерфейс (ловушка внимания)",
        }
    }
}

/// Overall assessed risk severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Converts a normalized risk score (0.0..=1.0) into a discrete `RiskLevel`.
    pub fn from_score(score: f32) -> Self {
        if score >= 0.85 {
            Self::Critical
        } else if score >= 0.65 {
            Self::High
        } else if score >= 0.40 {
            Self::Medium
        } else if score >= 0.15 {
            Self::Low
        } else {
            Self::Safe
        }
    }

    /// Recommended cooling-off duration in seconds before allowing payment submission.
    pub fn recommended_cooling_off_seconds(self) -> u32 {
        match self {
            Self::Safe | Self::Low => 0,
            Self::Medium => 60,
            Self::High => 90,
            Self::Critical => 120,
        }
    }

    /// Plain-Russian label for accessibility banners.
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Safe => "Безопасно",
            Self::Low => "Низкий риск",
            Self::Medium => "Требует внимания",
            Self::High => "Высокий риск",
            Self::Critical => "Опасная ловушка",
        }
    }
}

/// Extracted financial terms found in an offer or fine print.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct FinancialTerms {
    /// Promotional / trial price (e.g., 1.0 RUB).
    pub trial_amount_rub: Option<f64>,
    /// Real recurring charge amount (e.g., 1990.0 RUB).
    pub recurring_amount_rub: Option<f64>,
    /// Billing interval in days (e.g., 5, 7, 14, 30).
    pub period_days: Option<u32>,
    /// Whether explicit recurring / auto-debit language was detected.
    pub has_auto_debit: bool,
    /// Currency symbol/code (defaults to "₽").
    pub currency: String,
}

impl FinancialTerms {
    pub fn new() -> Self {
        Self {
            currency: "₽".to_string(),
            ..Self::default()
        }
    }

    pub fn has_hidden_charge(&self) -> bool {
        self.recurring_amount_rub.is_some() || self.has_auto_debit
    }
}

/// A single detected threat with human-readable explanation and evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedThreat {
    pub category: ThreatCategory,
    pub risk_level: RiskLevel,
    /// Confidence in 0.0..=1.0.
    pub confidence: f32,
    /// Short, plain-language explanation in Russian.
    pub summary_ru: String,
    /// Redacted snippet or technical evidence that triggered detection.
    pub evidence: String,
    /// Optional CSS selector or DOM hint to highlight on the page.
    pub element_hint: Option<String>,
    /// Extracted financial conditions if applicable.
    pub financial_terms: Option<FinancialTerms>,
}

/// Statistics on PII redacted client-side before any network transmission.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiRedactionStats {
    pub cards_redacted: u32,
    pub phones_redacted: u32,
    pub passports_redacted: u32,
    pub emails_redacted: u32,
    pub names_redacted: u32,
    pub inn_snils_redacted: u32,
}

impl PiiRedactionStats {
    pub fn total_redacted(&self) -> u32 {
        self.cards_redacted
            + self.phones_redacted
            + self.passports_redacted
            + self.emails_redacted
            + self.names_redacted
            + self.inn_snils_redacted
    }
}

/// Concrete DOM/CSS heuristic signals extracted locally in WASM.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DomHeuristicSignals {
    /// Count of pre-checked dangerous checkboxes automatically unchecked by the extension.
    pub prechecked_addons_count: u32,
    /// Labels of pre-checked checkboxes (PII-redacted).
    pub prechecked_addon_labels: Vec<String>,
    /// Count of suspicious fine-print / low-contrast text blocks with billing keywords.
    pub fine_print_blocks_count: u32,
    /// Smallest detected font size (px) among billing/offer disclosures.
    pub min_offer_font_size_px: Option<f32>,
    /// Lowest detected WCAG contrast ratio among billing/offer disclosures.
    pub min_offer_contrast_ratio: Option<f32>,
    /// Count of high z-index / fake close / deceptive CTA elements detected.
    pub fake_ui_elements_count: u32,
    /// Whether a false urgency countdown timer was found.
    pub urgency_timer_detected: bool,
    /// Whether the page requests sensitive payment/identity data (card, passport, CVV).
    pub sensitive_form_detected: bool,
}

/// Cooling-off UI policy returned to the browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoolingOffPolicy {
    pub enabled: bool,
    pub duration_seconds: u32,
    pub lock_payment_buttons: bool,
    pub uncheck_addons: bool,
    pub banner_title_ru: String,
    pub banner_message_ru: String,
    pub voice_script_ru: String,
}
