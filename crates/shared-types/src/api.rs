use serde::{Deserialize, Serialize};

use crate::threats::{
    CoolingOffPolicy, DetectedThreat, DomHeuristicSignals, FinancialTerms, PiiRedactionStats,
    RiskLevel, ThreatCategory,
};

/// Anonymized page snapshot sent from the browser extension (after strict client-side PII masking).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzeRequest {
    /// Page URL (query string stripped of sensitive tokens when needed).
    pub url: String,
    /// Document title (PII-redacted).
    pub page_title: String,
    /// Anonymized text fragments of offers, disclaimers, checkboxes, and buttons.
    pub redacted_text_fragments: Vec<String>,
    /// DOM/CSS heuristic signals extracted locally in WASM.
    pub dom_signals: DomHeuristicSignals,
    /// Count of PII items masked prior to leaving the browser.
    pub pii_stats: PiiRedactionStats,
    /// Optional local threats already found offline by the WASM engine.
    #[serde(default)]
    pub local_threats: Vec<DetectedThreat>,
    /// Optional anonymized Telegram guardian channel ID («Цифровой внук» — v2 B2C).
    #[serde(default)]
    pub guardian_channel_id: Option<String>,
}

/// Output of the domain security / phishing / typosquatting checker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainSecurityReport {
    pub domain: String,
    pub registrable_domain: String,
    pub is_whitelisted: bool,
    pub is_blacklisted: bool,
    pub is_typosquatting: bool,
    pub imitated_brand: Option<String>,
    pub edit_distance: Option<usize>,
    pub suspicious_tld: bool,
    pub phishing_score: f32,
    pub notes_ru: Vec<String>,
}

/// Output of the ML + rule-based offer text classifier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlClassificationResult {
    pub category: Option<ThreatCategory>,
    pub risk_score: f32,
    pub matched_triggers: Vec<String>,
    pub financial_terms: Option<FinancialTerms>,
    pub model_name: String,
    pub used_neural_layer: bool,
}

/// Full analysis verdict returned by `backend-api` (or synthesized offline by `extension-wasm`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzeResponse {
    pub request_hash: String,
    pub overall_risk: RiskLevel,
    pub risk_score: f32,
    pub cached: bool,
    pub domain_report: Option<DomainSecurityReport>,
    pub ml_result: Option<MlClassificationResult>,
    pub threats: Vec<DetectedThreat>,
    pub cooling_off: CoolingOffPolicy,
    /// Unix timestamp in seconds.
    pub analyzed_at_unix: i64,
}

/// Stored incident log entry (no PII).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub id: String,
    pub domain: String,
    pub url_hash: String,
    pub primary_category: ThreatCategory,
    pub risk_level: RiskLevel,
    pub risk_score: f32,
    pub summary_ru: String,
    pub recurring_amount_rub: Option<f64>,
    pub period_days: Option<u32>,
    pub created_at_unix: i64,
}

/// Aggregated statistics for a single threat category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryCount {
    pub category: ThreatCategory,
    pub label_ru: String,
    pub count: u64,
}

/// Aggregated risk profile for a single domain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainRiskSummary {
    pub domain: String,
    pub incident_count: u64,
    pub max_risk: RiskLevel,
    pub avg_risk_score: f32,
    pub last_seen_unix: i64,
}

/// Real-time analytics payload consumed by `dashboard-leptos`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardStats {
    pub total_scans: u64,
    pub total_threats_blocked: u64,
    pub estimated_saved_rub: f64,
    pub cache_hit_rate: f32,
    pub by_category: Vec<CategoryCount>,
    pub top_risky_domains: Vec<DomainRiskSummary>,
    pub recent_incidents: Vec<IncidentRecord>,
}

/// Automated ML moderation outcome for crowdsourced trap reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationStatus {
    /// Confirmed by ML/quorum and immediately promoted to global dynamic blacklist.
    AutoApproved,
    /// Queued for additional signals or human moderation.
    QueuedForMlReview,
    /// Rejected because the domain belongs to a verified official whitelist.
    RejectedWhitelisted,
}

impl ModerationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoApproved => "auto_approved",
            Self::QueuedForMlReview => "queued_for_ml_review",
            Self::RejectedWhitelisted => "rejected_whitelisted",
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::AutoApproved => "Одобрено ИИ (в чёрном списке)",
            Self::QueuedForMlReview => "На проверке ИИ",
            Self::RejectedWhitelisted => "Отклонено (белый список)",
        }
    }
}

/// Crowdsourced user report («Пожаловаться на ловушку» — v2 B2C).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserTrapReport {
    pub url: String,
    pub category: ThreatCategory,
    pub redacted_comment: String,
    pub dom_signals: DomHeuristicSignals,
}

/// Acknowledgement for crowdsourced report submission with ML moderation verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserTrapReportAck {
    pub report_id: String,
    pub status: String,
    #[serde(default)]
    pub moderation_score: f32,
    #[serde(default)]
    pub blacklisted_domain: Option<String>,
    pub message_ru: String,
}

/// Stored crowdsourced report record shown in the analytics dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrowdsourcedReportRecord {
    pub id: String,
    pub domain: String,
    pub category: ThreatCategory,
    pub redacted_comment: String,
    pub status: ModerationStatus,
    pub moderation_score: f32,
    pub created_at_unix: i64,
}

/// B2B Headless Scanner API audit request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRequest {
    pub url: String,
    #[serde(default)]
    pub use_headless_browser: bool,
}

/// Request to send a test anonymized alert to «Цифровой внук» Telegram channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianTestRequest {
    pub guardian_channel_id: String,
}

/// Response for Telegram guardian test alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianTestResponse {
    pub delivered: bool,
    pub mode: String,
    pub message_ru: String,
}

/// Accessibility local TTS synthesis request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TtsRequest {
    pub text: String,
    #[serde(default = "default_voice_rate")]
    pub rate: f32,
}

fn default_voice_rate() -> f32 {
    0.9
}

/// Extension user preferences stored in `browser.storage.local` / `chrome.storage.local`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionSettings {
    pub enabled: bool,
    pub backend_url: String,
    pub use_backend_api: bool,
    pub cooling_off_seconds: u32,
    pub auto_uncheck_addons: bool,
    pub voice_alerts_enabled: bool,
    pub high_contrast_banner: bool,
    #[serde(default = "default_voice_rate")]
    pub voice_rate: f32,
    #[serde(default)]
    pub large_text_mode: bool,
    #[serde(default)]
    pub guardian_channel_id: String,
}

impl Default for ExtensionSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            backend_url: "http://127.0.0.1:8080".to_string(),
            use_backend_api: true,
            cooling_off_seconds: 60,
            auto_uncheck_addons: true,
            voice_alerts_enabled: false,
            high_contrast_banner: true,
            voice_rate: 0.9,
            large_text_mode: false,
            guardian_channel_id: String::new(),
        }
    }
}
