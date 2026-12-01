use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::api::{
    AnalyzeResponse, DomainSecurityReport, MlClassificationResult, UserTrapReport,
    UserTrapReportAck,
};
use crate::error::ShieldResult;
use crate::threats::{DetectedThreat, RiskLevel};

/// Domain & phishing security analyzer interface.
pub trait DomainSecurityChecker: Send + Sync {
    fn check_url(&self, raw_url: &str, page_title: &str) -> ShieldResult<DomainSecurityReport>;
}

/// Two-stage ML / rules offer classifier interface.
pub trait OfferClassifier: Send + Sync {
    fn classify_fragments(&self, fragments: &[String]) -> ShieldResult<MlClassificationResult>;
}

/// Anonymized alert payload for the v2+ Telegram bot «Цифровой внук».
/// Strictly contains NO chat text, NO PII, and NO credentials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardianAlert {
    pub guardian_channel_id: String,
    pub domain: String,
    pub risk_level: RiskLevel,
    pub summary_ru: String,
    pub timestamp_unix: i64,
}

/// v2+ B2C extensibility trait: sends anonymized alerts to a trusted relative (e.g. Telegram bot).
#[async_trait]
pub trait GuardianNotifier: Send + Sync {
    async fn notify_guardian(&self, alert: &GuardianAlert) -> ShieldResult<()>;
}

/// v2+ B2C extensibility trait: crowdsourced trap database («Пожаловаться на ловушку»).
#[async_trait]
pub trait CrowdsourcedThreatRepository: Send + Sync {
    async fn submit_report(&self, report: &UserTrapReport) -> ShieldResult<UserTrapReportAck>;
}

/// Report produced by the v2+ B2B Headless Scanner API (`chromiumoxide` / `fantoccini`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteAuditReport {
    pub target_url: String,
    pub verdict: AnalyzeResponse,
    pub audited_at_unix: i64,
    pub recommendations_ru: Vec<String>,
}

/// v2+ B2B extensibility trait: headless website auditor for banks, marketplaces, and regulators.
#[async_trait]
pub trait HeadlessSiteAuditor: Send + Sync {
    async fn audit_url(&self, target_url: &str) -> ShieldResult<SiteAuditReport>;
}

/// v2+ Accessibility extensibility trait: produces calm plain-Russian voice scripts for TTS.
pub trait VoiceAlertFormatter: Send + Sync {
    fn format_voice_script(&self, threats: &[DetectedThreat], cooling_off_seconds: u32) -> String;
}
