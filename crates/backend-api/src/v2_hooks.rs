use async_trait::async_trait;
use shared_types::{GuardianAlert, GuardianNotifier, ShieldResult};
use tracing::info;

/// v2+ Ready adapter for the «Цифровой внук» Telegram guardian notification bot.
/// Strictly logs/forwards anonymized domain + risk summaries with ZERO PII.
pub struct LoggingGuardianNotifier;

#[async_trait]
impl GuardianNotifier for LoggingGuardianNotifier {
    async fn notify_guardian(&self, alert: &GuardianAlert) -> ShieldResult<()> {
        info!(
            channel = %alert.guardian_channel_id,
            domain = %alert.domain,
            risk = ?alert.risk_level,
            "v2 guardian alert dispatched (anonymized): {}",
            alert.summary_ru
        );
        Ok(())
    }
}
