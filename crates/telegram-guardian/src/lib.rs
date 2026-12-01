use std::sync::OnceLock;
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use shared_types::{GuardianAlert, GuardianNotifier, RiskLevel, ShieldError, ShieldResult};
use tracing::{info, warn};

/// Configuration for the Telegram Bot API client («Цифровой внук»).
#[derive(Debug, Clone)]
pub struct TelegramGuardianConfig {
    pub bot_token: Option<String>,
    pub default_chat_id: Option<String>,
    pub api_base_url: String,
    pub timeout_secs: u64,
}

impl Default for TelegramGuardianConfig {
    fn default() -> Self {
        Self {
            bot_token: None,
            default_chat_id: None,
            api_base_url: "https://api.telegram.org".to_string(),
            timeout_secs: 8,
        }
    }
}

impl TelegramGuardianConfig {
    pub fn from_env() -> Self {
        let bot_token = std::env::var("TELEGRAM_BOT_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let default_chat_id = std::env::var("TELEGRAM_DEFAULT_CHAT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let api_base_url = std::env::var("TELEGRAM_API_BASE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.telegram.org".to_string());

        Self {
            bot_token,
            default_chat_id,
            api_base_url,
            timeout_secs: 8,
        }
    }
}

/// Pure-Rust Telegram Bot API implementation of `GuardianNotifier`.
/// Sends strictly anonymized threat notifications to a trusted relative without PII or chat history.
#[derive(Clone)]
pub struct TelegramGuardianNotifier {
    config: TelegramGuardianConfig,
    client: reqwest::Client,
}

#[derive(Debug, Serialize)]
struct SendMessageBody<'a> {
    chat_id: &'a str,
    text: String,
    parse_mode: &'static str,
    disable_web_page_preview: bool,
    reply_markup: InlineKeyboardMarkup,
}

#[derive(Debug, Serialize)]
struct InlineKeyboardMarkup {
    inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
}

#[derive(Debug, Serialize)]
struct InlineKeyboardButton {
    text: String,
    callback_data: String,
}

#[derive(Debug, Deserialize)]
struct TelegramApiResp {
    ok: bool,
    description: Option<String>,
}

impl TelegramGuardianNotifier {
    pub fn new(config: TelegramGuardianConfig) -> ShieldResult<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()
            .map_err(|e| ShieldError::Notification(format!("HTTP client init failed: {e}")))?;
        Ok(Self { config, client })
    }

    pub fn is_live_configured(&self) -> bool {
        self.config.bot_token.is_some()
    }

    pub fn default_chat_id(&self) -> Option<&str> {
        self.config.default_chat_id.as_deref()
    }

    /// Formats a calm, strictly anonymized HTML message for Telegram.
    pub fn format_alert_html(alert: &GuardianAlert) -> String {
        let (icon, risk_ru) = match alert.risk_level {
            RiskLevel::Critical => ("🚨", "КРИТИЧЕСКАЯ УГРОЗА"),
            RiskLevel::High => ("⚠️", "ВЫСОКИЙ РИСК"),
            RiskLevel::Medium => ("🟡", "ТРЕБУЕТ ВНИМАНИЯ"),
            RiskLevel::Low | RiskLevel::Safe => ("ℹ️", "ИНФОРМАЦИЯ"),
        };

        let safe_domain = escape_html(&sanitize_no_pii(&alert.domain));
        let safe_summary = escape_html(&sanitize_no_pii(&alert.summary_ru));

        format!(
            "{icon} <b>Щит-Антиловушка • «Цифровой внук»</b>\n\n\
             <b>Уровень риска:</b> {risk_ru}\n\
             <b>Сайт:</b> <code>{safe_domain}</code>\n\
             <b>Что произошло:</b> {safe_summary}\n\n\
             🛡️ <i>Кнопка оплаты временно заблокирована на период охлаждения. \
             Пожалуйста, свяжитесь с близким и помогите проверить сайт.\n\
             (Обезличенное уведомление: номера карт, паспорта и переписки не передаются.)</i>"
        )
    }

    /// Sends raw text message (used by the interactive bot runner).
    pub async fn send_plain_message(&self, chat_id: &str, html_text: &str) -> ShieldResult<()> {
        let Some(token) = &self.config.bot_token else {
            info!(chat_id = %chat_id, "Telegram dry-run (TELEGRAM_BOT_TOKEN unset): {html_text}");
            return Ok(());
        };

        let url = format!("{}/bot{token}/sendMessage", self.config.api_base_url);
        let body = serde_json::json!({
            "chat_id": chat_id,
            "text": html_text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true
        });

        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ShieldError::Notification(format!("Telegram request failed: {e}")))?;

        let status = resp.status();
        let parsed: TelegramApiResp = resp.json().await.unwrap_or(TelegramApiResp {
            ok: status.is_success(),
            description: None,
        });

        if !status.is_success() || !parsed.ok {
            return Err(ShieldError::Notification(format!(
                "Telegram API error ({status}): {}",
                parsed.description.unwrap_or_else(|| "unknown error".to_string())
            )));
        }

        Ok(())
    }
}

#[async_trait]
impl GuardianNotifier for TelegramGuardianNotifier {
    async fn notify_guardian(&self, alert: &GuardianAlert) -> ShieldResult<()> {
        let target_chat = if !alert.guardian_channel_id.trim().is_empty()
            && alert.guardian_channel_id != "default-family-channel"
        {
            Some(alert.guardian_channel_id.trim())
        } else {
            self.config.default_chat_id.as_deref()
        };

        let html = Self::format_alert_html(alert);

        let (Some(token), Some(chat_id)) = (&self.config.bot_token, target_chat) else {
            info!(
                channel = %alert.guardian_channel_id,
                domain = %alert.domain,
                risk = ?alert.risk_level,
                "Telegram Guardian dry-run (set TELEGRAM_BOT_TOKEN & chat_id for live delivery)"
            );
            return Ok(());
        };

        let url = format!("{}/bot{token}/sendMessage", self.config.api_base_url);
        let safe_domain_cb: String = alert
            .domain
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .take(48)
            .collect();

        let body = SendMessageBody {
            chat_id,
            text: html,
            parse_mode: "HTML",
            disable_web_page_preview: true,
            reply_markup: InlineKeyboardMarkup {
                inline_keyboard: vec![vec![InlineKeyboardButton {
                    text: "🚩 Пожаловаться на сайт в базу угроз".to_string(),
                    callback_data: format!("report:{safe_domain_cb}"),
                }]],
            },
        };

        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ShieldError::Notification(format!("Telegram network error: {e}")))?;

        let status = resp.status();
        let parsed: TelegramApiResp = resp.json().await.unwrap_or(TelegramApiResp {
            ok: status.is_success(),
            description: None,
        });

        if !status.is_success() || !parsed.ok {
            let desc = parsed
                .description
                .unwrap_or_else(|| "unknown Telegram API error".to_string());
            warn!(chat_id = %chat_id, "Telegram alert delivery failed: {desc}");
            return Err(ShieldError::Notification(format!(
                "Telegram API rejected alert ({status}): {desc}"
            )));
        }

        info!(chat_id = %chat_id, domain = %alert.domain, "Anonymized Telegram guardian alert sent");
        Ok(())
    }
}

/// Defense-in-depth PII sanitizer guaranteeing no card numbers, phones, or passport digits
/// ever leak into Telegram notifications.
pub fn sanitize_no_pii(input: &str) -> String {
    static CARD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static PHONE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static PASSPORT_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut out = input.to_string();
    if let Some(re) = CARD_RE
        .get_or_init(|| Regex::new(r"\b(?:\d[ \-]?){15,18}\d\b").ok())
        .as_ref()
    {
        out = re.replace_all(&out, "[КАРТА_СКРЫТА]").into_owned();
    }
    if let Some(re) = PHONE_RE
        .get_or_init(|| {
            Regex::new(r"(?:\+7|8)[\s\-\(\)]*\d{3}[\s\-\(\)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}\b").ok()
        })
        .as_ref()
    {
        out = re.replace_all(&out, "[ТЕЛЕФОН_СКРЫТ]").into_owned();
    }
    if let Some(re) = PASSPORT_RE
        .get_or_init(|| Regex::new(r"\b\d{4}\s+\d{6}\b").ok())
        .as_ref()
    {
        out = re.replace_all(&out, "[ПАСПОРТ_СКРЫТ]").into_owned();
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::routing::post;
    use axum::{Json, Router};

    use super::*;

    #[test]
    fn sanitize_strips_accidental_pii_from_alerts() {
        let alert = GuardianAlert {
            guardian_channel_id: "777".to_string(),
            domain: "trap.xyz".to_string(),
            risk_level: RiskLevel::Critical,
            summary_ru: "Попытка ввода карты 2202 2006 1234 5678 и тел +7 (999) 123-45-67".to_string(),
            timestamp_unix: 1_700_000_000,
        };
        let html = TelegramGuardianNotifier::format_alert_html(&alert);
        assert!(!html.contains("2202"));
        assert!(!html.contains("999"));
        assert!(html.contains("[КАРТА_СКРЫТА]"));
        assert!(html.contains("[ТЕЛЕФОН_СКРЫТ]"));
    }

    #[tokio::test]
    async fn delivers_alert_to_mock_telegram_api() {
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured);

        let app = Router::new().route(
            "/botTEST_TOKEN/sendMessage",
            post(move |Json(payload): Json<serde_json::Value>| async move {
                if let Ok(mut guard) = cap_clone.lock() {
                    *guard = Some(payload);
                }
                Json(serde_json::json!({ "ok": true }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let notifier = TelegramGuardianNotifier::new(TelegramGuardianConfig {
            bot_token: Some("TEST_TOKEN".to_string()),
            default_chat_id: Some("123456".to_string()),
            api_base_url: format!("http://{addr}"),
            timeout_secs: 5,
        })
        .expect("init notifier");

        let alert = GuardianAlert {
            guardian_channel_id: "987654".to_string(),
            domain: "gosuslugi-vyplaty-2026.xyz".to_string(),
            risk_level: RiskLevel::Critical,
            summary_ru: "Обнаружен фишинговый сайт с запросом паспорта.".to_string(),
            timestamp_unix: 1_700_000_000,
        };

        notifier
            .notify_guardian(&alert)
            .await
            .expect("alert delivered");

        let received = captured
            .lock()
            .expect("lock")
            .clone()
            .expect("payload captured");
        assert_eq!(received["chat_id"], "987654");
        assert!(received["text"]
            .as_str()
            .unwrap_or("")
            .contains("gosuslugi-vyplaty-2026.xyz"));
    }
}
