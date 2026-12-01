use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;
use shared_types::{
    DashboardStats, DomHeuristicSignals, GuardianAlert, GuardianNotifier, RiskLevel,
    ThreatCategory, UserTrapReport, UserTrapReportAck,
};
use telegram_guardian::{TelegramGuardianConfig, TelegramGuardianNotifier};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Deserialize)]
struct UpdatesResponse {
    ok: bool,
    #[serde(default)]
    result: Vec<TgUpdate>,
}

#[derive(Debug, Deserialize)]
struct TgUpdate {
    update_id: i64,
    message: Option<TgMessage>,
    callback_query: Option<TgCallbackQuery>,
}

#[derive(Debug, Deserialize)]
struct TgMessage {
    chat: TgChat,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TgChat {
    id: i64,
}

#[derive(Debug, Deserialize)]
struct TgCallbackQuery {
    id: String,
    data: Option<String>,
    message: Option<TgMessage>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("telegram_guardian=info")),
        )
        .init();

    let cfg = TelegramGuardianConfig::from_env();
    let Some(token) = cfg.bot_token.clone() else {
        anyhow::bail!(
            "TELEGRAM_BOT_TOKEN is required to run the interactive «Цифровой внук» bot runner."
        );
    };
    let backend_url = std::env::var("BACKEND_API_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string())
        .trim_end_matches('/')
        .to_string();

    let notifier = TelegramGuardianNotifier::new(cfg.clone())
        .map_err(|e| anyhow::anyhow!("Init Telegram client failed: {e}"))?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(35))
        .build()
        .context("Build polling HTTP client")?;

    info!("🤖 Telegram-бот «Цифровой внук» запущен (backend: {backend_url})");

    let mut offset: i64 = 0;
    loop {
        let url = format!(
            "{}/bot{token}/getUpdates?timeout=25&offset={offset}",
            cfg.api_base_url
        );
        match http.get(&url).send().await {
            Ok(resp) => {
                if let Ok(parsed) = resp.json::<UpdatesResponse>().await {
                    if parsed.ok {
                        for upd in parsed.result {
                            offset = upd.update_id + 1;
                            if let Some(msg) = upd.message {
                                handle_message(&notifier, &http, &backend_url, msg).await;
                            }
                            if let Some(cb) = upd.callback_query {
                                handle_callback(&notifier, &http, &cfg.api_base_url, &token, &backend_url, cb).await;
                            }
                        }
                    }
                }
            }
            Err(err) => {
                warn!("Telegram long-poll error: {err}; retrying in 3s");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

async fn handle_message(
    notifier: &TelegramGuardianNotifier,
    http: &reqwest::Client,
    backend_url: &str,
    msg: TgMessage,
) {
    let chat_id = msg.chat.id.to_string();
    let text = msg.text.unwrap_or_default();
    let cmd = text.split_whitespace().next().unwrap_or("");

    let reply = match cmd {
        "/start" => format!(
            "🛡️ <b>Добро пожаловать в «Цифровой внук» (Щит-Антиловушка)!</b>\n\n\
             Я буду присылать вам <b>обезличенные</b> предупреждения, если у вашего близкого \
             обнаружена попытка скрытой подписки, фишинга или опасной оплаты.\n\n\
             <b>Ваш ID канала для привязки в расширении:</b>\n\
             <code>{chat_id}</code>\n\n\
             Откройте меню расширения «Щит-Антиловушка» → Настройки защиты → вставьте этот ID в поле \
             «Цифровой внук (Telegram Chat ID)».\n\n\
             Команды: /status — статистика, /test — тестовый алерт, /help — о приватности."
        ),
        "/help" => "🔒 <b>Принцип Privacy-by-Design:</b>\n\
             • Никаких текстов переписок, паролей, номеров карт или паспортов бот не получает.\n\
             • Передаются только домен сайта, уровень риска и расшифровка условий подписки."
            .to_string(),
        "/test" => {
            let alert = GuardianAlert {
                guardian_channel_id: chat_id.clone(),
                domain: "demo-trap-1rub.xyz".to_string(),
                risk_level: RiskLevel::Critical,
                summary_ru: "Тестовое предупреждение: обнаружена скрытая подписка 1990 ₽ каждые 7 дн."
                    .to_string(),
                timestamp_unix: chrono::Utc::now().timestamp(),
            };
            if let Err(e) = notifier.notify_guardian(&alert).await {
                error!("Test alert failed: {e}");
            }
            return;
        }
        "/status" => match http.get(format!("{backend_url}/api/v1/stats")).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<DashboardStats>().await {
                Ok(stats) => format!(
                    "📊 <b>Статус защиты Щит-Антиловушка</b>\n\
                     • Проверено страниц: <b>{}</b>\n\
                     • Заблокировано угроз: <b>{}</b>\n\
                     • Сэкономлено пользователям: <b>≈ {:.0} ₽</b>",
                    stats.total_scans, stats.total_threats_blocked, stats.estimated_saved_rub
                ),
                Err(_) => "⚠️ Не удалось разобрать статистику сервера.".to_string(),
            },
            _ => "⚠️ Сервер аналитики временно недоступен.".to_string(),
        },
        _ => "Используйте /start (получить ID для привязки), /status, /test или /help.".to_string(),
    };

    if let Err(e) = notifier.send_plain_message(&chat_id, &reply).await {
        error!("Failed to reply to {chat_id}: {e}");
    }
}

async fn handle_callback(
    notifier: &TelegramGuardianNotifier,
    http: &reqwest::Client,
    api_base: &str,
    token: &str,
    backend_url: &str,
    cb: TgCallbackQuery,
) {
    let answer_url = format!("{api_base}/bot{token}/answerCallbackQuery");
    let _ = http
        .post(&answer_url)
        .json(&serde_json::json!({ "callback_query_id": cb.id }))
        .send()
        .await;

    let Some(data) = cb.data else {
        return;
    };
    let Some(domain) = data.strip_prefix("report:") else {
        return;
    };
    let Some(chat_id) = cb.message.map(|m| m.chat.id.to_string()) else {
        return;
    };

    let report = UserTrapReport {
        url: format!("https://{domain}/"),
        category: ThreatCategory::PhishingTyposquatting,
        redacted_comment: "Подтверждено доверенным родственником через бота «Цифровой внук»"
            .to_string(),
        dom_signals: DomHeuristicSignals::default(),
    };

    let msg = match http
        .post(format!("{backend_url}/api/v1/report"))
        .json(&report)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json::<UserTrapReportAck>().await {
            Ok(ack) => format!("🚩 Жалоба на <code>{domain}</code> принята: {}", ack.message_ru),
            Err(_) => format!("🚩 Жалоба на <code>{domain}</code> отправлена в базу угроз."),
        },
        _ => format!("⚠️ Не удалось отправить жалобу на <code>{domain}</code>."),
    };

    let _ = notifier.send_plain_message(&chat_id, &msg).await;
}
