use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use security_checker::RegistrySecurityChecker;
use serde::Serialize;
use sha2::{Digest, Sha256};
use shared_types::{
    build_cooling_off_policy, AnalyzeRequest, AnalyzeResponse, AuditRequest,
    CrowdsourcedReportRecord, DetectedThreat, DomainSecurityChecker, DomainSecurityReport,
    GuardianAlert, GuardianNotifier, GuardianTestRequest, GuardianTestResponse,
    HeadlessSiteAuditor, IncidentRecord, ModerationStatus, OfferClassifier, RiskLevel,
    SiteAuditReport, ThreatCategory, TtsRequest, UserTrapReport, UserTrapReportAck,
};
use site_auditor::ShieldSiteAuditor;
use telegram_guardian::TelegramGuardianNotifier;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::{info, warn};
use uuid::Uuid;

use crate::cache::VerdictCache;
use crate::storage::{extract_domain, hash_str, IncidentStore};
use crate::tts::synthesize_russian_wav;

#[derive(Clone)]
pub struct AppState {
    pub security_checker: Arc<RegistrySecurityChecker>,
    pub offer_classifier: Arc<dyn OfferClassifier>,
    pub site_auditor: Arc<dyn HeadlessSiteAuditor>,
    pub store: Arc<dyn IncidentStore>,
    pub cache: Arc<dyn VerdictCache>,
    pub guardian_notifier: Arc<TelegramGuardianNotifier>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    storage: &'static str,
    cache: &'static str,
    telegram_guardian_live: bool,
    blacklisted_domains_count: usize,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/analyze", post(analyze_handler))
        .route("/api/v1/stats", get(stats_handler))
        .route("/api/v1/report", post(report_handler))
        .route("/api/v1/reports", get(reports_list_handler))
        .route("/api/v1/domains/{domain}", get(domain_lookup_handler))
        // v2 B2C Systemic Mobile/Router Filter Lists (AdGuard / Pi-hole / Hosts)
        .route("/api/v1/blocklist.txt", get(blocklist_adguard_handler))
        .route("/api/v1/blocklist/hosts", get(blocklist_hosts_handler))
        // v2 B2B Public Scanner API / Headless Auditor (JSON & PDF)
        .route("/api/v1/audit", post(audit_json_handler))
        .route("/api/v1/audit/pdf", post(audit_pdf_handler))
        // v2 B2C Telegram Guardian «Цифровой внук» test endpoint
        .route("/api/v1/guardian/test", post(guardian_test_handler))
        // v2 Accessibility Local Russian TTS (WAV)
        .route("/api/v1/tts", post(tts_handler))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "shield-anti-dark-patterns-api",
        version: "0.2.0",
        storage: state.store.backend_name(),
        cache: state.cache.backend_name(),
        telegram_guardian_live: state.guardian_notifier.is_live_configured(),
        blacklisted_domains_count: state.security_checker.blacklisted_domains().len(),
    })
}

async fn analyze_handler(
    State(state): State<AppState>,
    Json(req): Json<AnalyzeRequest>,
) -> impl IntoResponse {
    let request_hash = compute_request_hash(&req);

    if let Some(cached) = state.cache.get(&request_hash).await {
        let _ = state.store.record_scan(None).await;
        return (StatusCode::OK, Json(cached)).into_response();
    }

    let domain_report = if req.url.trim().is_empty() {
        None
    } else {
        match state.security_checker.check_url(&req.url, &req.page_title) {
            Ok(rep) => Some(rep),
            Err(err) => {
                warn!("Domain security check failed: {err}");
                None
            }
        }
    };

    let ml_result = match state
        .offer_classifier
        .classify_fragments(&req.redacted_text_fragments)
    {
        Ok(res) => Some(res),
        Err(err) => {
            warn!("Offer classifier error: {err}");
            None
        }
    };

    let mut threats: Vec<DetectedThreat> = req.local_threats.clone();

    if let Some(ref rep) = domain_report {
        if rep.phishing_score >= 0.45 {
            let summary_ru = rep
                .notes_ru
                .first()
                .cloned()
                .unwrap_or_else(|| format!("Подозрительный домен «{}».", rep.domain));
            let already_has_phishing = threats
                .iter()
                .any(|t| t.category == ThreatCategory::PhishingTyposquatting);

            if !already_has_phishing {
                threats.push(DetectedThreat {
                    category: ThreatCategory::PhishingTyposquatting,
                    risk_level: RiskLevel::from_score(rep.phishing_score),
                    confidence: rep.phishing_score,
                    summary_ru,
                    evidence: rep.notes_ru.join(" | "),
                    element_hint: Some("form".to_string()),
                    financial_terms: None,
                });
            } else if let Some(existing) = threats
                .iter_mut()
                .find(|t| t.category == ThreatCategory::PhishingTyposquatting)
            {
                existing.confidence = existing.confidence.max(rep.phishing_score);
                existing.risk_level = RiskLevel::from_score(existing.confidence);
                if !rep.notes_ru.is_empty() {
                    existing.summary_ru = rep.notes_ru[0].clone();
                }
            }
        }
    }

    if let Some(ref ml) = ml_result {
        if let Some(cat) = ml.category {
            if ml.risk_score >= 0.40 {
                let summary_ru = match (&ml.financial_terms, cat) {
                    (Some(ft), ThreatCategory::HiddenSubscription)
                        if ft.recurring_amount_rub.is_some() =>
                    {
                        let amt = shared_types::format_rub(ft.recurring_amount_rub.unwrap_or(0.0));
                        match ft.period_days {
                            Some(d) => format!(
                                "ИИ выявил скрытую подписку: списание {amt} ₽ каждые {d} дн."
                            ),
                            None => {
                                format!("ИИ выявил скрытое регулярное автосписание на {amt} ₽.")
                            }
                        }
                    }
                    (_, ThreatCategory::MicroloanTrap) => {
                        "ИИ выявил навязанные платные услуги подбора микрозайма или страховку."
                            .to_string()
                    }
                    (_, ThreatCategory::ManipulativeUi) => {
                        "ИИ выявил манипулятивные формулировки срочности или ложные кнопки."
                            .to_string()
                    }
                    _ => format!("ИИ обнаружил угрозу: {}.", cat.display_name_ru()),
                };

                if let Some(existing) = threats.iter_mut().find(|t| t.category == cat) {
                    existing.confidence = existing.confidence.max(ml.risk_score);
                    existing.risk_level = RiskLevel::from_score(existing.confidence);
                    if existing.financial_terms.is_none() {
                        existing.financial_terms = ml.financial_terms.clone();
                    }
                } else {
                    threats.push(DetectedThreat {
                        category: cat,
                        risk_level: RiskLevel::from_score(ml.risk_score),
                        confidence: ml.risk_score,
                        summary_ru,
                        evidence: format!(
                            "Модель: {}, триггеры: {}",
                            ml.model_name,
                            ml.matched_triggers.join(", ")
                        ),
                        element_hint: None,
                        financial_terms: ml.financial_terms.clone(),
                    });
                }
            }
        }
    }

    threats.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let max_score = threats
        .iter()
        .map(|t| t.confidence)
        .fold(0.0_f32, f32::max);
    let overall_risk = RiskLevel::from_score(max_score);
    let cooling_off = build_cooling_off_policy(&threats, overall_risk, 60);
    let now = chrono::Utc::now().timestamp();

    let response = AnalyzeResponse {
        request_hash: request_hash.clone(),
        overall_risk,
        risk_score: max_score,
        cached: false,
        domain_report: domain_report.clone(),
        ml_result,
        threats: threats.clone(),
        cooling_off: cooling_off.clone(),
        analyzed_at_unix: now,
    };

    let incident = if overall_risk >= RiskLevel::Medium {
        let primary = threats.first();
        let domain = domain_report
            .as_ref()
            .map(|r| r.domain.clone())
            .unwrap_or_else(|| extract_domain(&req.url));
        let terms = threats.iter().find_map(|t| t.financial_terms.as_ref());

        let rec = IncidentRecord {
            id: Uuid::new_v4().to_string(),
            domain: domain.clone(),
            url_hash: hash_str(&req.url),
            primary_category: primary
                .map(|t| t.category)
                .unwrap_or(ThreatCategory::HiddenSubscription),
            risk_level: overall_risk,
            risk_score: max_score,
            summary_ru: cooling_off.banner_message_ru.clone(),
            recurring_amount_rub: terms.and_then(|t| t.recurring_amount_rub),
            period_days: terms.and_then(|t| t.period_days),
            created_at_unix: now,
        };

        // v2 B2C «Цифровой внук»: send anonymized Telegram alert on High/Critical threats
        if overall_risk >= RiskLevel::High {
            let channel = req
                .guardian_channel_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    state
                        .guardian_notifier
                        .default_chat_id()
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "default-family-channel".to_string());

            let alert = GuardianAlert {
                guardian_channel_id: channel,
                domain,
                risk_level: overall_risk,
                summary_ru: cooling_off.banner_message_ru.clone(),
                timestamp_unix: now,
            };
            let notifier = Arc::clone(&state.guardian_notifier);
            tokio::spawn(async move {
                if let Err(err) = notifier.notify_guardian(&alert).await {
                    warn!("Guardian alert delivery error: {err}");
                }
            });
        }

        Some(rec)
    } else {
        None
    };

    if let Err(err) = state.store.record_scan(incident).await {
        warn!("Failed to record scan: {err}");
    }

    state.cache.set(&request_hash, &response, 300).await;

    (StatusCode::OK, Json(response)).into_response()
}

async fn stats_handler(State(state): State<AppState>) -> impl IntoResponse {
    let hit_rate = state.cache.hit_rate();
    match state.store.dashboard_stats(hit_rate).await {
        Ok(stats) => (StatusCode::OK, Json(stats)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

/// Crowdsourced trap reporting («Пожаловаться на ловушку») with automatic ML moderation.
async fn report_handler(
    State(state): State<AppState>,
    Json(report): Json<UserTrapReport>,
) -> impl IntoResponse {
    let domain_check = state
        .security_checker
        .check_url(&report.url, &report.redacted_comment)
        .ok();

    let domain = domain_check
        .as_ref()
        .map(|d| d.registrable_domain.clone())
        .unwrap_or_else(|| extract_domain(&report.url));

    // Reject attempts to poison official whitelisted domains (Gosuslugi, major banks)
    if domain_check.as_ref().is_some_and(|d| d.is_whitelisted) {
        match state
            .store
            .save_moderated_report(&report, &domain, ModerationStatus::RejectedWhitelisted, 0.0)
            .await
        {
            Ok(rec) => {
                return (
                    StatusCode::CREATED,
                    Json(UserTrapReportAck {
                        report_id: rec.id,
                        status: ModerationStatus::RejectedWhitelisted.as_str().to_string(),
                        moderation_score: 0.0,
                        blacklisted_domain: None,
                        message_ru: format!(
                            "Домен «{domain}» входит в проверенный белый список официальных сервисов."
                        ),
                    }),
                )
                    .into_response();
            }
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorBody {
                        error: err.to_string(),
                    }),
                )
                    .into_response();
            }
        }
    }

    // Score report using Candle ML + domain security + DOM signals + community quorum
    let ml_score = state
        .offer_classifier
        .classify_fragments(&[report.redacted_comment.clone()])
        .map(|m| m.risk_score)
        .unwrap_or(0.0);

    let dom_score: f32 = {
        let mut s = 0.0_f32;
        if report.dom_signals.fine_print_blocks_count > 0 {
            s += 0.45;
        }
        if report.dom_signals.prechecked_addons_count > 0 {
            s += 0.40;
        }
        if report.dom_signals.fake_ui_elements_count > 0 {
            s += 0.40;
        }
        if report.dom_signals.urgency_timer_detected {
            s += 0.20;
        }
        if report.dom_signals.sensitive_form_detected {
            s += 0.25;
        }
        s.min(0.95)
    };

    let sec_score = domain_check.as_ref().map(|d| d.phishing_score).unwrap_or(0.0);
    let prior_reports = state
        .store
        .count_reports_for_domain(&domain)
        .await
        .unwrap_or(0);
    let quorum_bonus = if prior_reports >= 1 { 0.35 } else { 0.0 };

    let moderation_score = (ml_score.max(dom_score).max(sec_score) + quorum_bonus).min(0.99);
    let is_local = domain == "localhost" || domain == "127.0.0.1" || domain.is_empty();

    let (status, blacklisted_domain, message_ru) = if !is_local && moderation_score >= 0.65 {
        state.security_checker.add_blacklisted_domain(&domain);
        let _ = state
            .store
            .persist_blacklisted_domain(&domain, "crowdsourced_ml_approved")
            .await;
        info!(
            domain = %domain,
            score = moderation_score,
            "Crowdsourced report auto-approved by ML moderation and added to live blacklist"
        );
        (
            ModerationStatus::AutoApproved,
            Some(domain.clone()),
            format!(
                "Подтверждено ИИ ({:.0}%)! Домен «{domain}» мгновенно добавлен в глобальный чёрный список и системные фильтры.",
                moderation_score * 100.0
            ),
        )
    } else {
        (
            ModerationStatus::QueuedForMlReview,
            None,
            "Спасибо! Жалоба сохранена и поставлена в очередь дообучения и проверки ИИ."
                .to_string(),
        )
    };

    match state
        .store
        .save_moderated_report(&report, &domain, status, moderation_score)
        .await
    {
        Ok(rec) => (
            StatusCode::CREATED,
            Json(UserTrapReportAck {
                report_id: rec.id,
                status: status.as_str().to_string(),
                moderation_score,
                blacklisted_domain,
                message_ru,
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn reports_list_handler(State(state): State<AppState>) -> impl IntoResponse {
    match state.store.list_reports(50).await {
        Ok(list) => (StatusCode::OK, Json::<Vec<CrowdsourcedReportRecord>>(list)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn domain_lookup_handler(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> impl IntoResponse {
    match state.security_checker.check_url(&domain, "") {
        Ok(report) => (StatusCode::OK, Json::<DomainSecurityReport>(report)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

/// Mobile / system AdGuard & content-blocker filter list (`||domain^`).
async fn blocklist_adguard_handler(State(state): State<AppState>) -> impl IntoResponse {
    let domains = state.security_checker.blacklisted_domains();
    let mut out = String::from(
        "! Title: Щит-Антиловушка (Anti-Dark-Patterns) — Системный фильтр угроз\n\
         ! Description: Автоматически обновляемый список фишинга, скрытых подписок и ловушек\n\
         ! Homepage: https://github.com/B10Sreg/SaveHumanity\n\
         ! Format: AdGuard / uBlock / Safari Content Blocker / Mobile DNS\n\n",
    );
    for d in domains {
        out.push_str(&format!("||{d}^\n"));
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        out,
    )
}

/// Mobile / router `/etc/hosts` & Pi-hole DNSBL blocklist (`0.0.0.0 domain`).
async fn blocklist_hosts_handler(State(state): State<AppState>) -> impl IntoResponse {
    let domains = state.security_checker.blacklisted_domains();
    let mut out = String::from(
        "# Shield Anti-Dark-Patterns — System Hosts / Pi-hole / Mobile DNS Blocklist\n\n",
    );
    for d in domains {
        out.push_str(&format!("0.0.0.0 {d}\n"));
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        out,
    )
}

/// B2B Scanner API: audits a target URL and returns structured JSON `SiteAuditReport`.
async fn audit_json_handler(
    State(state): State<AppState>,
    Json(req): Json<AuditRequest>,
) -> impl IntoResponse {
    if req.url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "URL must not be empty".to_string(),
            }),
        )
            .into_response();
    }
    match state.site_auditor.audit_url(&req.url).await {
        Ok(report) => (StatusCode::OK, Json::<SiteAuditReport>(report)).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

/// B2B Scanner API: audits a target URL and returns a downloadable Pure-Rust PDF 1.4 report.
async fn audit_pdf_handler(
    State(state): State<AppState>,
    Json(req): Json<AuditRequest>,
) -> impl IntoResponse {
    if req.url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "URL must not be empty".to_string(),
            }),
        )
            .into_response();
    }
    match state.site_auditor.audit_url(&req.url).await {
        Ok(report) => {
            let pdf_bytes = ShieldSiteAuditor::render_pdf(&report);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/pdf"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"shield-audit-report.pdf\"",
                    ),
                ],
                pdf_bytes,
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

/// Sends a test anonymized alert via Telegram bot «Цифровой внук».
async fn guardian_test_handler(
    State(state): State<AppState>,
    Json(req): Json<GuardianTestRequest>,
) -> impl IntoResponse {
    let channel = req.guardian_channel_id.trim();
    if channel.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "guardian_channel_id must not be empty".to_string(),
            }),
        )
            .into_response();
    }

    let alert = GuardianAlert {
        guardian_channel_id: channel.to_string(),
        domain: "test-alert.savehumanity.org".to_string(),
        risk_level: RiskLevel::High,
        summary_ru: "Тестовое уведомление «Цифровой внук»: связь с расширением установлена успешно!"
            .to_string(),
        timestamp_unix: chrono::Utc::now().timestamp(),
    };

    let mode = if state.guardian_notifier.is_live_configured() {
        "telegram_live".to_string()
    } else {
        "dry_run_no_token".to_string()
    };

    match state.guardian_notifier.notify_guardian(&alert).await {
        Ok(()) => (
            StatusCode::OK,
            Json(GuardianTestResponse {
                delivered: true,
                mode: mode.clone(),
                message_ru: if mode == "telegram_live" {
                    "Тестовое уведомление отправлено в Telegram!".to_string()
                } else {
                    "Проверка пройдена (режим dry-run: задайте TELEGRAM_BOT_TOKEN для реальной отправки в Telegram).".to_string()
                },
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

/// Accessibility local Russian TTS endpoint returning `audio/wav`.
async fn tts_handler(Json(req): Json<TtsRequest>) -> impl IntoResponse {
    let (wav, engine) = synthesize_russian_wav(&req.text, req.rate).await;
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "audio/wav"),
            (header::HeaderName::from_static("x-shield-tts-engine"), engine),
        ],
        wav,
    )
}

fn compute_request_hash(req: &AnalyzeRequest) -> String {
    let mut hasher = Sha256::new();
    hasher.update(req.url.as_bytes());
    hasher.update(b"|");
    hasher.update(req.page_title.as_bytes());
    hasher.update(b"|");
    for frag in &req.redacted_text_fragments {
        hasher.update(frag.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(
        format!(
            "|addons={}|fine={}|fake={}|timer={}",
            req.dom_signals.prechecked_addons_count,
            req.dom_signals.fine_print_blocks_count,
            req.dom_signals.fake_ui_elements_count,
            req.dom_signals.urgency_timer_detected
        )
        .as_bytes(),
    );
    hex::encode(hasher.finalize())
}
