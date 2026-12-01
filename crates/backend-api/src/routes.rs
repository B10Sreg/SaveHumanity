use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use sha2::{Digest, Sha256};
use shared_types::{
    build_cooling_off_policy, AnalyzeRequest, AnalyzeResponse, DetectedThreat,
    DomainSecurityChecker, DomainSecurityReport, GuardianAlert, GuardianNotifier, IncidentRecord,
    OfferClassifier, RiskLevel, ThreatCategory, UserTrapReport, UserTrapReportAck,
};
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::warn;
use uuid::Uuid;

use crate::cache::VerdictCache;
use crate::storage::{extract_domain, hash_str, IncidentStore};

#[derive(Clone)]
pub struct AppState {
    pub security_checker: Arc<dyn DomainSecurityChecker>,
    pub offer_classifier: Arc<dyn OfferClassifier>,
    pub store: Arc<dyn IncidentStore>,
    pub cache: Arc<dyn VerdictCache>,
    pub guardian_notifier: Arc<dyn GuardianNotifier>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    storage: &'static str,
    cache: &'static str,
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
        .route("/api/v1/domains/{domain}", get(domain_lookup_handler))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "shield-anti-dark-patterns-api",
        storage: state.store.backend_name(),
        cache: state.cache.backend_name(),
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

    // Merge domain security threats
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

    // Merge ML / rules offer classification threats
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

    // Sort highest risk threats first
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

    // Persist anonymized incident if threat is Medium or higher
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

        // Trigger v2+ guardian notification hook for Critical threats
        if overall_risk == RiskLevel::Critical {
            let alert = GuardianAlert {
                guardian_channel_id: "default-family-channel".to_string(),
                domain,
                risk_level: overall_risk,
                summary_ru: cooling_off.banner_message_ru.clone(),
                timestamp_unix: now,
            };
            let _ = state.guardian_notifier.notify_guardian(&alert).await;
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

async fn report_handler(
    State(state): State<AppState>,
    Json(report): Json<UserTrapReport>,
) -> impl IntoResponse {
    match state.store.submit_report(&report).await {
        Ok(ack) => (StatusCode::CREATED, Json::<UserTrapReportAck>(ack)).into_response(),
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
