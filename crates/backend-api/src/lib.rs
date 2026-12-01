pub mod cache;
pub mod routes;
pub mod storage;
pub mod tts;
pub mod v2_hooks;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use ml_engine::CandleOfferEngine;
    use security_checker::RegistrySecurityChecker;
    use shared_types::{
        AnalyzeRequest, AnalyzeResponse, DashboardStats, DomHeuristicSignals,
        GuardianTestResponse, RiskLevel, ThreatCategory, UserTrapReport, UserTrapReportAck,
    };
    use site_auditor::ShieldSiteAuditor;
    use telegram_guardian::{TelegramGuardianConfig, TelegramGuardianNotifier};
    use tower::ServiceExt;

    use crate::cache::InMemoryVerdictCache;
    use crate::routes::{build_router, AppState};
    use crate::storage::InMemoryStore;

    fn test_state() -> AppState {
        let security_checker = Arc::new(RegistrySecurityChecker::new());
        let offer_classifier = Arc::new(
            CandleOfferEngine::new(None).expect("Candle ML engine initializes"),
        );
        let site_auditor = Arc::new(
            ShieldSiteAuditor::new(
                Arc::clone(&security_checker) as Arc<dyn shared_types::DomainSecurityChecker>,
                Arc::clone(&offer_classifier) as Arc<dyn shared_types::OfferClassifier>,
            )
            .expect("site auditor initializes"),
        );
        let guardian_notifier = Arc::new(
            TelegramGuardianNotifier::new(TelegramGuardianConfig::default())
                .expect("telegram notifier initializes"),
        );

        AppState {
            security_checker,
            offer_classifier,
            site_auditor,
            store: Arc::new(InMemoryStore::new()),
            cache: Arc::new(InMemoryVerdictCache::new()),
            guardian_notifier,
        }
    }

    #[tokio::test]
    async fn analyze_endpoint_uses_candle_ml_and_caches_verdict() {
        let app = build_router(test_state());
        let payload = AnalyzeRequest {
            url: "https://kino-trap-1rub.xyz/checkout".to_string(),
            page_title: "Доступ за 1 ₽".to_string(),
            redacted_text_fragments: vec![
                "Пробный период 1 день за 1 ₽, далее автоматическое рекуррентное списание 1990 ₽ каждые 7 дней.".to_string(),
            ],
            dom_signals: DomHeuristicSignals {
                fine_print_blocks_count: 1,
                ..Default::default()
            },
            pii_stats: Default::default(),
            local_threats: vec![],
            guardian_channel_id: Some("12345".to_string()),
        };

        let body_bytes = serde_json::to_vec(&payload).expect("serialize request");
        let req1 = Request::builder()
            .method("POST")
            .uri("/api/v1/analyze")
            .header("content-type", "application/json")
            .body(Body::from(body_bytes.clone()))
            .expect("build request");

        let resp1 = app.clone().oneshot(req1).await.expect("response 1");
        assert_eq!(resp1.status(), StatusCode::OK);
        let bytes1 = axum::body::to_bytes(resp1.into_body(), 1024 * 64)
            .await
            .expect("read body 1");
        let parsed1: AnalyzeResponse = serde_json::from_slice(&bytes1).expect("parse response 1");
        assert!(!parsed1.cached);
        assert!(parsed1.overall_risk >= RiskLevel::High);
        assert!(parsed1.cooling_off.enabled);
        assert!(parsed1.cooling_off.banner_message_ru.contains("1990 ₽"));
        assert!(parsed1
            .ml_result
            .as_ref()
            .is_some_and(|m| m.used_neural_layer));

        let req2 = Request::builder()
            .method("POST")
            .uri("/api/v1/analyze")
            .header("content-type", "application/json")
            .body(Body::from(body_bytes))
            .expect("build request 2");
        let resp2 = app.clone().oneshot(req2).await.expect("response 2");
        let bytes2 = axum::body::to_bytes(resp2.into_body(), 1024 * 64)
            .await
            .expect("read body 2");
        let parsed2: AnalyzeResponse = serde_json::from_slice(&bytes2).expect("parse response 2");
        assert!(parsed2.cached);

        let stats_req = Request::builder()
            .method("GET")
            .uri("/api/v1/stats")
            .body(Body::empty())
            .expect("stats request");
        let stats_resp = app.oneshot(stats_req).await.expect("stats response");
        let stats_bytes = axum::body::to_bytes(stats_resp.into_body(), 1024 * 64)
            .await
            .expect("read stats");
        let stats: DashboardStats = serde_json::from_slice(&stats_bytes).expect("parse stats");
        assert_eq!(stats.total_scans, 2);
        assert_eq!(stats.total_threats_blocked, 1);
        assert!(stats.cache_hit_rate > 0.0);
    }

    #[tokio::test]
    async fn crowdsourced_ml_moderation_promotes_trap_to_system_blocklist() {
        let app = build_router(test_state());

        let report = UserTrapReport {
            url: "https://new-scam-loan-2026.xyz/pay".to_string(),
            category: ThreatCategory::HiddenSubscription,
            redacted_comment: "Скрытое рекуррентное автосписание 2990 ₽ каждые 7 дней без уведомления".to_string(),
            dom_signals: DomHeuristicSignals {
                fine_print_blocks_count: 1,
                prechecked_addons_count: 2,
                ..Default::default()
            },
        };

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/report")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&report).expect("json")))
            .expect("req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("bytes");
        let ack: UserTrapReportAck = serde_json::from_slice(&bytes).expect("ack");
        assert_eq!(ack.status, "auto_approved");
        assert_eq!(
            ack.blacklisted_domain.as_deref(),
            Some("new-scam-loan-2026.xyz")
        );

        // Verify domain now appears in systemic AdGuard blocklist
        let bl_req = Request::builder()
            .method("GET")
            .uri("/api/v1/blocklist.txt")
            .body(Body::empty())
            .expect("bl req");
        let bl_resp = app.clone().oneshot(bl_req).await.expect("bl resp");
        let bl_body = String::from_utf8(
            axum::body::to_bytes(bl_resp.into_body(), 64 * 1024)
                .await
                .expect("bl bytes")
                .to_vec(),
        )
        .expect("utf8");
        assert!(bl_body.contains("||new-scam-loan-2026.xyz^"));

        // Verify whitelisted domain cannot be poisoned
        let poison = UserTrapReport {
            url: "https://www.gosuslugi.ru/".to_string(),
            category: ThreatCategory::PhishingTyposquatting,
            redacted_comment: "попытка отравить белый список".to_string(),
            dom_signals: DomHeuristicSignals::default(),
        };
        let p_req = Request::builder()
            .method("POST")
            .uri("/api/v1/report")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&poison).expect("json")))
            .expect("p_req");
        let p_resp = app.oneshot(p_req).await.expect("p_resp");
        let p_ack: UserTrapReportAck = serde_json::from_slice(
            &axum::body::to_bytes(p_resp.into_body(), 64 * 1024)
                .await
                .expect("p bytes"),
        )
        .expect("p ack");
        assert_eq!(p_ack.status, "rejected_whitelisted");
    }

    #[tokio::test]
    async fn tts_and_guardian_test_endpoints_work() {
        let app = build_router(test_state());

        let g_req = Request::builder()
            .method("POST")
            .uri("/api/v1/guardian/test")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"guardian_channel_id":"777888"}"#))
            .expect("g_req");
        let g_resp = app.clone().oneshot(g_req).await.expect("g_resp");
        assert_eq!(g_resp.status(), StatusCode::OK);
        let g_body: GuardianTestResponse = serde_json::from_slice(
            &axum::body::to_bytes(g_resp.into_body(), 64 * 1024)
                .await
                .expect("g bytes"),
        )
        .expect("g parse");
        assert!(g_body.delivered);

        let tts_req = Request::builder()
            .method("POST")
            .uri("/api/v1/tts")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"text":"Осторожно, обнаружена скрытая подписка","rate":0.9}"#,
            ))
            .expect("tts req");
        let tts_resp = app.oneshot(tts_req).await.expect("tts resp");
        assert_eq!(tts_resp.status(), StatusCode::OK);
        let wav = axum::body::to_bytes(tts_resp.into_body(), 1024 * 512)
            .await
            .expect("wav");
        assert!(wav.starts_with(b"RIFF"), "expected valid RIFF WAV audio");
    }
}
