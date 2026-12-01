pub mod cache;
pub mod routes;
pub mod storage;
pub mod v2_hooks;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use ml_engine::CandleOfferEngine;
    use security_checker::RegistrySecurityChecker;
    use shared_types::{
        AnalyzeRequest, AnalyzeResponse, DashboardStats, DomHeuristicSignals, RiskLevel,
    };
    use tower::ServiceExt;

    use crate::cache::InMemoryVerdictCache;
    use crate::routes::{build_router, AppState};
    use crate::storage::InMemoryStore;
    use crate::v2_hooks::LoggingGuardianNotifier;

    fn test_state() -> AppState {
        AppState {
            security_checker: Arc::new(RegistrySecurityChecker::new()),
            offer_classifier: Arc::new(
                CandleOfferEngine::new(None).expect("Candle ML engine initializes"),
            ),
            store: Arc::new(InMemoryStore::new()),
            cache: Arc::new(InMemoryVerdictCache::new()),
            guardian_notifier: Arc::new(LoggingGuardianNotifier),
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
            guardian_channel_id: None,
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
        assert!(
            parsed1
                .ml_result
                .as_ref()
                .is_some_and(|m| m.used_neural_layer),
            "expected Candle neural layer to be active"
        );

        // Second identical request must be served from cache
        let req2 = Request::builder()
            .method("POST")
            .uri("/api/v1/analyze")
            .header("content-type", "application/json")
            .body(Body::from(body_bytes))
            .expect("build request 2");
        let resp2 = app.clone().oneshot(req2).await.expect("response 2");
        assert_eq!(resp2.status(), StatusCode::OK);
        let bytes2 = axum::body::to_bytes(resp2.into_body(), 1024 * 64)
            .await
            .expect("read body 2");
        let parsed2: AnalyzeResponse = serde_json::from_slice(&bytes2).expect("parse response 2");
        assert!(parsed2.cached);

        // Stats endpoint reflects scan & blocked threat
        let stats_req = Request::builder()
            .method("GET")
            .uri("/api/v1/stats")
            .body(Body::empty())
            .expect("stats request");
        let stats_resp = app.oneshot(stats_req).await.expect("stats response");
        assert_eq!(stats_resp.status(), StatusCode::OK);
        let stats_bytes = axum::body::to_bytes(stats_resp.into_body(), 1024 * 64)
            .await
            .expect("read stats");
        let stats: DashboardStats = serde_json::from_slice(&stats_bytes).expect("parse stats");
        assert_eq!(stats.total_scans, 2);
        assert_eq!(stats.total_threats_blocked, 1);
        assert!(stats.cache_hit_rate > 0.0);
    }
}
