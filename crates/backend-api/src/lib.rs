pub mod cache;
pub mod routes;
pub mod storage;
pub mod v2_hooks;

use aho_corasick::AhoCorasickBuilder;
use regex::Regex;
use shared_types::{
    FinancialTerms, MlClassificationResult, OfferClassifier, ShieldError, ShieldResult,
    ThreatCategory,
};

/// Fast Aho-Corasick + Regex baseline offer classifier (upgraded by `ml-engine` Candle BERT in Stage 4).
pub struct BaselineOfferClassifier {
    ac: aho_corasick::AhoCorasick,
    triggers: Vec<(&'static str, ThreatCategory, f32)>,
    recurring_re: Regex,
    period_re: Regex,
}

impl BaselineOfferClassifier {
    pub fn new() -> ShieldResult<Self> {
        let triggers = vec![
            ("рекуррентн", ThreatCategory::HiddenSubscription, 0.90),
            ("автосписан", ThreatCategory::HiddenSubscription, 0.88),
            ("автопродлен", ThreatCategory::HiddenSubscription, 0.80),
            ("пробный период", ThreatCategory::HiddenSubscription, 0.72),
            ("подбор займа", ThreatCategory::MicroloanTrap, 0.90),
            ("подбора займа", ThreatCategory::MicroloanTrap, 0.90),
            ("не является мфо", ThreatCategory::MicroloanTrap, 0.85),
            ("страхование жизни", ThreatCategory::MicroloanTrap, 0.76),
            ("предложение сгорит", ThreatCategory::ManipulativeUi, 0.75),
            ("только сегодня", ThreatCategory::ManipulativeUi, 0.60),
        ];

        let patterns: Vec<&str> = triggers.iter().map(|(p, _, _)| *p).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(patterns)
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let recurring_re = Regex::new(
            r"(?i)(?:далее|списани[ея]|стоимость|комиссия|автосписани[ея]|подписк[аи]|составляет)[^\d]{0,36}(\d[\d\s]{1,8})\s*(?:₽|руб\.?|р\.)",
        )
        .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        let period_re = Regex::new(r"(?i)(?:каждые|раз\s+в|через)\s*(\d{1,3})\s*(?:дн|день|суток)")
            .map_err(|e| ShieldError::MlInference(e.to_string()))?;

        Ok(Self {
            ac,
            triggers,
            recurring_re,
            period_re,
        })
    }
}

impl OfferClassifier for BaselineOfferClassifier {
    fn classify_fragments(&self, fragments: &[String]) -> ShieldResult<MlClassificationResult> {
        let combined = fragments.join("\n").to_lowercase();
        let mut matched_triggers = Vec::new();
        let mut best_cat: Option<ThreatCategory> = None;
        let mut best_score: f32 = 0.0;

        for mat in self.ac.find_iter(&combined) {
            let (kw, cat, score) = self.triggers[mat.pattern().as_usize()];
            if !matched_triggers.iter().any(|t| t == kw) {
                matched_triggers.push(kw.to_string());
            }
            if score > best_score {
                best_score = score;
                best_cat = Some(cat);
            }
        }

        let mut terms = FinancialTerms::new();
        if let Some(cap) = self.recurring_re.captures(&combined) {
            if let Some(digits) = cap.get(1) {
                let clean: String = digits.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(amount) = clean.parse::<f64>() {
                    terms.recurring_amount_rub = Some(amount);
                    terms.has_auto_debit = true;
                    best_score = best_score.max(0.92);
                    best_cat.get_or_insert(ThreatCategory::HiddenSubscription);
                }
            }
        }
        if let Some(cap) = self.period_re.captures(&combined) {
            if let Some(d) = cap.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) {
                terms.period_days = Some(d);
            }
        }

        let financial_terms = if terms.has_hidden_charge() || terms.period_days.is_some() {
            Some(terms)
        } else {
            None
        };

        Ok(MlClassificationResult {
            category: best_cat,
            risk_score: best_score,
            matched_triggers,
            financial_terms,
            model_name: "aho-corasick-baseline".to_string(),
            used_neural_layer: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use security_checker::RegistrySecurityChecker;
    use shared_types::{AnalyzeRequest, AnalyzeResponse, DashboardStats, DomHeuristicSignals, RiskLevel};
    use tower::ServiceExt;

    use super::*;
    use crate::cache::InMemoryVerdictCache;
    use crate::routes::{build_router, AppState};
    use crate::storage::InMemoryStore;
    use crate::v2_hooks::LoggingGuardianNotifier;

    fn test_state() -> AppState {
        AppState {
            security_checker: Arc::new(RegistrySecurityChecker::new()),
            offer_classifier: Arc::new(
                BaselineOfferClassifier::new().expect("classifier initializes"),
            ),
            store: Arc::new(InMemoryStore::new()),
            cache: Arc::new(InMemoryVerdictCache::new()),
            guardian_notifier: Arc::new(LoggingGuardianNotifier),
        }
    }

    #[tokio::test]
    async fn analyze_endpoint_detects_subscription_and_caches_verdict() {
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
