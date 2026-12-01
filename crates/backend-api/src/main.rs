use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use backend_api::cache::{InMemoryVerdictCache, RedisVerdictCache, VerdictCache};
use backend_api::routes::{build_router, AppState};
use backend_api::storage::{InMemoryStore, IncidentStore, PostgresStore};
use ml_engine::CandleOfferEngine;
use security_checker::RegistrySecurityChecker;
use site_auditor::ShieldSiteAuditor;
use telegram_guardian::{TelegramGuardianConfig, TelegramGuardianNotifier};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                EnvFilter::new(
                    "backend_api=info,ml_engine=info,telegram_guardian=info,site_auditor=info,tower_http=info",
                )
            }),
        )
        .init();

    let bind_addr: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".to_string())
        .parse()
        .context("Invalid BIND_ADDR")?;

    let store: Arc<dyn IncidentStore> = match std::env::var("DATABASE_URL") {
        Ok(db_url) if !db_url.trim().is_empty() => {
            match PostgresStore::connect_and_migrate(&db_url).await {
                Ok(pg) => {
                    info!("Connected to PostgreSQL and applied migrations");
                    Arc::new(pg)
                }
                Err(err) => {
                    warn!("PostgreSQL unavailable ({err}); falling back to in-memory store");
                    Arc::new(InMemoryStore::new())
                }
            }
        }
        _ => {
            info!("DATABASE_URL not set; starting with in-memory store");
            Arc::new(InMemoryStore::new())
        }
    };

    let cache: Arc<dyn VerdictCache> = match std::env::var("REDIS_URL") {
        Ok(redis_url) if !redis_url.trim().is_empty() => {
            match RedisVerdictCache::connect(&redis_url).await {
                Ok(rc) => {
                    info!("Connected to Redis verdict cache");
                    Arc::new(rc)
                }
                Err(err) => {
                    warn!("Redis unavailable ({err}); falling back to in-memory cache");
                    Arc::new(InMemoryVerdictCache::new())
                }
            }
        }
        _ => {
            info!("REDIS_URL not set; starting with in-memory cache");
            Arc::new(InMemoryVerdictCache::new())
        }
    };

    let security_checker = Arc::new(RegistrySecurityChecker::new());
    if let Ok(persisted_domains) = store.load_blacklisted_domains().await {
        for d in &persisted_domains {
            security_checker.add_blacklisted_domain(d);
        }
        if !persisted_domains.is_empty() {
            info!(
                "Loaded {} persisted crowdsourced blacklisted domains",
                persisted_domains.len()
            );
        }
    }

    let model_dir = std::env::var("SHIELD_MODEL_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let offer_classifier = Arc::new(
        CandleOfferEngine::new(model_dir.as_deref())
            .map_err(|e| anyhow::anyhow!("Failed to initialize Candle ML engine: {e}"))?,
    );

    let site_auditor = Arc::new(
        ShieldSiteAuditor::new(
            Arc::clone(&security_checker) as Arc<dyn shared_types::DomainSecurityChecker>,
            Arc::clone(&offer_classifier) as Arc<dyn shared_types::OfferClassifier>,
        )
        .map_err(|e| anyhow::anyhow!("Failed to initialize B2B site auditor: {e}"))?,
    );

    let guardian_notifier = Arc::new(
        TelegramGuardianNotifier::new(TelegramGuardianConfig::from_env())
            .map_err(|e| anyhow::anyhow!("Failed to initialize Telegram Guardian: {e}"))?,
    );

    let state = AppState {
        security_checker,
        offer_classifier,
        site_auditor,
        store,
        cache,
        guardian_notifier,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Failed to bind {bind_addr}"))?;

    info!("Shield Anti-Dark-Patterns API v0.2 listening on http://{bind_addr}");
    axum::serve(listener, app).await.context("Axum server error")?;
    Ok(())
}
