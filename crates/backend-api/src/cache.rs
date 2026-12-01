use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use redis::AsyncCommands;
use shared_types::AnalyzeResponse;
use tokio::sync::RwLock;

#[async_trait]
pub trait VerdictCache: Send + Sync {
    async fn get(&self, key: &str) -> Option<AnalyzeResponse>;
    async fn set(&self, key: &str, value: &AnalyzeResponse, ttl_secs: u64);
    fn hit_rate(&self) -> f32;
    fn backend_name(&self) -> &'static str;
}

/// Redis-backed verdict cache keyed by SHA-256 hash of anonymized URL + offer text.
pub struct RedisVerdictCache {
    conn: redis::aio::ConnectionManager,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl RedisVerdictCache {
    pub async fn connect(redis_url: &str) -> Result<Self, redis::RedisError> {
        let client = redis::Client::open(redis_url)?;
        let conn = redis::aio::ConnectionManager::new(client).await?;
        Ok(Self {
            conn,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }
}

#[async_trait]
impl VerdictCache for RedisVerdictCache {
    async fn get(&self, key: &str) -> Option<AnalyzeResponse> {
        let mut conn = self.conn.clone();
        let full_key = format!("shield:verdict:{key}");
        let raw: Option<String> = conn.get(&full_key).await.ok()?;
        match raw.and_then(|s| serde_json::from_str::<AnalyzeResponse>(&s).ok()) {
            Some(mut val) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                val.cached = true;
                Some(val)
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    async fn set(&self, key: &str, value: &AnalyzeResponse, ttl_secs: u64) {
        if let Ok(json) = serde_json::to_string(value) {
            let mut conn = self.conn.clone();
            let full_key = format!("shield:verdict:{key}");
            let _: Result<(), _> = conn.set_ex(full_key, json, ttl_secs).await;
        }
    }

    fn hit_rate(&self) -> f32 {
        compute_hit_rate(
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    fn backend_name(&self) -> &'static str {
        "redis"
    }
}

/// In-memory TTL cache fallback when Redis is not configured.
pub struct InMemoryVerdictCache {
    map: Arc<RwLock<HashMap<String, (AnalyzeResponse, i64)>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for InMemoryVerdictCache {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryVerdictCache {
    pub fn new() -> Self {
        Self {
            map: Arc::new(RwLock::new(HashMap::new())),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl VerdictCache for InMemoryVerdictCache {
    async fn get(&self, key: &str) -> Option<AnalyzeResponse> {
        let now = chrono::Utc::now().timestamp();
        let guard = self.map.read().await;
        if let Some((resp, expires_at)) = guard.get(key) {
            if *expires_at > now {
                self.hits.fetch_add(1, Ordering::Relaxed);
                let mut cloned = resp.clone();
                cloned.cached = true;
                return Some(cloned);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    async fn set(&self, key: &str, value: &AnalyzeResponse, ttl_secs: u64) {
        let expires_at = chrono::Utc::now().timestamp() + (ttl_secs as i64);
        let mut guard = self.map.write().await;
        if guard.len() > 2000 {
            guard.clear();
        }
        guard.insert(key.to_string(), (value.clone(), expires_at));
    }

    fn hit_rate(&self) -> f32 {
        compute_hit_rate(
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    fn backend_name(&self) -> &'static str {
        "in-memory"
    }
}

fn compute_hit_rate(hits: u64, misses: u64) -> f32 {
    let total = hits + misses;
    if total == 0 {
        0.0
    } else {
        (hits as f32) / (total as f32)
    }
}
