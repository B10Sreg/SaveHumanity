use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use shared_types::{
    CategoryCount, CrowdsourcedThreatRepository, DashboardStats, DomainRiskSummary, IncidentRecord,
    RiskLevel, ShieldError, ShieldResult, ThreatCategory, UserTrapReport, UserTrapReportAck,
};
use sqlx::{PgPool, Row};
use tokio::sync::RwLock;
use uuid::Uuid;

#[async_trait]
pub trait IncidentStore: Send + Sync + CrowdsourcedThreatRepository {
    async fn record_scan(&self, incident: Option<IncidentRecord>) -> ShieldResult<()>;
    async fn dashboard_stats(&self, cache_hit_rate: f32) -> ShieldResult<DashboardStats>;
    fn backend_name(&self) -> &'static str;
}

/// PostgreSQL-backed incident and crowdsourced report store via `sqlx`.
pub struct PostgresStore {
    pool: PgPool,
    total_scans: AtomicU64,
}

impl PostgresStore {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPool::connect(database_url).await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        let existing_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents")
            .fetch_one(&pool)
            .await
            .unwrap_or(0);
        Ok(Self {
            pool,
            total_scans: AtomicU64::new(existing_count.max(0) as u64),
        })
    }
}

#[async_trait]
impl CrowdsourcedThreatRepository for PostgresStore {
    async fn submit_report(&self, report: &UserTrapReport) -> ShieldResult<UserTrapReportAck> {
        let id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();
        let domain = extract_domain(&report.url);
        let url_hash = hash_str(&report.url);
        let category = category_to_str(report.category);

        sqlx::query(
            "INSERT INTO user_reports (id, domain, url_hash, category, redacted_comment, status, created_at_unix)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(domain)
        .bind(url_hash)
        .bind(category)
        .bind(&report.redacted_comment)
        .bind("queued_for_ml_review")
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| ShieldError::Storage(e.to_string()))?;

        Ok(UserTrapReportAck {
            report_id: id.to_string(),
            status: "queued_for_ml_review".to_string(),
            moderation_score: 0.0,
            blacklisted_domain: None,
            message_ru: "Спасибо! Жалоба сохранена и отправлена на ML-модерацию.".to_string(),
        })
    }
}

#[async_trait]
impl IncidentStore for PostgresStore {
    async fn record_scan(&self, incident: Option<IncidentRecord>) -> ShieldResult<()> {
        self.total_scans.fetch_add(1, Ordering::Relaxed);
        let Some(rec) = incident else {
            return Ok(());
        };
        let id = Uuid::parse_str(&rec.id).unwrap_or_else(|_| Uuid::new_v4());
        sqlx::query(
            "INSERT INTO incidents (id, domain, url_hash, primary_category, risk_level, risk_score, summary_ru, recurring_amount_rub, period_days, created_at_unix)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(id)
        .bind(&rec.domain)
        .bind(&rec.url_hash)
        .bind(category_to_str(rec.primary_category))
        .bind(risk_to_str(rec.risk_level))
        .bind(rec.risk_score)
        .bind(&rec.summary_ru)
        .bind(rec.recurring_amount_rub)
        .bind(rec.period_days.map(|d| d as i32))
        .bind(rec.created_at_unix)
        .execute(&self.pool)
        .await
        .map_err(|e| ShieldError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn dashboard_stats(&self, cache_hit_rate: f32) -> ShieldResult<DashboardStats> {
        let rows = sqlx::query(
            "SELECT id, domain, url_hash, primary_category, risk_level, risk_score, summary_ru, recurring_amount_rub, period_days, created_at_unix
             FROM incidents
             ORDER BY created_at_unix DESC
             LIMIT 200",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ShieldError::Storage(e.to_string()))?;

        let incidents: Vec<IncidentRecord> = rows
            .into_iter()
            .map(|r| IncidentRecord {
                id: r
                    .try_get::<Uuid, _>("id")
                    .map(|u| u.to_string())
                    .unwrap_or_default(),
                domain: r.try_get("domain").unwrap_or_default(),
                url_hash: r.try_get("url_hash").unwrap_or_default(),
                primary_category: str_to_category(
                    &r.try_get::<String, _>("primary_category").unwrap_or_default(),
                ),
                risk_level: str_to_risk(&r.try_get::<String, _>("risk_level").unwrap_or_default()),
                risk_score: r.try_get("risk_score").unwrap_or(0.0),
                summary_ru: r.try_get("summary_ru").unwrap_or_default(),
                recurring_amount_rub: r.try_get("recurring_amount_rub").ok().flatten(),
                period_days: r
                    .try_get::<Option<i32>, _>("period_days")
                    .ok()
                    .flatten()
                    .map(|d| d.max(0) as u32),
                created_at_unix: r.try_get("created_at_unix").unwrap_or(0),
            })
            .collect();

        let total_scans = self
            .total_scans
            .load(Ordering::Relaxed)
            .max(incidents.len() as u64);

        Ok(aggregate_stats(&incidents, total_scans, cache_hit_rate))
    }

    fn backend_name(&self) -> &'static str {
        "postgresql"
    }
}

/// Thread-safe in-memory store used when PostgreSQL is not configured (local dev & unit tests).
pub struct InMemoryStore {
    total_scans: AtomicU64,
    incidents: Arc<RwLock<Vec<IncidentRecord>>>,
    reports: Arc<RwLock<Vec<UserTrapReport>>>,
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self {
            total_scans: AtomicU64::new(0),
            incidents: Arc::new(RwLock::new(Vec::new())),
            reports: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

#[async_trait]
impl CrowdsourcedThreatRepository for InMemoryStore {
    async fn submit_report(&self, report: &UserTrapReport) -> ShieldResult<UserTrapReportAck> {
        let id = Uuid::new_v4().to_string();
        self.reports.write().await.push(report.clone());
        Ok(UserTrapReportAck {
            report_id: id,
            status: "queued_for_ml_review".to_string(),
            moderation_score: 0.0,
            blacklisted_domain: None,
            message_ru: "Спасибо! Жалоба сохранена и отправлена на ML-модерацию.".to_string(),
        })
    }
}

#[async_trait]
impl IncidentStore for InMemoryStore {
    async fn record_scan(&self, incident: Option<IncidentRecord>) -> ShieldResult<()> {
        self.total_scans.fetch_add(1, Ordering::Relaxed);
        if let Some(rec) = incident {
            let mut guard = self.incidents.write().await;
            guard.insert(0, rec);
            if guard.len() > 500 {
                guard.truncate(500);
            }
        }
        Ok(())
    }

    async fn dashboard_stats(&self, cache_hit_rate: f32) -> ShieldResult<DashboardStats> {
        let guard = self.incidents.read().await;
        let total = self.total_scans.load(Ordering::Relaxed);
        Ok(aggregate_stats(&guard, total, cache_hit_rate))
    }

    fn backend_name(&self) -> &'static str {
        "in-memory"
    }
}

fn aggregate_stats(
    incidents: &[IncidentRecord],
    total_scans: u64,
    cache_hit_rate: f32,
) -> DashboardStats {
    let mut cat_counts: HashMap<ThreatCategory, u64> = HashMap::new();
    let mut domain_map: HashMap<String, (u64, RiskLevel, f32, i64)> = HashMap::new();
    let mut estimated_saved_rub: f64 = 0.0;

    for inc in incidents {
        *cat_counts.entry(inc.primary_category).or_insert(0) += 1;

        // Estimate monthly user savings from blocked recurring subscriptions / traps
        if let Some(amount) = inc.recurring_amount_rub {
            let mult = match inc.period_days {
                Some(d) if d > 0 => (30.0 / f64::from(d)).clamp(1.0, 6.0),
                _ => 1.0,
            };
            estimated_saved_rub += amount * mult;
        } else {
            estimated_saved_rub += match inc.primary_category {
                ThreatCategory::PhishingTyposquatting => 15000.0,
                ThreatCategory::MicroloanTrap => 3500.0,
                ThreatCategory::HiddenSubscription => 1990.0,
                ThreatCategory::ManipulativeUi => 990.0,
            };
        }

        let entry = domain_map
            .entry(inc.domain.clone())
            .or_insert((0, RiskLevel::Safe, 0.0, 0));
        entry.0 += 1;
        if inc.risk_level > entry.1 {
            entry.1 = inc.risk_level;
        }
        entry.2 += inc.risk_score;
        entry.3 = entry.3.max(inc.created_at_unix);
    }

    let categories = [
        ThreatCategory::HiddenSubscription,
        ThreatCategory::MicroloanTrap,
        ThreatCategory::PhishingTyposquatting,
        ThreatCategory::ManipulativeUi,
    ];
    let by_category = categories
        .into_iter()
        .map(|c| CategoryCount {
            category: c,
            label_ru: c.display_name_ru().to_string(),
            count: cat_counts.get(&c).copied().unwrap_or(0),
        })
        .collect();

    let mut top_risky_domains: Vec<DomainRiskSummary> = domain_map
        .into_iter()
        .map(|(domain, (count, max_risk, sum_score, last_seen))| DomainRiskSummary {
            domain,
            incident_count: count,
            max_risk,
            avg_risk_score: if count > 0 {
                sum_score / (count as f32)
            } else {
                0.0
            },
            last_seen_unix: last_seen,
        })
        .collect();
    top_risky_domains.sort_by(|a, b| b.incident_count.cmp(&a.incident_count));
    top_risky_domains.truncate(10);

    DashboardStats {
        total_scans,
        total_threats_blocked: incidents.len() as u64,
        estimated_saved_rub,
        cache_hit_rate,
        by_category,
        top_risky_domains,
        recent_incidents: incidents.iter().take(25).cloned().collect(),
    }
}

pub fn extract_domain(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    without_scheme
        .split('/')
        .next()
        .unwrap_or("unknown")
        .split(':')
        .next()
        .unwrap_or("unknown")
        .to_lowercase()
}

pub fn hash_str(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn category_to_str(cat: ThreatCategory) -> &'static str {
    match cat {
        ThreatCategory::HiddenSubscription => "hidden_subscription",
        ThreatCategory::MicroloanTrap => "microloan_trap",
        ThreatCategory::PhishingTyposquatting => "phishing_typosquatting",
        ThreatCategory::ManipulativeUi => "manipulative_ui",
    }
}

fn str_to_category(s: &str) -> ThreatCategory {
    match s {
        "microloan_trap" => ThreatCategory::MicroloanTrap,
        "phishing_typosquatting" => ThreatCategory::PhishingTyposquatting,
        "manipulative_ui" => ThreatCategory::ManipulativeUi,
        _ => ThreatCategory::HiddenSubscription,
    }
}

fn risk_to_str(r: RiskLevel) -> &'static str {
    match r {
        RiskLevel::Safe => "safe",
        RiskLevel::Low => "low",
        RiskLevel::Medium => "medium",
        RiskLevel::High => "high",
        RiskLevel::Critical => "critical",
    }
}

fn str_to_risk(s: &str) -> RiskLevel {
    match s {
        "critical" => RiskLevel::Critical,
        "high" => RiskLevel::High,
        "medium" => RiskLevel::Medium,
        "low" => RiskLevel::Low,
        _ => RiskLevel::Safe,
    }
}
