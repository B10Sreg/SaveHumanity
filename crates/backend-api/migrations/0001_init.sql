-- Shield Anti-Dark-Patterns initial PostgreSQL schema (Privacy-by-Design: zero PII stored)

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    domain TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    primary_category TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score REAL NOT NULL,
    summary_ru TEXT NOT NULL,
    recurring_amount_rub DOUBLE PRECISION NULL,
    period_days INTEGER NULL,
    created_at_unix BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_domain ON incidents (domain);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at_unix DESC);

CREATE TABLE IF NOT EXISTS domain_rules (
    domain TEXT PRIMARY KEY,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('whitelist', 'blacklist')),
    brand_name TEXT NULL,
    source TEXT NOT NULL DEFAULT 'seed',
    created_at_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_reports (
    id UUID PRIMARY KEY,
    domain TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    category TEXT NOT NULL,
    redacted_comment TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued_for_ml_review',
    created_at_unix BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_reports_created_at ON user_reports (created_at_unix DESC);
