-- v2 Scaling migration: ML moderation score for crowdsourced threat reports

ALTER TABLE user_reports
    ADD COLUMN IF NOT EXISTS moderation_score REAL NOT NULL DEFAULT 0.0;
