-- 46: why people delete their accounts (the answer the apps ask for before DELETE /v1/account,
-- api/deletion_reasons.rs), for the operator to see what to improve. Nothing in a row leads to a
-- person: no account, no number, no name, no phone, no device and no address. The time is the UTC
-- day only, and rows are ordered by a random id, so that their order says nothing about when in
-- the day they came. Kept for 12 months (jobs.rs).
-- day: days since 1970-01-01, as in daily_stats.
-- reason: one of deletion_reasons::REASONS; comment: what the person wrote, if anything.
-- client_system: as metrics::system_of gives it.
-- age_from_days: how old the account was, as the start of a range (deletion_reasons::AGE_RANGES).
CREATE TABLE IF NOT EXISTS deletion_reasons (
    id            BIGINT UNSIGNED NOT NULL,
    day           INT NOT NULL,
    reason        VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    comment       VARCHAR(500) NULL,
    client_system VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    age_from_days SMALLINT NOT NULL,
    PRIMARY KEY (id),
    KEY idx_deletion_reasons_day (day, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
