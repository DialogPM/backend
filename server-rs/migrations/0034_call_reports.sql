-- Reports of bad calls (POST /v1/calls/feedback, 3 stars or less with technical statistics),
-- for the operator to see what went wrong. Nothing in a row leads to a person: no account, no
-- device, no call, no peer and no address. The time is the hour only (never finer) and rows
-- are ordered by a random id, so a report cannot be matched to an account by when it came.
-- Kept 90 days and at most 5000 rows (jobs.rs).
-- client_system: as metrics::system_of gives it; version: the app version if well formed.
-- issues: the ticked problems (metrics::CALL_ISSUES), comma-separated.
-- stats: the checked statistics re-serialized by the server (api/calls.rs CallStats), JSON.
-- country (ISO 3166-1 alpha-2), asn and operator: derived from the address of the request
-- with the local databases (geoip.rs) when they are configured, else NULL.
CREATE TABLE IF NOT EXISTS call_reports (
    id          BIGINT UNSIGNED NOT NULL,
    created_at  BIGINT NOT NULL,
    client_system VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version     VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NULL,
    video       BOOLEAN NOT NULL,
    stars       TINYINT NOT NULL,
    issues      VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    stats       TEXT NOT NULL,
    country     CHAR(2) CHARACTER SET ascii COLLATE ascii_bin NULL,
    asn         INT UNSIGNED NULL,
    operator    VARCHAR(128) NULL,
    PRIMARY KEY (id),
    KEY idx_call_reports_created (created_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
