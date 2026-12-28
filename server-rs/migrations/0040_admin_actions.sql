-- 40: what administrators did (docs/ADMIN-API.md "GET /v1/admin/actions").
--
-- Append-only: an admin request that may change something gets one row before it runs (status 0)
-- and one with its HTTP status after it, whose request_id names the first. No bodies, query
-- strings or addresses. mac covers the row and the mac of the row before it, under a key derived
-- from the server secret (admin/actions.rs): a row changed or removed in the database breaks the
-- chain. Nothing in the server updates or deletes these rows.
CREATE TABLE IF NOT EXISTS admin_actions (
    id          BIGINT UNSIGNED NOT NULL,
    at          BIGINT NOT NULL,
    key_id      CHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    method      VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    path        VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status      SMALLINT UNSIGNED NOT NULL,
    request_id  BIGINT UNSIGNED NULL,
    mac         BINARY(32) NOT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
