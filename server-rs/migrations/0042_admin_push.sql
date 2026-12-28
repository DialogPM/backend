-- 42: notifications of the admin app (admin/push.rs, docs/ADMIN-API.md "Notifications").
--
-- admin_push_devices: the phones an administrator asked to be notified on. key_id is the
-- fingerprint of the admin key, device the SHA-256 of the random id the app made for itself.
-- environment: which APNs service issued the token. kinds: the chosen events, comma-separated.
-- signup_hour: the hour (unix ms) up to which new accounts were told, so that it happens at
-- most once an hour.
CREATE TABLE IF NOT EXISTS admin_push_devices (
    key_id      CHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    device      BINARY(32) NOT NULL,
    token       VARCHAR(512) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_hash  BINARY(32) NOT NULL,
    platform    VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    environment VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kinds       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    signup_hour BIGINT NOT NULL,
    created_at  BIGINT NOT NULL,
    updated_at  BIGINT NOT NULL,
    PRIMARY KEY (key_id, device),
    UNIQUE KEY uq_admin_push_devices_token (token_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- The devices each admin key was used from, to tell a new one. Requests that name no device
-- (apps from before this, other programs) count as one device, the hash of the empty text.
CREATE TABLE IF NOT EXISTS admin_devices (
    key_id        CHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    device        BINARY(32) NOT NULL,
    first_seen_at BIGINT NOT NULL,
    last_seen_at  BIGINT NOT NULL,
    PRIMARY KEY (key_id, device),
    KEY idx_admin_devices_seen (last_seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- When each kind of server trouble was last told, so that a restart does not repeat it.
CREATE TABLE IF NOT EXISTS admin_push_marks (
    name VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    at   BIGINT NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
