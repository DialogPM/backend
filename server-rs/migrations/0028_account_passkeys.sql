-- 28: account recovery with a passkey (optional; docs/API.md, "Recovery with a passkey").
--
-- One row per passkey a user added to their account. public_key: the passkey's P-256 public
-- key (uncompressed point), which its assertions are checked against. wrapped_key: a copy of
-- the account secret encrypted by the client under the secret that passkey derives (WebAuthn
-- PRF); the server cannot open it. credential_hash (SHA-256 of the credential id) is the key
-- because credential ids may be up to 1023 bytes long.
CREATE TABLE account_passkeys (
    credential_hash BINARY(32) NOT NULL,
    account_id      CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    credential_id   VARBINARY(1023) NOT NULL,
    public_key      BINARY(65) NOT NULL,
    wrapped_key     VARBINARY(1024) NOT NULL,
    platform        VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at      BIGINT NOT NULL,
    PRIMARY KEY (credential_hash),
    KEY idx_account_passkeys_account (account_id),
    CONSTRAINT fk_account_passkeys_account FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
