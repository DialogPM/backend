-- 43: envelopes and attachments with a lifetime of their own, chosen by the sender and shorter
-- than the server's (docs/API.md sections 7 and 9), and phone numbers confirmed by a message
-- the user sends (docs/API.md section 3, api/phone_confirm.rs).
--
-- expires_at: ms since the epoch; NULL = the server's own limits (message_ttl_days,
-- CHATAPP_ATTACHMENT_TTL_DAYS). Past it the row is not served any more, and jobs.rs removes it.
ALTER TABLE envelopes
    ADD COLUMN expires_at BIGINT NULL,
    ADD KEY idx_envelopes_expires (expires_at);
ALTER TABLE attachments
    ADD COLUMN expires_at BIGINT NULL,
    ADD KEY idx_attachments_expires (expires_at);
-- One confirmation in progress per account. code_hash: HMAC-SHA256 of the code with the server
-- secret; the code itself is not stored. problem: why the last message with the code did not
-- confirm the number ('other_number', 'no_number'), for the app to explain.
CREATE TABLE IF NOT EXISTS phone_confirmations (
    account_id  CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    phone       VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    code_hash   BINARY(32) NOT NULL,
    problem     VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NULL,
    created_at  BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL,
    PRIMARY KEY (account_id),
    UNIQUE KEY uq_phone_confirmations_code (code_hash),
    KEY idx_phone_confirmations_expires (expires_at),
    CONSTRAINT fk_phone_confirmations_account FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
