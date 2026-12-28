-- 37: which accounts got an operator notice and read it (docs/API.md "Operator statements"), to
-- tell the operator how many did. One row per notice and account, however many devices the
-- account has: made when the server hands the notice out, is_read = 1 when an app says it was
-- opened. No times, on purpose: this is the least that counts every account once, and only the
-- totals leave the database.
CREATE TABLE IF NOT EXISTS operator_notice_seen (
    notice_id   BIGINT UNSIGNED NOT NULL,
    account_id  CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    is_read     TINYINT NOT NULL DEFAULT 0,
    PRIMARY KEY (notice_id, account_id),
    KEY idx_operator_notice_seen_account (account_id),
    CONSTRAINT fk_operator_notice_seen_notice FOREIGN KEY (notice_id) REFERENCES operator_notices (id) ON DELETE CASCADE,
    CONSTRAINT fk_operator_notice_seen_account FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
