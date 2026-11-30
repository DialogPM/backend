-- 24: username aliases. Besides its username an account may hold more names that lead to
-- it (one per product it gives support for, say). An alias lives in the same namespace as
-- usernames: it can never equal a username, another alias, a bot's name, a reserved or a
-- blocked name (checked where names are set; api/username.rs).
-- link_handle / encrypted_alias: the alias' own shareable link, same scheme as
-- username_links (the key that decrypts the name lives only in the link).
CREATE TABLE IF NOT EXISTS username_aliases (
    alias           VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    account_id      CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at      BIGINT NOT NULL,
    link_handle     CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    encrypted_alias VARBINARY(128) NULL,
    PRIMARY KEY (alias),
    UNIQUE KEY uq_username_aliases_link (link_handle),
    KEY idx_username_aliases_account (account_id),
    CONSTRAINT fk_username_aliases_account FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
