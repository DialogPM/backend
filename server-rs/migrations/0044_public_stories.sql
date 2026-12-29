-- 44: public stories of the accounts the operator marked, and how much stories are used
-- (docs/API.md section "Public stories", api/stories.rs, admin/stories.rs).
--
-- public_stories: the account may post stories that every user of the server sees.
ALTER TABLE accounts
    ADD COLUMN public_stories TINYINT(1) NOT NULL DEFAULT 0;
-- body: the story as its author signed it (JSON text, not changed by the server); signature: by
-- the author's identity key. attachment_id: the photo, if any. views: accounts that saw it.
-- Rows go when the story ends or is deleted.
CREATE TABLE IF NOT EXISTS public_stories (
    id            CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    account_id    CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    body          TEXT NOT NULL,
    signature     BINARY(64) NOT NULL,
    attachment_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    views         BIGINT NOT NULL DEFAULT 0,
    created_at    BIGINT NOT NULL,
    expires_at    BIGINT NOT NULL,
    PRIMARY KEY (id),
    KEY idx_public_stories_account (account_id),
    KEY idx_public_stories_expires (expires_at),
    CONSTRAINT fk_public_stories_account FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- So that an account counts once per story. viewer: HMAC-SHA256 of the story and the account with
-- the server secret; read by nothing but the insert that fails when it is there already.
CREATE TABLE IF NOT EXISTS public_story_views (
    story_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    viewer   BINARY(32) NOT NULL,
    PRIMARY KEY (story_id, viewer),
    CONSTRAINT fk_public_story_views_story FOREIGN KEY (story_id) REFERENCES public_stories (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- That an account posted a story: kind ('text', 'photo', 'link') and time, never the content, the
-- people it went to or their number. Kept for 90 days.
CREATE TABLE IF NOT EXISTS story_posts (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    account_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kind       VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    is_public  TINYINT(1) NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (id),
    KEY idx_story_posts_time (created_at),
    KEY idx_story_posts_account (account_id, created_at),
    CONSTRAINT fk_story_posts_account FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
