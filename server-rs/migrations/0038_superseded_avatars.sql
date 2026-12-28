-- 38: avatars their owner replaced (docs/API.md section 9).
--
-- Avatars have no expiry, since the server cannot see every place one is used: those of private
-- groups (v2) are named only inside encrypted attributes. What it does see is an account
-- replacing its own avatar on its profile or on a group (v1). That avatar is noted here, and
-- jobs.rs removes it after a grace period unless something the server sees names it again.
CREATE TABLE IF NOT EXISTS superseded_avatars (
    id            CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    superseded_at BIGINT NOT NULL,
    PRIMARY KEY (id),
    KEY idx_superseded_avatars_at (superseded_at),
    CONSTRAINT fk_superseded_avatars_attachment FOREIGN KEY (id) REFERENCES attachments (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
