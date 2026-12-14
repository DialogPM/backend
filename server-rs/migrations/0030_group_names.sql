-- Public groups: a group whose admins gave it a name (@name) can be found by that name and
-- joined by anyone. The row holds the secret of the group's invite link, which the admins
-- chose to publish: whoever asks for the name gets it and joins as with the link. Names share
-- one space with account usernames, aliases and bot names (checked in code, as those are).
CREATE TABLE group_names (
    name        VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    group_id    CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    secret      BINARY(16) NOT NULL,
    created_by  CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at  BIGINT NOT NULL,
    PRIMARY KEY (name),
    UNIQUE KEY uq_group_names_group (group_id),
    CONSTRAINT fk_group_names_group FOREIGN KEY (group_id) REFERENCES chat_groups (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
