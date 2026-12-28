-- 36: the video of an operator notice (docs/API.md "Operator statements"). The bytes are in the
-- object store under `notices/<id>`; they are public to every account the notice is for, so they
-- are not encrypted. Each notice owns its object: nothing is shared between notices.
-- state: 0 being uploaded, 1 uploaded and waiting for its notice, 2 given to a notice (or
-- claimed by the cleanup). A row in state 2 without a notice_id lost its notice (deleted, or its
-- account was): jobs.rs removes the object and the row, and does the same with an upload no
-- notice took within an hour.
-- signature: by the notice's signer over the media string (operator.rs); NULL until attached.
CREATE TABLE IF NOT EXISTS operator_media (
    id          CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    notice_id   BIGINT UNSIGNED NULL,
    sha256      BINARY(32) NOT NULL,
    size        BIGINT NOT NULL,
    mime        VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    signature   BINARY(64) NULL,
    state       TINYINT NOT NULL DEFAULT 0,
    created_at  BIGINT NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_operator_media_notice (notice_id),
    KEY idx_operator_media_sha256 (sha256),
    CONSTRAINT fk_operator_media_notice FOREIGN KEY (notice_id) REFERENCES operator_notices (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
