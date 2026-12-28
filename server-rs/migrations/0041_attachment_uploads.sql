-- 41: attachments uploaded in pieces, so that an upload that broke off goes on where it was
-- (docs/API.md section 10, api/attachment_uploads.rs).
--
-- The pieces held, each an object of its own in the object store under `pieces/<id>`. The row
-- is written before the object (confirmed = 0), so that whatever happens in between, jobs.rs
-- finds the object. No foreign key: the rows outlive the attachment until their objects are
-- removed.
CREATE TABLE IF NOT EXISTS attachment_pieces (
    id            CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    attachment_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    start         BIGINT NOT NULL,
    size          BIGINT NOT NULL,
    confirmed     TINYINT UNSIGNED NOT NULL DEFAULT 0,
    created_at    BIGINT NOT NULL,
    PRIMARY KEY (id),
    KEY idx_attachment_pieces_attachment (attachment_id, start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- upload_device: the device that sends the pieces; NULL for an attachment sent whole with
-- PUT /v1/attachments/{id}. received: how many of its bytes, from the beginning, are held.
ALTER TABLE attachments
    ADD COLUMN upload_device TINYINT UNSIGNED NULL,
    ADD COLUMN received BIGINT NOT NULL DEFAULT 0;
