-- What a reporter chose to add to a report (POST /v1/report), for the operator to see why it
-- was made. Both are cleared 30 days after the report was resolved and at most 90 days after
-- it was last made (jobs.rs); the row stays.
-- comment: up to 500 characters written by the reporter.
-- messages: JSON array of at most 20 messages of their conversation, sent only when the
-- reporter ticks it ({"from_reporter", "sent_at", "kind", "text"}, checked and re-serialized by
-- api/security.rs). Copied by the reporter's app: the server cannot verify them.
ALTER TABLE spam_reports
    ADD COLUMN comment VARCHAR(500) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    ADD COLUMN messages MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;
