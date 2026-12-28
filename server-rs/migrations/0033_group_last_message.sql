-- When a classic group last carried a stored message, to the minute, for the operator's list of
-- groups (active groups apart from abandoned ones). Only the time: never the sender, and the
-- content stays end-to-end encrypted. Nullable, so existing groups read as "unknown" and the
-- column is added in place (no table copy) on a live database.
ALTER TABLE chat_groups ADD COLUMN last_message_at BIGINT NULL;
