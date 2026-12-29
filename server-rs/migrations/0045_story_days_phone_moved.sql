-- 45: of the notes that an account posted a story only the day is kept (api/stories.rs), and an
-- account whose phone number was confirmed by another one is told so (api/accounts.rs).
--
-- created_at: midnight (UTC) of the day, ms since the epoch.
UPDATE story_posts SET created_at = created_at - MOD(created_at, 86400000);
-- When the account's number went to another account; NULL again once it confirms or removes a
-- number. Read with the account's devices (docs/API.md section 3).
ALTER TABLE accounts
    ADD COLUMN phone_moved_at BIGINT NULL;
