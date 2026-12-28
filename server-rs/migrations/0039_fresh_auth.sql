-- 39: accounts that ask for the password again before security changes (docs/API.md section 2,
-- "Asking for the password again"). Off for every existing account: apps that do not know the
-- setting send no password with those requests and must keep working.
ALTER TABLE accounts ADD COLUMN fresh_auth TINYINT NOT NULL DEFAULT 0;
