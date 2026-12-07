-- The reservations an account holds are counted and trimmed on every username or alias change
-- (at most a few stay per account): by account, not by scanning the table.
ALTER TABLE username_reservations ADD KEY idx_username_reservations_account (account_id, expires_at);
