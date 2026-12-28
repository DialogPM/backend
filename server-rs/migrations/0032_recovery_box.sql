-- 32: recovery replaces the recovery phrase (security audit of 17 December 2026).
--
-- Recovering an account gives it a new recovery phrase, so whoever held the old one (or the
-- account secret behind it) cannot recover the account again. The account secret itself does
-- not change (it is the root of the identity key), so the new phrase opens a copy of it that
-- the client encrypted under the new phrase: recovery_box. The server cannot open it. NULL:
-- the account was never recovered by an app that replaces the phrase, and the phrase still
-- derives the account secret directly. account_numbers keeps it, as it keeps the recovery key,
-- for an account deleted for inactivity.
ALTER TABLE accounts ADD COLUMN recovery_box VARBINARY(256) NULL;
ALTER TABLE account_numbers ADD COLUMN recovery_box VARBINARY(256) NULL;
