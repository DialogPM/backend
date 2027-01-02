-- 48: the language of the account's last phone confirmation by message, for the reply to a code
-- sent again from a number that is already confirmed (docs/API.md section 3, api/phone_confirm.rs).
--
-- phone_lang: as phone_confirmations.lang; NULL = English. Goes with the number.
ALTER TABLE accounts
    ADD COLUMN phone_lang VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NULL;
