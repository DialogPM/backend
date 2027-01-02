-- 47: the language the app was in when it asked for a phone confirmation code, for the reply sent
-- once the number is confirmed (docs/API.md section 3, api/phone_confirm.rs).
--
-- lang: one of confirm_texts::CONFIRMED; NULL = not said, or not one of ours: English.
ALTER TABLE phone_confirmations
    ADD COLUMN lang VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NULL;
