-- 49: settings that are lists (the call rules by phone model, call_rules.rs) are longer than 255
-- characters. The longest one the server accepts fits.
ALTER TABLE admin_settings
    MODIFY COLUMN value VARCHAR(8000) CHARACTER SET ascii COLLATE ascii_bin NOT NULL;
