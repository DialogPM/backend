-- 25: an alias may have a display name ("Support for MyApp", a person's name): whoever finds
-- the account through the alias is shown it as the person found. As public as the alias
-- itself (anyone who looks the alias up gets it), which is why it is stored in the clear.
-- NULL: no name, the alias is shown as before.
ALTER TABLE username_aliases ADD COLUMN display_name VARCHAR(64) NULL;
