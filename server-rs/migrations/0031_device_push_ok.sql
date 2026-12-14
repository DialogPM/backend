-- When a push provider last accepted a wake-up for the device. A phone that only shows
-- notifications never talks to the server (iOS shows them without starting the app), so
-- last_seen_at alone made it look abandoned and the maintenance job unlinked it while its
-- owner used another device. A provider tells us when the app is gone (the token is then
-- cleared), so an accepted wake-up means the app is still installed.
ALTER TABLE devices ADD COLUMN push_ok_at BIGINT NULL;
