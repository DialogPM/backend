-- Being findable by phone number is opt-in again (migration 0007 had made it the default for
-- every verified number). Nobody can tell who chose it and who got it by default, so everyone
-- is asked again: the apps show the switch "Discoverable by phone number" off.
UPDATE accounts SET discoverable_by_phone = 0;
