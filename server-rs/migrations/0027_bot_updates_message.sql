-- A message a user sends to a bot is accepted once: the repeat is looked up by its id among the
-- bot's updates. By index, not by reading every waiting update of the bot.
ALTER TABLE bot_updates ADD KEY idx_bot_updates_message (bot_id, message_id);
