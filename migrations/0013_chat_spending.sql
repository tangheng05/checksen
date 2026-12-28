-- What answering typed questions cost, which is also in micro_usd, so it can stop first.
ALTER TABLE ai_spending ADD COLUMN chat_micro_usd BIGINT NOT NULL DEFAULT 0;
