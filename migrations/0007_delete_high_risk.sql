-- Set by `/protect delete` and `/protect warn`.
ALTER TABLE protected_chats ADD COLUMN delete_high_risk BOOLEAN NOT NULL DEFAULT false;
