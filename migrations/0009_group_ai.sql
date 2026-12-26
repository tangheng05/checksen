-- Groups protected before this were told that their checks never use AI.
ALTER TABLE protected_chats ADD COLUMN uses_ai BOOLEAN NOT NULL DEFAULT false;
