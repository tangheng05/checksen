-- Where a suggestion is in the team's Telegram group, so /forget and the 30 days can remove it.
-- Never its text. Without a user_hash its sender sent /forget, and it only waits to be removed.
CREATE TABLE suggestions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_hash BYTEA,
    chat_id BIGINT NOT NULL,
    message_id INT NOT NULL,
    remove_after TIMESTAMPTZ NOT NULL DEFAULT now() + interval '30 days'
);
