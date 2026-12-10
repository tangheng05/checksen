-- The language someone chose with /lang or writes in, keyed by an HMAC of their Telegram ID
-- like reports; deleted 30 days after it was last set, or by /forget.
CREATE TABLE user_languages (
    user_hash BYTEA PRIMARY KEY,
    lang TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX user_languages_updated ON user_languages (updated_at);
