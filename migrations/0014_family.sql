-- Who gets an alert when /guard finds a scam. People are found by an HMAC of their Telegram ID;
-- the sealed columns are the IDs encrypted, since the bot has to write to both. Never a message,
-- a name, who sent a scam or a list of alerts. Deleted by either person, or by /forget.
CREATE TABLE family_links (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    helper_hash BYTEA NOT NULL,
    protected_hash BYTEA NOT NULL,
    helper_sealed BYTEA NOT NULL,
    protected_sealed BYTEA NOT NULL,
    label TEXT NOT NULL,
    since TIMESTAMPTZ NOT NULL DEFAULT now(),
    guard_on BOOLEAN NOT NULL DEFAULT false,
    guard_off_at TIMESTAMPTZ,
    -- What the helper was last told about the guard.
    told_on BOOLEAN NOT NULL DEFAULT false,
    last_worked DATE,
    nudged_at TIMESTAMPTZ,
    reminded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (helper_hash, protected_hash)
);

CREATE INDEX family_links_protected ON family_links (protected_hash);

-- Each works once, for a day.
CREATE TABLE family_invites (
    code_hash BYTEA PRIMARY KEY,
    helper_hash BYTEA NOT NULL,
    helper_sealed BYTEA NOT NULL,
    label TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '24 hours'
);

CREATE INDEX family_invites_helper ON family_invites (helper_hash);
