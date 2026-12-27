-- What the paid backup AI has cost each month, so a restart never resets its limit.
CREATE TABLE ai_spending (
    month DATE PRIMARY KEY,
    micro_usd BIGINT NOT NULL
);
