-- The keys that signed apps many antivirus engines call a virus. Nothing about who sent them.
CREATE TABLE virus_makers (
    maker TEXT PRIMARY KEY,
    last_seen DATE NOT NULL DEFAULT CURRENT_DATE
);
