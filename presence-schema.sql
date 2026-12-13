CREATE TABLE IF NOT EXISTS presence_sessions (id TEXT PRIMARY KEY NOT NULL, last_seen INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS presence_last_seen ON presence_sessions(last_seen);
