-- Who can sign in to the console. `sentinella-operator` adds them.
CREATE TABLE operators (
    username      TEXT PRIMARY KEY CHECK (username ~ '^[A-Za-z0-9._@-]{1,64}$'),
    -- Argon2id, in the PHC string format.
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per sign-in: the refresh token that is current, so that a stolen one used twice is caught.
-- shortcut: rows of sessions that ended stay; delete those older than seven days if the table grows.
CREATE TABLE refresh_token_families (
    family_id   TEXT PRIMARY KEY,
    current_jti TEXT,
    revoked     BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Access tokens of those who signed out, until they expire.
-- shortcut: rows stay; ones older than five minutes refer to expired tokens and can be deleted.
CREATE TABLE revoked_tokens (
    jti        TEXT PRIMARY KEY,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
