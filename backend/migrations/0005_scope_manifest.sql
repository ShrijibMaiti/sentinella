CREATE TABLE scope_manifest (
    version               INTEGER PRIMARY KEY,
    manifest              BYTEA NOT NULL,
    ed25519_signature     BYTEA NOT NULL,
    ml_dsa_65_signature   BYTEA NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
