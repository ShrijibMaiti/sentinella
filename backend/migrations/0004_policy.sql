CREATE TABLE policy (
    service_id          UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    non_downgradable    BOOLEAN NOT NULL DEFAULT FALSE,
    set_by              TEXT NOT NULL,
    set_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
