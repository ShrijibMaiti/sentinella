CREATE TABLE hosts (
    id          UUID PRIMARY KEY,
    fqdn        TEXT NOT NULL,
    subnet      TEXT,
    in_scope    BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen   TIMESTAMPTZ,
    UNIQUE (fqdn)
);

CREATE TABLE services (
    id                   UUID PRIMARY KEY,
    host_id              UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port                 INTEGER NOT NULL CHECK (port > 0 AND port <= 65535),
    proto                TEXT NOT NULL CHECK (proto IN ('tcp', 'udp')),
    link_type            TEXT NOT NULL CHECK (link_type IN ('dynamic', 'static', 'appliance', 'unknown')),
    tls_library          TEXT,
    tls_library_version  TEXT,
    UNIQUE (host_id, port, proto)
);

CREATE INDEX idx_services_host_id ON services(host_id);
