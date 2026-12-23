CREATE TABLE graph_edges (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    from_host_id    UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    from_service_id UUID REFERENCES services(id) ON DELETE CASCADE,
    to_addr         TEXT NOT NULL,
    to_service_id   UUID REFERENCES services(id) ON DELETE CASCADE,
    kx_group        TEXT,
    sigalg          TEXT,
    last_seen       TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_graph_edges_from_host ON graph_edges(from_host_id);
CREATE INDEX idx_graph_edges_to_service ON graph_edges(to_service_id);
