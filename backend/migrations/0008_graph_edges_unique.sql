-- Enables upsert-by-identity for connections, since GraphEdge has no own ID.
-- NULLS NOT DISTINCT so (host, NULL, addr) collides with itself instead of
-- allowing duplicate anonymous-source edges (plain UNIQUE treats NULLs as distinct).
CREATE UNIQUE INDEX uq_graph_edges_identity
    ON graph_edges
    USING btree (from_host_id, from_service_id, to_addr)
    NULLS NOT DISTINCT;
