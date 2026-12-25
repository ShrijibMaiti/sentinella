-- The transparency ledger. Each row is one leaf: the exact bytes that were hashed into the
-- Merkle tree, in order. The control plane rebuilds the tree from these rows when it starts.
CREATE TABLE ledger_entries (
    idx         BIGINT PRIMARY KEY CHECK (idx >= 0),
    id          UUID NOT NULL UNIQUE,
    leaf        BYTEA NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL
);

-- Append-only: rows are added, never changed or removed.
CREATE FUNCTION ledger_entries_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ledger_entries is append-only';
END
$$;

CREATE TRIGGER ledger_entries_no_change
    BEFORE UPDATE OR DELETE ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION ledger_entries_append_only();

CREATE TRIGGER ledger_entries_no_truncate
    BEFORE TRUNCATE ON ledger_entries
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_entries_append_only();
