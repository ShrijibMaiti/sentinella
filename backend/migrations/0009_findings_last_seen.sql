-- Lets the risk scorer / reporting distinguish a fixed problem from a current one.
-- Control-plane-only column; shared/types::Finding does not change.
ALTER TABLE findings ADD COLUMN last_seen TIMESTAMPTZ NOT NULL DEFAULT now();
