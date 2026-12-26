-- Requests for a scan from the public site. Only admins read them; closed ones are deleted after
-- 90 days (gateway::auth::prune), since they hold someone's name and email.
CREATE TABLE scan_requests (
    seq          BIGSERIAL PRIMARY KEY,
    id           UUID NOT NULL UNIQUE,
    name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    email        TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 254),
    organisation TEXT NOT NULL CHECK (length(organisation) BETWEEN 1 AND 200),
    estate       TEXT NOT NULL CHECK (length(estate) BETWEEN 1 AND 2000),
    status       TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'contacted', 'closed')),
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by   TEXT
);
CREATE INDEX scan_requests_closed ON scan_requests (updated_at) WHERE status = 'closed';
