CREATE TABLE remediations (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id  UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    class       TEXT NOT NULL CHECK (class IN ('interposer', 'proxy', 'plan')),
    state       TEXT NOT NULL DEFAULT 'discovered' CHECK (state IN (
                    'discovered', 'staged', 'hybrid', 'pqc_preferred', 'classical_deprecated'
                )),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at   TIMESTAMPTZ
);

CREATE UNIQUE INDEX uq_remediations_active_per_service
    ON remediations(service_id) WHERE closed_at IS NULL;

CREATE TABLE plan_items (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id  UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    owner       TEXT,
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done')),
    due         TIMESTAMPTZ
);

CREATE INDEX idx_plan_items_finding_id ON plan_items(finding_id);
