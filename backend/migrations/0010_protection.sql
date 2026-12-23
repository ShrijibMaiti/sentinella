-- One row per service, replaced each time (not upserted-and-merged like
-- findings/services/connections -- Protection fully replaces the prior report).
-- No FK on remediation_id: the command-line remediate tool uses IDs that
-- are not necessarily in the remediations table.
CREATE TABLE protection (
    service_id      UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    remediation_id  UUID NOT NULL,
    state           TEXT NOT NULL CHECK (state IN (
                        'discovered', 'staged', 'hybrid', 'pqc_preferred', 'classical_deprecated'
                    )),
    problem         TEXT,
    checked_at      TIMESTAMPTZ NOT NULL
);
