CREATE TABLE findings (
    id                  UUID PRIMARY KEY,
    host_id             UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    service_id          UUID REFERENCES services(id) ON DELETE CASCADE,
    primitive           TEXT NOT NULL CHECK (primitive IN (
                            'rsa', 'dsa', 'dh', 'ecdh', 'ecdsa', 'ec',
                            'x25519', 'ed25519', 'ml_kem', 'ml_dsa', 'x25519_mlkem768'
                        )),
    parameter           TEXT,
    usage               TEXT NOT NULL CHECK (usage IN ('key_exchange', 'signature', 'unknown')),
    location            TEXT NOT NULL,
    how_found           TEXT NOT NULL CHECK (how_found IN ('ebpf', 'active_probe', 'static_scan', 'build_time')),
    risk_level          TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    remediation_class   TEXT CHECK (remediation_class IN ('interposer', 'proxy', 'plan')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_findings_host_id ON findings(host_id);
CREATE INDEX idx_findings_service_id ON findings(service_id);
CREATE INDEX idx_findings_risk_level ON findings(risk_level);

CREATE TABLE cbom_entries (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    cyclonedx_ref   JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id)
);
