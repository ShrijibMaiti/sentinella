// The agent's authorisation, as in backend/crypto/src/scope.rs: VerifiedScope::verify, then
// authorize_service. Same order, same refusal messages, and hosts matched by host_id as there: a
// request names the host by its ID, never by a name that DNS could change.

export const MANIFEST = {
  version: 12,
  issued_at: '2026-12-21T09:00:00Z',
  expires_at: '2027-01-31T00:00:00Z',
  hosts: [
    {
      host_id: '4b1f6c2e-8d3a-5e71-9c40-2a6f1d8e7b35',
      fqdn: 'payments-api.internal',
      subnet: null,
      addresses: ['10.0.4.12'],
      services: [{ port: 443, proto: 'tcp' }],
      scan_paths: [],
    },
    {
      host_id: '9e2d7a14-3c5b-5f86-a1e9-6b0c4d2f8a71',
      fqdn: 'orders.internal',
      subnet: null,
      addresses: ['10.0.4.20'],
      services: [{ port: 8443, proto: 'tcp' }],
      scan_paths: [],
    },
  ],
}

export const STEPS = ['signatures', 'expiry', 'host', 'service']

/** Returns the step that refused the request (or null) and the agent's message. */
export function checkScope(manifest, { tampered, now, host_id, port, proto }) {
  if (tampered) return { failed: 'signatures', message: 'scope manifest signature is invalid' }
  if (now >= new Date(manifest.expires_at)) return { failed: 'expiry', message: 'scope manifest has expired' }
  const host = manifest.hosts.find((h) => h.host_id === host_id)
  if (!host) return { failed: 'host', message: 'host is not in scope' }
  if (!host.services.some((s) => s.port === port && s.proto === proto)) {
    return { failed: 'service', message: 'service is not in scope' }
  }
  return { failed: null, message: `${host.fqdn}:${port}/${proto}` }
}
