// The agent's authorisation, as in backend/crypto/src/scope.rs: VerifiedScope::verify, then
// authorize_service. Same order, same refusal messages.
// shortcut: hosts are matched by fqdn here, the agent matches by host_id; fine for a sample manifest.

export const MANIFEST = {
  version: 12,
  issued_at: '2026-12-21T09:00:00Z',
  expires_at: '2027-01-31T00:00:00Z',
  hosts: [
    { fqdn: 'payments-api.internal', addresses: ['10.0.4.12'], services: [{ port: 443, proto: 'tcp' }] },
    { fqdn: 'orders.internal', addresses: ['10.0.4.20'], services: [{ port: 8443, proto: 'tcp' }] },
  ],
}

export const STEPS = ['signatures', 'expiry', 'host', 'service']

/** Returns the step that refused the request (or null) and the agent's message. */
export function checkScope(manifest, { tampered, now, fqdn, port, proto }) {
  if (tampered) return { failed: 'signatures', message: 'scope manifest signature is invalid' }
  if (now >= new Date(manifest.expires_at)) return { failed: 'expiry', message: 'scope manifest has expired' }
  const host = manifest.hosts.find((h) => h.fqdn === fqdn)
  if (!host) return { failed: 'host', message: 'host is not in scope' }
  if (!host.services.some((s) => s.port === port && s.proto === proto)) {
    return { failed: 'service', message: 'service is not in scope' }
  }
  return { failed: null, message: `${fqdn}:${port}/${proto}` }
}
