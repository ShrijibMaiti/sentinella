import { expect, test } from 'vitest'
import { cryptoShare, primitiveState, riskCounts, serviceRows } from './estate.js'

const estate = [
  {
    fqdn: 'edge-01',
    how_found: ['ebpf'],
    services: [
      { id: 'a', port: 443 },
      { id: 'b', port: 8443 },
    ],
  },
]
const findings = [
  { service_id: 'a', risk_level: 'medium', remediation_class: 'proxy' },
  { service_id: 'a', risk_level: 'critical', remediation_class: 'proxy' },
  { service_id: null, risk_level: null },
]
const graph = {
  edges: [
    { to_service_id: 'a', group: 'X25519', last_seen: '2026-01-01T00:00:00Z' },
    { to_service_id: 'a', group: 'X25519MLKEM768', last_seen: '2026-01-02T00:00:00Z' },
  ],
}
const remediations = [
  { service_id: 'a', state: 'hybrid', closed_at: null },
  { service_id: 'b', state: 'staged', closed_at: '2026-01-01T00:00:00Z' },
]

test('joins hosts, findings, the newest edge and the open remediation per service', () => {
  const [a, b] = serviceRows(estate, findings, graph, remediations)
  expect(a).toMatchObject({ name: 'edge-01:443', risk: 'critical', classes: ['proxy'], group: 'X25519MLKEM768', lifecycle: 'hybrid' })
  expect(b).toMatchObject({ name: 'edge-01:8443', risk: null, group: null, lifecycle: 'discovered', remediation: null })
  expect(cryptoShare([a, b])).toEqual({ classical: 1, hybrid: 1, pqc: 0 })
})

test('still renders while resources load', () => {
  expect(serviceRows(undefined, undefined, undefined, undefined)).toEqual([])
  expect(serviceRows(estate)[0].lifecycle).toBe('discovered')
})

test('tells classical, hybrid and post-quantum primitives apart', () => {
  expect(['X25519', 'X25519MLKEM768', 'mldsa65', 'rsa_pkcs1_sha256', null].map(primitiveState)).toEqual([
    'classical',
    'hybrid',
    'pqc',
    'classical',
    null,
  ])
  expect(riskCounts(findings)).toEqual({ critical: 1, high: 0, medium: 1, low: 0, unscored: 1 })
})
