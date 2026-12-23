import { expect, test } from 'vitest'
import { bucketize, outcome, summarize } from './handshakes.js'

const at = (ms) => new Date(ms).toISOString()
const ok = (group, ms, latency_us = 1000) => ({ success: true, group, at: at(ms), latency_us })
const fail = (failure, ms) => ({ success: false, failure, at: at(ms), latency_us: 0 })

test('names the outcome from the negotiated group and the failure', () => {
  expect([ok('X25519MLKEM768', 0), ok('x25519', 0), fail('refused', 0), fail('client', 0)].map(outcome)).toEqual([
    'hybrid',
    'classical',
    'refused',
    'failed',
  ])
})

test('counts into 10s buckets ending at now and drops what falls outside', () => {
  const now = 1_000_000
  const buckets = bucketize([ok('X25519MLKEM768', now - 1), ok('X25519', now - 1), fail('service', now - 15_000), ok('X25519', now - 400_000)], now)
  expect(buckets).toHaveLength(30)
  expect(buckets.at(-1)).toMatchObject({ hybrid: 1, classical: 1, failed: 0 })
  expect(buckets.at(-2)).toMatchObject({ failed: 1 })
  expect(buckets.reduce((n, b) => n + b.classical + b.hybrid + b.failed + b.refused, 0)).toBe(3)
})

test('summarises success rate and latency of successful handshakes only', () => {
  const s = summarize([ok('X25519MLKEM768', 0, 100), ok('X25519', 0, 300), ok('X25519', 0, 200), fail('refused', 0)])
  expect(s).toMatchObject({ total: 4, successRate: 0.75, p50: 200, p95: 300 })
  expect(s.failures).toEqual({ refused: 1, client: 0, service: 0 })
  expect(summarize([])).toMatchObject({ successRate: null, p50: null })
})
