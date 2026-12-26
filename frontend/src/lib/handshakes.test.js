import { expect, test } from 'vitest'
import { combine, outcome } from './handshakes.js'

const at = (ms) => new Date(ms).toISOString()
const ok = (group, ms, service_id = 'a') => ({ service_id, success: true, group, at: at(ms), latency_us: 1000 })
const fail = (failure, ms, service_id = 'a') => ({ service_id, success: false, failure, at: at(ms), latency_us: 0 })

test('names the outcome from the negotiated group and the failure', () => {
  expect([ok('X25519MLKEM768', 0), ok('x25519', 0), fail('refused', 0), fail('client', 0)].map(outcome)).toEqual([
    'hybrid',
    'classical',
    'refused',
    'failed',
  ])
})

const now = 1_000_005_000
const health = {
  checked_at: at(now - 3_000),
  handshakes: {
    total: 4,
    succeeded: 3,
    hybrid: 2,
    refused: 1,
    failed: { client: 0, service: 0 },
    p50_ms: 1.5,
    p95_ms: 2,
    window_complete: true,
    dropped_events: 0,
  },
  services: { a: { total: 4, succeeded: 3, hybrid: 2, sample_count: 3, p95_ms: 2, last_at: at(now - 4_000) } },
  // The gateway's intervals end at its own clock; one has since left the window.
  series: [
    { start: at(1_000_000_000 - 300_000), classical: 9, hybrid: 0, refused: 0, failed: 0 },
    { start: at(1_000_000_000 - 10_000), classical: 1, hybrid: 0, refused: 1, failed: 0 },
    { start: at(1_000_000_000), classical: 0, hybrid: 2, refused: 0, failed: 0 },
  ],
}

test("takes the gateway's counts as they were read", () => {
  const s = combine(health, [], now)
  expect(s.series).toHaveLength(30)
  expect(s.series.at(-1)).toMatchObject({ start: 1_000_000_000, hybrid: 2 })
  expect(s.series.at(-2)).toMatchObject({ classical: 1, refused: 1 })
  expect(s.series.reduce((n, i) => n + i.classical, 0)).toBe(1)
  expect(s).toMatchObject({ total: 4, successRate: 1, p50: 1500, p95: 2000, last: at(now - 4_000), complete: true })
  expect(s.services).toEqual([expect.objectContaining({ id: 'a', successRate: 1, hybridShare: 2 / 3, p95: 2000 })])
})

test('adds only the events that came after the read', () => {
  const s = combine(
    health,
    [ok('X25519', now - 3_500), ok('X25519MLKEM768', now - 1_000, 'b'), fail('service', now - 500)],
    now,
  )
  expect(s.total).toBe(6)
  expect(s.failures).toEqual({ refused: 1, client: 0, service: 1 })
  expect(s.successRate).toBe(4 / 5)
  expect(s.series.at(-1).hybrid).toBe(3)
  expect(s.series.at(-1).failed).toBe(1)
  expect(s.services.map((r) => [r.id, r.total, r.successRate])).toEqual([
    ['a', 5, 3 / 4],
    ['b', 1, 1],
  ])
  expect(s.last).toBe(at(now - 500))
})

test('shows nothing before the first read but what the stream brings', () => {
  const s = combine(undefined, [fail('refused', now)], now)
  expect(s).toMatchObject({ total: 1, successRate: null, p95: null, complete: true })
  expect(s.services[0]).toMatchObject({ id: 'a', samples: 0, successRate: null })
})

test('lost handshakes mark their interval and service, and are in no other count', () => {
  const health = {
    checked_at: at(now),
    handshakes: {
      total: 1,
      succeeded: 1,
      hybrid: 1,
      refused: 0,
      failed: { client: 0, service: 0 },
      window_complete: false,
      lost: 7,
      dropped_events: 9,
    },
    services: { a: { total: 1, succeeded: 1, hybrid: 1, sample_count: 1, last_at: at(now - 1_000), lost: 5 } },
    series: [
      { start: at(now - 60_000), classical: 0, hybrid: 0, refused: 0, failed: 0, lost: 5 },
      { start: at(now), classical: 0, hybrid: 1, refused: 0, failed: 0, lost: 2 },
    ],
  }
  const s = combine(health, [], now)
  expect(s).toMatchObject({ complete: false, lost: 7, dropped: 9, total: 1, successRate: 1 })
  expect(s.series.filter((i) => i.lost).map((i) => i.lost)).toEqual([5, 2])
  expect(s.series.at(-1)).toMatchObject({ hybrid: 1, lost: 2 })
  expect(s.services[0].lost).toBe(5)
})
