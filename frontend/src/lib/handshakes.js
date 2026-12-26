/** What a handshake.completed event says about the connection, in the order the chart stacks them. */
export const OUTCOMES = ['classical', 'hybrid', 'refused', 'failed']
const STEP = 10_000
const STEPS = 30

export function outcome(event) {
  if (event.success) return /mlkem/i.test(event.group ?? '') ? 'hybrid' : 'classical'
  return event.failure === 'refused' ? 'refused' : 'failed'
}

// The gateway gives latencies in milliseconds; the console shows microseconds.
const us = (ms) => (ms == null ? null : Math.round(ms * 1000))
const later = (a, b) => (a == null || (b != null && Date.parse(b) > Date.parse(a)) ? b : a)

/**
 * Handshakes over the last five minutes: the gateway's counts as of `health.checked_at`, plus the
 * events the stream delivered since, so the figures move between reads. Latency percentiles are
 * the gateway's alone. `series` ends with the 10-second interval under way at `now`, oldest first.
 * Success rates leave out handshakes refused by policy, as the gateway's SLO does. `lost` counts
 * handshakes that took place but never reached the gateway: they are in no other count.
 */
export function combine(health, events, now) {
  const since = health ? Date.parse(health.checked_at) : -Infinity
  const first = Math.floor(now / STEP) * STEP - (STEPS - 1) * STEP
  const series = Array.from({ length: STEPS }, (_, i) => ({
    start: first + i * STEP,
    classical: 0,
    hybrid: 0,
    refused: 0,
    failed: 0,
    lost: 0,
  }))
  const add = (start, counts) => {
    const interval = series[Math.floor((start - first) / STEP)]
    if (interval) for (const o of [...OUTCOMES, 'lost']) interval[o] += counts[o] ?? 0
  }
  for (const interval of health?.series ?? []) add(Date.parse(interval.start), interval)

  const h = health?.handshakes
  const totals = {
    total: h?.total ?? 0,
    succeeded: h?.succeeded ?? 0,
    hybrid: h?.hybrid ?? 0,
    failures: { refused: h?.refused ?? 0, client: h?.failed.client ?? 0, service: h?.failed.service ?? 0 },
    p50: us(h?.p50_ms),
    p95: us(h?.p95_ms),
  }
  const services = new Map(
    Object.entries(health?.services ?? {}).map(([id, s]) => [
      id,
      {
        id,
        total: s.total,
        succeeded: s.succeeded,
        hybrid: s.hybrid,
        samples: s.sample_count,
        p95: us(s.p95_ms),
        last: s.last_at,
        lost: s.lost ?? 0,
      },
    ]),
  )
  let last = null
  for (const s of services.values()) last = later(last, s.last)

  for (const event of events) {
    const at = Date.parse(event.at)
    if (!(at > since)) continue
    const o = outcome(event)
    add(at, { [o]: 1 })
    const s = services.get(event.service_id) ?? {
      id: event.service_id,
      total: 0,
      succeeded: 0,
      hybrid: 0,
      samples: 0,
      p95: null,
      last: null,
      lost: 0,
    }
    services.set(event.service_id, s)
    for (const count of [totals, s]) {
      count.total += 1
      if (event.success) {
        count.succeeded += 1
        if (o === 'hybrid') count.hybrid += 1
      }
    }
    if (event.success || event.failure !== 'refused') s.samples += 1
    if (!event.success && event.failure in totals.failures) totals.failures[event.failure] += 1
    s.last = later(s.last, event.at)
    last = later(last, event.at)
  }

  const samples = totals.succeeded + totals.failures.client + totals.failures.service
  return {
    series,
    ...totals,
    successRate: samples ? totals.succeeded / samples : null,
    services: [...services.values()]
      .map((s) => ({
        ...s,
        successRate: s.samples ? s.succeeded / s.samples : null,
        hybridShare: s.succeeded ? s.hybrid / s.succeeded : null,
      }))
      .sort((a, b) => b.total - a.total),
    last,
    complete: h?.window_complete ?? true,
    lost: h?.lost ?? 0,
    dropped: h?.dropped_events ?? 0,
  }
}
