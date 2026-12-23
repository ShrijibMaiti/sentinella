/** What a handshake.completed event says about the connection, in the order the chart stacks them. */
export const OUTCOMES = ['classical', 'hybrid', 'refused', 'failed']

export function outcome(event) {
  if (event.success) return /mlkem/i.test(event.group ?? '') ? 'hybrid' : 'classical'
  return event.failure === 'refused' ? 'refused' : 'failed'
}

/** Counts per `step` over the `span` before `now`, oldest first. */
export function bucketize(events, now, { span = 300_000, step = 10_000 } = {}) {
  const count = Math.ceil(span / step)
  const end = Math.ceil(now / step) * step
  const buckets = Array.from({ length: count }, (_, i) => ({
    start: end - (count - i) * step,
    classical: 0,
    hybrid: 0,
    refused: 0,
    failed: 0,
  }))
  for (const event of events) {
    const index = Math.floor((Date.parse(event.at) - buckets[0].start) / step)
    if (index >= 0 && index < count) buckets[index][outcome(event)] += 1
  }
  return buckets
}

const percentile = (sorted, p) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] : null)

/** Totals, success rate and latency percentiles (microseconds) of the events given. */
export function summarize(events) {
  const counts = Object.fromEntries(OUTCOMES.map((o) => [o, 0]))
  const failures = { refused: 0, client: 0, service: 0 }
  for (const event of events) {
    counts[outcome(event)] += 1
    if (!event.success && event.failure in failures) failures[event.failure] += 1
  }
  const latencies = events
    .filter((e) => e.success)
    .map((e) => e.latency_us)
    .sort((a, b) => a - b)
  const succeeded = counts.classical + counts.hybrid
  return {
    total: events.length,
    counts,
    failures,
    successRate: events.length ? succeeded / events.length : null,
    p50: percentile(latencies, 0.5),
    p95: percentile(latencies, 0.95),
  }
}
