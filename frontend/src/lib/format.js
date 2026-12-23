const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto', style: 'short' })
const STEPS = [
  [60, 'second'],
  [60, 'minute'],
  [24, 'hour'],
  [7, 'day'],
  [Infinity, 'week'],
]

/** "2 min. ago", "in 14 days". */
export function ago(iso, now = Date.now()) {
  if (!iso) return '—'
  let value = (Date.parse(iso) - now) / 1000
  for (const [size, unit] of STEPS) {
    if (Math.abs(value) < size) return relative.format(Math.round(value), unit)
    value /= size
  }
}

export const percent = (ratio) => (ratio == null ? '—' : `${Math.round(ratio * 100)}%`)

/** Microseconds as "4.2 ms" or "850 µs". */
export const latency = (us) => (us == null ? '—' : us >= 1000 ? `${(us / 1000).toFixed(1)} ms` : `${us} µs`)
