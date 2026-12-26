import { useState } from 'react'
import { METHOD_LABEL } from '../lib/estate.js'

// Bottom to top. Classical and refused never touch: the two are too close in lightness to tell
// apart side by side (validate_palette.js, normal-vision ΔE 12.5), so neutral "failed" sits between.
const STACK = [
  ['hybrid', 'hybrid', 'bg-hybrid'],
  ['classical', 'classical', 'bg-classical'],
  ['failed', 'failed', 'bg-[#737373]'],
  ['refused', 'refused by policy', 'bg-refused'],
]

const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const niceMax = (n) => {
  if (n <= 4) return 4
  const step = 10 ** Math.floor(Math.log10(n))
  return Math.ceil(n / step) * step
}

// Handshakes that took place but never reached the gateway. Not stacked: they have no outcome.
const LOST = 'bg-[repeating-linear-gradient(135deg,var(--color-ink)_0_2px,transparent_2px_4px)]'

/** Handshakes per 10 seconds over the last five minutes, stacked by outcome, and any lost. */
export function HandshakeChart({ series: buckets }) {
  const totals = Object.fromEntries(STACK.map(([key]) => [key, buckets.reduce((n, b) => n + b[key], 0)]))
  const lost = buckets.reduce((n, b) => n + (b.lost ?? 0), 0)
  const max = niceMax(Math.max(0, ...buckets.map((b) => STACK.reduce((n, [key]) => n + b[key], 0))))
  const [hover, setHover] = useState(null)
  const shown = hover == null ? null : buckets[hover]

  return (
    <figure className="space-y-3">
      <figcaption className="sr-only">
        TLS handshakes per 10 seconds over the last five minutes, by outcome. The table below lists every interval.
      </figcaption>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-ink">
        {STACK.map(([key, word, fill]) => (
          <li key={key} className="flex items-center gap-1.5">
            <span aria-hidden="true" className={`size-2 rounded-sm ${fill}`} />
            {word}
            <span className="text-faint tabular-nums">{totals[key]}</span>
          </li>
        ))}
        {lost > 0 && (
          <li className="flex items-center gap-1.5">
            <span aria-hidden="true" className={`h-2 w-3 rounded-sm ${LOST}`} />
            lost, not counted
            <span className="text-faint tabular-nums">{lost}</span>
          </li>
        )}
      </ul>

      <div className="relative grid grid-cols-[2rem_1fr] gap-x-2" aria-hidden="true">
        <div className="relative h-40 font-mono text-[11px] text-faint tabular-nums">
          <span className="absolute -top-1.5 right-0">{max}</span>
          <span className="absolute top-1/2 right-0 -translate-y-1/2">{max / 2}</span>
          <span className="absolute right-0 -bottom-1.5">0</span>
        </div>
        <div className="relative h-40 border-b border-line" onPointerLeave={() => setHover(null)}>
          <div className="pointer-events-none absolute inset-x-0 top-0 border-t border-dashed border-line" />
          <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-line" />
          <div className="absolute inset-0 flex items-end gap-0.5">
            {buckets.map((bucket, i) => (
              <div
                key={bucket.start}
                onPointerEnter={() => setHover(i)}
                className={`flex h-full flex-1 flex-col-reverse justify-start gap-[2px] rounded-t-sm ${hover === i ? 'bg-well/70' : ''}`}
              >
                {STACK.map(([key, , fill], s) =>
                  bucket[key] ? (
                    <div
                      key={key}
                      className={`${fill} ${STACK.slice(s + 1).some(([k]) => bucket[k]) ? '' : 'rounded-t-[3px]'}`}
                      style={{ height: `calc(${(bucket[key] / max) * 100}% - 2px)`, minHeight: 2 }}
                    />
                  ) : null,
                )}
              </div>
            ))}
          </div>
          {shown && (
            <div
              className="pointer-events-none absolute top-2 z-10 w-44 rounded-md border border-line bg-raised p-2 font-mono text-[11px] text-ink"
              style={
                hover < buckets.length / 2
                  ? { left: `${((hover + 1) / buckets.length) * 100}%` }
                  : { right: `${((buckets.length - hover) / buckets.length) * 100}%` }
              }
            >
              <p className="mb-1.5 text-faint">
                {clock(shown.start)}–{clock(shown.start + 10_000)}
              </p>
              {STACK.map(([key, word, fill]) => (
                <p key={key} className="flex items-center gap-1.5">
                  <span className={`h-0.5 w-2.5 ${fill}`} />
                  <span className="tabular-nums">{shown[key]}</span>
                  <span className="text-muted">{word}</span>
                </p>
              ))}
              {shown.lost > 0 && (
                <p className="mt-1 flex items-center gap-1.5">
                  <span className={`h-1.5 w-2.5 ${LOST}`} />
                  <span className="tabular-nums">{shown.lost}</span>
                  <span className="text-muted">lost, not counted</span>
                </p>
              )}
            </div>
          )}
        </div>
        <div />
        {lost > 0 && (
          // Under each interval that lost handshakes: its counts above are short.
          <div className="mt-1 flex h-1.5 gap-0.5">
            {buckets.map((bucket) => (
              <div key={bucket.start} className={`flex-1 rounded-sm ${bucket.lost ? LOST : ''}`} />
            ))}
          </div>
        )}
        {lost > 0 && <div />}
        <div className="mt-1.5 flex justify-between font-mono text-[11px] text-faint">
          <span>5 min ago</span>
          <span>now</span>
        </div>
      </div>

      <details className="group">
        <summary className="cursor-pointer font-mono text-[11px] text-muted hover:text-ink">Show as a table</summary>
        <div className="mt-2 max-h-56 overflow-y-auto rounded border border-line">
          <table className="w-full font-mono text-[11px] tabular-nums">
            <caption className="sr-only">Handshakes per 10 seconds, newest first</caption>
            <thead className="sticky top-0 bg-panel text-faint">
              <tr>
                <th scope="col" className="px-2 py-1 text-left font-normal">
                  From
                </th>
                {STACK.map(([key, word]) => (
                  <th key={key} scope="col" className="px-2 py-1 text-right font-normal">
                    {word}
                  </th>
                ))}
                {lost > 0 && (
                  <th scope="col" className="px-2 py-1 text-right font-normal">
                    lost
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {[...buckets].reverse().map((bucket) => (
                <tr key={bucket.start} className="border-t border-line">
                  <th scope="row" className="px-2 py-1 text-left font-normal text-muted">
                    {clock(bucket.start)}
                  </th>
                  {STACK.map(([key]) => (
                    <td key={key} className="px-2 py-1 text-right text-ink">
                      {bucket[key]}
                    </td>
                  ))}
                  {lost > 0 && <td className="px-2 py-1 text-right text-ink">{bucket.lost}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  )
}

const SHARE = [
  ['classical', 'classical', 'bg-classical'],
  ['hybrid', 'hybrid', 'bg-hybrid'],
  ['pqc', 'post-quantum', 'bg-pqc'],
]

/** Services per crypto state as one segmented bar, each segment named below. */
export function ShareBar({ share }) {
  const total = SHARE.reduce((n, [key]) => n + share[key], 0)
  return (
    <div className="space-y-2">
      <div aria-hidden="true" className="flex h-2 gap-[2px] overflow-hidden rounded-sm bg-well">
        {total > 0 &&
          SHARE.map(([key, , fill]) =>
            share[key] ? <div key={key} className={fill} style={{ flexGrow: share[key] }} /> : null,
          )}
      </div>
      <ul className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-ink">
        {SHARE.map(([key, word, fill]) => (
          <li key={key} className="flex items-center gap-1.5">
            <span aria-hidden="true" className={`size-2 rounded-sm ${fill}`} />
            <span className="tabular-nums">{share[key]}</span>
            <span className="text-muted">{word}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Hosts each discovery method has covered, out of every host in scope. */
export function CoverageBars({ coverage }) {
  const methods = Object.keys(METHOD_LABEL).map(
    (method) => coverage.by_method.find((m) => m.method === method) ?? { method, covered_assets: 0 },
  )
  return (
    <table className="w-full font-mono text-[11px]">
      <caption className="sr-only">Hosts covered by each discovery method</caption>
      <tbody>
        {methods.map(({ method, covered_assets }) => (
          <tr key={method}>
            <th scope="row" className="w-28 py-1.5 pr-3 text-left font-normal text-muted">
              {METHOD_LABEL[method]}
            </th>
            <td className="py-1.5">
              <div aria-hidden="true" className="h-2 rounded-sm bg-well">
                <div
                  className="h-full rounded-sm bg-muted"
                  style={{ width: `${coverage.total_assets ? (covered_assets / coverage.total_assets) * 100 : 0}%` }}
                />
              </div>
            </td>
            <td className="w-24 py-1.5 pl-3 text-right text-ink tabular-nums">
              {covered_assets} of {coverage.total_assets}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
