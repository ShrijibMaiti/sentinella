import { BadgeCheck, BookLock, HeartPulse, ShieldX } from 'lucide-react'
import { STATE_LABEL, serviceRows } from '../../lib/estate.js'
import { ago, latency, percent } from '../../lib/format.js'
import { useEstate, useHealth, useLedger, useLedgerKey, useVerifiedEntry } from '../data.js'
import { useHandshakes, useLive } from '../liveContext.js'
import { Empty, Loaded, Node, PageHead, QueryError, Skeleton, Well } from '../ui.jsx'

const STREAM = {
  live: 'connected',
  connecting: 'connecting',
  reconnecting: 'reconnecting',
  paused: 'paused by you',
  'signed-out': 'signed out',
}

const uptime = (s) =>
  s < 3600
    ? `${Math.floor(s / 60)} min`
    : s < 86_400
      ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`
      : `${Math.floor(s / 86_400)} days`

function Term({ term, children }) {
  return (
    <div className="flex items-center justify-between gap-3 rounded bg-well px-2.5 py-2 font-mono text-xs">
      <dt className="text-faint">{term}</dt>
      <dd className="truncate text-ink tabular-nums">{children}</dd>
    </div>
  )
}

function HealthPanel() {
  const health = useHealth()
  const estate = useEstate()
  const { status } = useLive()
  const s = useHandshakes()
  const names = Object.fromEntries(serviceRows(estate.data).map((r) => [r.id, r.name]))
  const byService = s.services
  const anyLost = byService.some((row) => row.lost > 0)

  return (
    <Node icon={HeartPulse} title="Health" aside="handshakes over the last 5 minutes" bodyClassName="space-y-4 p-4">
      <dl className="grid gap-1.5 sm:grid-cols-2">
        {health.isPending ? (
          <Skeleton rows={2} className="sm:col-span-2" />
        ) : health.isError ? (
          <QueryError error={health.error} onRetry={() => health.refetch()} className="sm:col-span-2" />
        ) : (
          <>
            <Term term="Gateway">
              {health.data.status} · v{health.data.version}
            </Term>
            <Term term="Up for">{uptime(health.data.uptime_seconds)}</Term>
          </>
        )}
        <Term term="Live stream">{STREAM[status]}</Term>
        <Term term="Last handshake">{s.last ? ago(s.last) : 'none in 5 min'}</Term>
        <Term term="Succeeded">{percent(s.successRate)}</Term>
        <Term term="Latency p50 / p95">
          {latency(s.p50)} / {latency(s.p95)}
        </Term>
        <Term term="Refused by policy">{s.failures.refused}</Term>
        <Term term="Failed: client · service">
          {s.failures.client} · {s.failures.service}
        </Term>
        <Term term="Counted">{s.complete ? 'every handshake' : `not all: ${s.lost} lost in the last 5 min`}</Term>
      </dl>
      {byService.length ? (
        <div className="scroll-table">
          <table className="w-full font-mono text-xs whitespace-nowrap">
            <caption className="sr-only">Handshakes per service over the last five minutes</caption>
            <thead className="text-left text-[11px] text-faint">
              <tr className="border-b border-line">
                {['Service', 'Handshakes', 'Succeeded', 'Hybrid', 'p95', 'Last', ...(anyLost ? ['Lost'] : [])].map(
                  (h) => (
                    <th key={h} scope="col" className="px-3 py-2 font-normal">
                      {h}
                    </th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {byService.map((row) => (
                <tr key={row.id} className="border-b border-line last:border-0">
                  <th scope="row" className="px-3 py-2 text-left font-normal text-ink">
                    {names[row.id] ?? row.id}
                  </th>
                  <td className="px-3 py-2 text-ink tabular-nums">{row.total}</td>
                  <td className="px-3 py-2 text-ink tabular-nums">{percent(row.successRate)}</td>
                  <td className="px-3 py-2 text-ink tabular-nums">{percent(row.hybridShare)}</td>
                  <td className="px-3 py-2 text-ink tabular-nums">{latency(row.p95)}</td>
                  <td className="px-3 py-2 text-muted">{ago(row.last)}</td>
                  {anyLost && <td className="px-3 py-2 text-ink tabular-nums">{row.lost}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty title="No handshakes in the last five minutes">
          Per-service health fills in as agents report handshakes on the services they watch.
        </Empty>
      )}
    </Node>
  )
}

/** One entry, as its own leaf says, once the browser has checked it. */
function LedgerEntry({ entry, publicKey }) {
  const check = useVerifiedEntry(entry, publicKey)
  const verified = check.data?.verified
  const event = check.data?.event ?? entry.event
  return (
    <Well className="flex-wrap">
      <span className="text-faint tabular-nums">#{entry.index}</span>
      <span className="min-w-0 truncate">
        {event.from === event.to ? STATE_LABEL[event.to] : `${STATE_LABEL[event.from]} → ${STATE_LABEL[event.to]}`}
        {event.non_downgradable && ' · refuses classical'}
        {!event.success && ' · failed'}
        <span className="text-muted"> · {event.actor}</span>
      </span>
      <span className="ml-auto flex items-center gap-2">
        {publicKey && !publicKey.trusted ? (
          <span className="flex items-center gap-1 text-refused">
            <ShieldX aria-hidden="true" className="size-3.5" />
            not checked: untrusted key
          </span>
        ) : !publicKey || check.isPending ? (
          <span className="text-faint">checking…</span>
        ) : verified ? (
          <span
            className="flex items-center gap-1 text-ink"
            title="Its proof leads to the tree head, and both the Ed25519 and the ML-DSA-65 signature on that hold"
          >
            <BadgeCheck aria-hidden="true" className="size-3.5" />
            verified
          </span>
        ) : (
          <span className="flex items-center gap-1 text-refused">
            <ShieldX aria-hidden="true" className="size-3.5" />
            {check.isError ? `not checked: ${check.error.message}` : 'does not verify'}
          </span>
        )}
        <span className="text-faint">{ago(entry.recorded_at)}</span>
      </span>
    </Well>
  )
}

const grouped = (hex) => hex.match(/.{1,4}/g).join(' ')

/** Which key signed the ledger, and whether this console was built to trust it. */
function KeyNote({ publicKey }) {
  if (!publicKey.trusted) {
    return (
      <p role="alert" className="flex gap-2 text-sm leading-relaxed text-ink">
        <ShieldX aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-refused" />
        <span>
          The gateway signs with a key this console does not trust, so no entry is checked. Signed by{' '}
          <span className="font-mono text-xs break-all">{grouped(publicKey.fingerprint)}</span>.
        </span>
      </p>
    )
  }
  if (publicKey.pinned) return null
  return (
    <p className="text-xs leading-relaxed text-muted">
      Signed by <span className="font-mono break-all text-ink">{grouped(publicKey.fingerprint)}</span>. Compare it with
      the <span className="font-mono">ledger_key</span> the control plane logs at startup, or build the console with{' '}
      <span className="font-mono">VITE_LEDGER_KEY_SHA256</span> set to it so no other key is trusted.
    </p>
  )
}

function LedgerTimeline() {
  const ledger = useLedger()
  const key = useLedgerKey()
  if (ledger.error?.status === 501) {
    return (
      <Node icon={BookLock} title="Ledger" aside="in development" bodyClassName="space-y-2 p-4">
        <p className="max-w-[44rem] text-sm leading-relaxed text-muted">
          Every stage, promotion and rollback will be recorded here as a signed, append-only entry you can check against
          the signed tree head. The gateway does not serve entries yet:{' '}
          <span className="text-ink">{ledger.error.message}</span>.
        </p>
      </Node>
    )
  }
  return (
    <Node
      icon={BookLock}
      title="Ledger"
      aside={key.data && (key.data.pinned ? 'key pinned' : 'key not pinned')}
      bodyClassName="space-y-3 p-3"
    >
      {key.data && <KeyNote publicKey={key.data} />}
      <Loaded query={ledger} rows={4}>
        {(page) =>
          page.items?.length ? (
            <ol className="space-y-1.5">
              {page.items.map((entry) => (
                <li key={entry.id}>
                  <LedgerEntry entry={entry} publicKey={key.data} />
                </li>
              ))}
            </ol>
          ) : (
            <Empty title="No entries yet">
              Every command an agent answers is recorded here and signed, and this page checks each entry itself.
            </Empty>
          )
        }
      </Loaded>
    </Node>
  )
}

export default function Ledger() {
  return (
    <>
      <PageHead title="Ledger" />
      <div className="grid grid-cols-1 gap-4 p-4 md:p-6 xl:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
        <HealthPanel />
        <LedgerTimeline />
      </div>
    </>
  )
}
