import { Activity, BookLock, GitPullRequestArrow } from 'lucide-react'
import { Link } from 'react-router'
import { LIFECYCLE, RISKS, STATE_LABEL, cryptoShare, cryptoState, riskCounts, serviceRows } from '../../lib/estate.js'
import { ago, latency, percent } from '../../lib/format.js'
import { summarize } from '../../lib/handshakes.js'
import { HandshakeChart, ShareBar } from '../charts.jsx'
import { useCoverage, useEstate, useFindings, useGraph, useLedger, useRemediations } from '../data.js'
import { useLive } from '../live.jsx'
import { Empty, Loaded, Node, PageHead, Skeleton, StateChip, Well } from '../ui.jsx'

function Cell({ label, to, children }) {
  return (
    <div className="min-w-0 space-y-2 bg-ground px-4 py-4 md:px-6">
      <h2 className="flex items-center justify-between font-mono text-xs font-normal text-muted">
        {label}
        {to && (
          <Link to={to} className="text-faint transition-colors hover:text-ink">
            View
          </Link>
        )}
      </h2>
      {children}
    </div>
  )
}

const Figure = ({ children }) => <p className="font-mono text-2xl font-medium tracking-[-0.03em] text-ink tabular-nums">{children}</p>

function StateStrip() {
  const coverage = useCoverage()
  const estate = useEstate()
  const findings = useFindings({ complete: true })
  const graph = useGraph()
  const remediations = useRemediations()
  const rows = serviceRows(estate.data, findings.all, graph.data, remediations.data)
  const risks = riskCounts(findings.all ?? [])
  const open = (remediations.data ?? []).filter((r) => !r.closed_at)

  return (
    <div className="grid gap-px border-b border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
      <Cell label="Coverage" to="/app/estate">
        <Loaded query={coverage} rows={2}>
          {(c) => (
            <>
              <Figure>{percent(c.coverage_pct / 100)}</Figure>
              <p className="font-mono text-[11px] text-muted">
                {c.covered_assets} of {c.total_assets} hosts in scope seen in the last two hours
                {c.blind_spots.length > 0 && `, ${c.blind_spots.length} blind`}
              </p>
            </>
          )}
        </Loaded>
      </Cell>
      <Cell label="Findings by risk" to="/app/inventory">
        <Loaded query={findings} rows={2}>
          {() => (
            <>
              <Figure>{findings.total}</Figure>
              <p className="flex flex-wrap gap-x-3 font-mono text-[11px] text-muted">
                {[...RISKS, 'unscored'].map((r) => (
                  <span key={r}>
                    <span className="text-ink tabular-nums">{risks[r]}</span> {r}
                  </span>
                ))}
              </p>
            </>
          )}
        </Loaded>
      </Cell>
      <Cell label="Services by crypto state" to="/app/estate">
        <Loaded query={estate} rows={2}>
          {() => (
            <>
              <Figure>{rows.length}</Figure>
              <ShareBar share={cryptoShare(rows)} />
            </>
          )}
        </Loaded>
      </Cell>
      <Cell label="Open migrations" to="/app/remediation">
        <Loaded query={remediations} rows={2}>
          {() => (
            <>
              <Figure>{open.length}</Figure>
              <p className="flex flex-wrap gap-x-3 font-mono text-[11px] text-muted">
                {LIFECYCLE.slice(1).map((s) => (
                  <span key={s}>
                    <span className="text-ink tabular-nums">{open.filter((r) => r.state === s).length}</span> {STATE_LABEL[s]}
                  </span>
                ))}
              </p>
            </>
          )}
        </Loaded>
      </Cell>
    </div>
  )
}

function Handshakes() {
  const { events, now, status } = useLive()
  const s = summarize(events)
  return (
    <Node icon={Activity} title="Live handshakes" aside="last 5 minutes · from agents" bodyClassName="space-y-4 p-4">
      <dl className="grid grid-cols-2 gap-px overflow-hidden rounded bg-line sm:grid-cols-4">
        {[
          ['Handshakes', s.total],
          ['Succeeded', percent(s.successRate)],
          ['Latency p50', latency(s.p50)],
          ['Latency p95', latency(s.p95)],
        ].map(([term, value]) => (
          <div key={term} className="bg-well px-2.5 py-2">
            <dt className="font-mono text-[11px] text-faint">{term}</dt>
            <dd className="font-mono text-sm text-ink tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
      <HandshakeChart events={events} now={now} />
      {s.total === 0 && (
        <p className="text-sm leading-relaxed text-muted">
          {status === 'paused'
            ? 'The stream is paused. Resume it from the top bar to count handshakes again.'
            : 'No handshakes in the last five minutes. Agents report each TLS handshake on the services they watch as it completes.'}
        </p>
      )}
    </Node>
  )
}

function Migrations() {
  const remediations = useRemediations()
  const estate = useEstate()
  const names = Object.fromEntries(serviceRows(estate.data).map((row) => [row.id, row.name]))
  return (
    <Node icon={GitPullRequestArrow} title="Migrations" aside={<Link to="/app/remediation" className="hover:text-ink">All</Link>} bodyClassName="space-y-1.5 p-3">
      <Loaded query={remediations} rows={2}>
        {(items) => {
          const open = items.filter((r) => !r.closed_at)
          if (!open.length) return <Empty title="Nothing in flight">Staged migrations appear here with their current step.</Empty>
          return open.map((r) => (
            <Well key={r.id}>
              <span className="truncate">{names[r.service_id] ?? r.service_id}</span>
              <span className="text-faint">{STATE_LABEL[r.state]}</span>
              <span className="ml-auto shrink-0 whitespace-nowrap text-faint">{ago(r.updated_at)}</span>
              <StateChip state={cryptoState(r.state)} />
            </Well>
          ))
        }}
      </Loaded>
    </Node>
  )
}

function Ledger() {
  const ledger = useLedger()
  return (
    <Node icon={BookLock} title="Ledger" aside={ledger.error?.status === 501 ? 'in development' : undefined} bodyClassName="space-y-1.5 p-3">
      {ledger.isPending ? (
        <Skeleton rows={2} />
      ) : ledger.error?.status === 501 ? (
        <p className="text-sm leading-relaxed text-muted">
          Signed entries appear here once the ledger is stored. The gateway says: <span className="text-ink">{ledger.error.message}</span>.
        </p>
      ) : ledger.isError ? (
        <p className="text-sm text-muted">{ledger.error.message}</p>
      ) : ledger.data.items?.length ? (
        ledger.data.items.slice(0, 5).map((entry) => (
          <Well key={entry.id}>
            <span className="text-faint">#{entry.index}</span>
            <span className="truncate">
                      {STATE_LABEL[entry.event.from]} → {STATE_LABEL[entry.event.to]}
                    </span>
            <span className="ml-auto text-faint">{ago(entry.recorded_at)}</span>
          </Well>
        ))
      ) : (
        <Empty title="No entries yet">Every stage, promotion and rollback is recorded here and signed.</Empty>
      )}
    </Node>
  )
}

export default function Overview() {
  return (
    <>
      <PageHead title="Overview" />
      <StateStrip />
      <div className="grid grid-cols-1 gap-4 p-4 md:p-6 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
        <Handshakes />
        <div className="space-y-4">
          <Migrations />
          <Ledger />
        </div>
      </div>
    </>
  )
}
