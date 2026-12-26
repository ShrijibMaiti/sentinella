import { EyeOff, Network, Radar, Server } from 'lucide-react'
import { METHOD_LABEL, RISKS, STATE_LABEL, primitiveState, serviceRows } from '../../lib/estate.js'
import { ago } from '../../lib/format.js'
import { NODE_H, NODE_W, layout } from '../../lib/graphLayout.js'
import { CoverageBars } from '../charts.jsx'
import { useCoverage, useEstate, useFindings, useGraph, useRemediations } from '../data.js'
import { Chip, Empty, Loaded, Node, PageHead, StateChip } from '../ui.jsx'

const GAP_REASON = { never_seen: 'never seen by any method', stale_scan: 'nothing new for two hours' }
const rank = (risk) => (risk ? RISKS.indexOf(risk) : RISKS.length)

/** Shown when the weakest is what only some current clients get. */
function SomeClients({ counts: [clients, of] }) {
  if (clients === of) return null
  return (
    <span className="text-[11px] text-faint">
      {clients} of {of} clients
    </span>
  )
}

function DiscoveryTable({ rows }) {
  if (!rows.length) {
    return (
      <Empty title="No services yet">
        Services appear as agents report what listens on their hosts and probes find what answers on the network.
      </Empty>
    )
  }
  const sorted = [...rows].sort((a, b) => rank(a.risk) - rank(b.risk))
  return (
    <div className="scroll-table">
      <table className="w-full font-mono text-xs whitespace-nowrap">
        <caption className="sr-only">Every discovered service, highest risk first</caption>
        <thead className="text-left text-[11px] text-faint">
          <tr className="border-b border-line">
            {['Service', 'Found by', 'TLS stack', 'Key exchange', 'Signature', 'Risk', 'Migration'].map((h) => (
              <th key={h} scope="col" className="px-3 py-2 font-normal">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((row) => (
            <tr key={row.id} className="border-b border-line last:border-0 hover:bg-well/40">
              <th scope="row" className="px-3 py-2.5 text-left font-normal">
                <span className="block text-ink">{row.name}</span>
                <span className="text-[11px] text-faint">{row.proto.toUpperCase()}</span>
              </th>
              <td className="px-3 py-2.5">
                <span className="flex flex-wrap gap-1">
                  {row.howFound.map((m) => (
                    <Chip key={m}>{METHOD_LABEL[m]}</Chip>
                  ))}
                </span>
              </td>
              <td className="px-3 py-2.5 text-ink">
                {row.tls_library ?? 'unknown'} {row.tls_library_version}
                <span className="block text-[11px] text-faint">
                  {row.link_type} link{row.key_in_hardware && ' · key in hardware'}
                </span>
              </td>
              <td className="px-3 py-2.5">
                {row.group ? (
                  <span className="flex flex-col items-start gap-1">
                    <span className="text-ink">{row.group}</span>
                    <StateChip state={primitiveState(row.group)} />
                    <SomeClients counts={row.groupClients} />
                  </span>
                ) : (
                  <span className="text-faint">not observed</span>
                )}
              </td>
              <td className="px-3 py-2.5">
                {row.sigalg ? (
                  <span className="flex flex-col items-start gap-1">
                    <span className="text-ink">{row.sigalg}</span>
                    <StateChip state={primitiveState(row.sigalg)} />
                    <SomeClients counts={row.sigalgClients} />
                  </span>
                ) : (
                  <span className="text-faint">not observed</span>
                )}
              </td>
              <td className={`px-3 py-2.5 ${row.risk ? 'text-ink' : 'text-faint'}`}>{row.risk ?? 'not scored'}</td>
              <td className="px-3 py-2.5 text-ink">{STATE_LABEL[row.lifecycle]}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Coverage({ fqdn }) {
  const coverage = useCoverage()
  return (
    <Node icon={Radar} title="Coverage by method" bodyClassName="space-y-4 p-4">
      <Loaded query={coverage} rows={4}>
        {(c) => (
          <>
            <CoverageBars coverage={c} />
            <div className="space-y-1.5">
              <h3 className="flex items-center gap-1.5 font-mono text-[11px] text-muted">
                <EyeOff aria-hidden="true" className="size-3" />
                Blind spots
              </h3>
              {c.blind_spots.length ? (
                <ul className="space-y-1 font-mono text-[11px]">
                  {c.blind_spots.map((gap) => (
                    <li key={gap.host_id} className="flex justify-between gap-3 rounded bg-well px-2 py-1.5">
                      <span className="truncate text-ink">{fqdn[gap.host_id] ?? gap.host_id}</span>
                      <span className="shrink-0 text-muted">{GAP_REASON[gap.reason] ?? gap.reason}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-muted">Every host in scope is seen by at least one method.</p>
              )}
            </div>
          </>
        )}
      </Loaded>
    </Node>
  )
}

function DependencyGraph({ graph, rows }) {
  if (!graph.nodes.length && !graph.edges.length) {
    return <Empty title="No connections observed">eBPF maps which services call which as agents see their handshakes.</Empty>
  }
  const { nodes, edges, placed, width, height } = layout(graph, rows)
  const titleY = 19
  return (
    <figure>
      <figcaption className="sr-only">
        Observed connections:{' '}
        {edges.map((e) => `${placed.get(e.from).title} to ${placed.get(e.to).title}, ${e.group ?? 'group not observed'}`).join('; ')}.
      </figcaption>
      {/* Too narrow for a canvas: the same connections as a list. */}
      <ul aria-hidden="true" className="space-y-1.5 sm:hidden">
        {edges.map((e) => (
          <li key={e.key} className="space-y-1.5 rounded bg-well px-2.5 py-2 font-mono text-[11px] text-ink">
            <span className="block break-all">{placed.get(e.from).title}</span>
            <span className="block break-all text-muted">→ {placed.get(e.to).title}</span>
            {e.group ? <StateChip state={primitiveState(e.group)}>{e.group}</StateChip> : <span className="text-faint">group not observed</span>}
          </li>
        ))}
      </ul>
      <div aria-hidden="true" className="canvas-dots hidden overflow-x-auto rounded-lg border border-line sm:block">
        <div className="relative" style={{ width, height: height + 8 }}>
          <svg className="absolute inset-0 overflow-visible" width={width} height={height}>
            {edges.map((e) => {
              const a = placed.get(e.from)
              const b = placed.get(e.to)
              const [x1, y1, x2, y2] = [a.x + NODE_W, a.y + titleY, b.x, b.y + titleY]
              const mid = (x1 + x2) / 2
              return (
                <g key={e.key}>
                  <path
                    d={`M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`}
                    fill="none"
                    stroke="var(--color-edge)"
                    strokeWidth="1.25"
                    strokeDasharray="4 4"
                    className="edge-flow"
                  />
                  {[
                    [x1, y1],
                    [x2, y2],
                  ].map(([cx, cy]) => (
                    <circle key={cx} cx={cx} cy={cy} r="4" fill="#616161" stroke="#808080" />
                  ))}
                </g>
              )
            })}
          </svg>
          {edges.map((e) => {
            const a = placed.get(e.from)
            const b = placed.get(e.to)
            return (
              e.group && (
                <span
                  key={e.key}
                  className="absolute -translate-x-1/2 -translate-y-1/2 rounded bg-ground"
                  style={{ left: (a.x + NODE_W + b.x) / 2, top: (a.y + b.y) / 2 + titleY }}
                >
                  <StateChip state={primitiveState(e.group)}>{e.group}</StateChip>
                </span>
              )
            )
          })}
          {nodes.map((node) => (
            <div
              key={node.id}
              className="absolute rounded-md border border-line bg-panel shadow-[0_10px_15px_-3px_rgb(0_0_0/0.35)]"
              style={{ left: node.x, top: node.y, width: NODE_W, height: NODE_H }}
            >
              <div className="flex h-10 items-center gap-2 border-b border-line px-3 font-mono text-xs text-ink">
                <Server aria-hidden="true" className="size-3.5 shrink-0 text-muted" />
                <span className="truncate">{node.title}</span>
                {node.row && <span className="ml-auto shrink-0 text-[11px] text-faint">{STATE_LABEL[node.row.lifecycle]}</span>}
              </div>
              <p className="truncate px-3 py-2.5 font-mono text-[11px] text-muted">
                {node.row
                  ? `${node.row.tls_library ?? 'unknown'} ${node.row.tls_library_version ?? ''} · ${node.row.link_type}`
                  : node.client
                    ? 'client, not a listening service'
                    : 'not in the inventory'}
              </p>
            </div>
          ))}
        </div>
      </div>
    </figure>
  )
}

export default function Estate() {
  const estate = useEstate()
  const findings = useFindings({ complete: true })
  const graph = useGraph()
  const remediations = useRemediations()
  const rows = serviceRows(estate.data, findings.all, graph.data, remediations.data)
  const fqdn = Object.fromEntries((estate.data ?? []).map((h) => [h.id, h.fqdn]))
  const hosts = estate.data ?? []
  const newest = hosts.map((h) => h.last_seen).filter(Boolean).sort().at(-1)

  return (
    <>
      <PageHead title="Estate">
        {estate.data && (
          <p className="font-mono text-xs text-muted">
            {hosts.length} hosts · {rows.length} services · last report {ago(newest)}
          </p>
        )}
      </PageHead>
      <div className="grid grid-cols-1 gap-4 p-4 md:p-6 xl:grid-cols-[minmax(0,8fr)_minmax(0,4fr)]">
        <Node icon={Server} title="Discovered services" className="xl:col-span-2" bodyClassName="p-0">
          <div className="p-3">
            <Loaded query={estate} rows={4}>
              {() => <DiscoveryTable rows={rows} />}
            </Loaded>
          </div>
        </Node>
        <Node icon={Network} title="Dependency graph" aside="from observed handshakes" bodyClassName="p-3">
          <Loaded query={graph} rows={4}>
            {(g) => <DependencyGraph graph={g} rows={rows} />}
          </Loaded>
        </Node>
        <Coverage fqdn={fqdn} />
      </div>
    </>
  )
}
