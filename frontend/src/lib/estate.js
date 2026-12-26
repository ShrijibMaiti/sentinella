// Joins the gateway's separate resources into what the console shows per service.

export const RISKS = ['critical', 'high', 'medium', 'low']
export const LIFECYCLE = ['discovered', 'staged', 'hybrid', 'pqc_preferred', 'classical_deprecated']

export const STATE_LABEL = {
  discovered: 'discovered',
  staged: 'staged',
  hybrid: 'hybrid',
  pqc_preferred: 'PQC preferred',
  classical_deprecated: 'classical deprecated',
}
export const METHOD_LABEL = { ebpf: 'eBPF', active_probe: 'active probe', static_scan: 'static scan', build_time: 'build time' }
export const CLASS_LABEL = { interposer: 'auto-fix', proxy: 'proxy', plan: 'plan only' }

/** The crypto a service's clients actually get in a lifecycle state. Staged has not switched yet. */
export function cryptoState(lifecycle) {
  if (lifecycle === 'hybrid') return 'hybrid'
  if (lifecycle === 'pqc_preferred' || lifecycle === 'classical_deprecated') return 'pqc'
  return 'classical'
}

/** Crypto state of a primitive, a negotiated group or a signature algorithm. */
export function primitiveState(name) {
  if (!name) return null
  if (/mlkem|ml_kem|ml-kem|mldsa|ml_dsa|ml-dsa/i.test(name)) return /x25519/i.test(name) ? 'hybrid' : 'pqc'
  return 'classical'
}

const worst = (levels) => RISKS.find((r) => levels.includes(r)) ?? null

const STRENGTH = { classical: 0, hybrid: 1, pqc: 2 }
// Agents probe every hour, so a client not seen for two hours before the newest has gone.
const CURRENT_MS = 2 * 60 * 60 * 1000

/**
 * The weakest `field` among a service's current clients, newest first, and how many of them get it:
 * a client that reaches the service another way, such as over a container network past its proxy,
 * shows here rather than hiding behind the newest one.
 */
function weakest(edges, field) {
  const seen = edges.filter((e) => e[field])
  if (!seen.length) return { value: null, clients: 0, of: 0 }
  const newest = Date.parse(seen[0].last_seen)
  const current = seen.filter((e) => newest - Date.parse(e.last_seen) <= CURRENT_MS)
  const strength = (e) => STRENGTH[primitiveState(e[field])]
  const lowest = Math.min(...current.map(strength))
  const weak = current.filter((e) => strength(e) === lowest)
  return { value: weak[0][field], clients: weak.length, of: current.length }
}

/** One row per service, its weakest current connection first. Any argument may still be loading (undefined). */
export function serviceRows(estate = [], findings = [], graph, remediations = []) {
  const edges = [...(graph?.edges ?? [])].sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen))
  return estate.flatMap((host) =>
    host.services.map((service) => {
      const found = findings.filter((f) => f.service_id === service.id)
      const own = edges.filter((e) => e.to_service_id === service.id)
      const group = weakest(own, 'group')
      const sigalg = weakest(own, 'sigalg')
      const open = remediations.find((r) => r.service_id === service.id && !r.closed_at)
      return {
        ...service,
        fqdn: host.fqdn,
        name: `${host.fqdn}:${service.port}`,
        howFound: host.how_found ?? [],
        group: group.value,
        sigalg: sigalg.value,
        // How many current clients get that, of how many.
        groupClients: [group.clients, group.of],
        sigalgClients: [sigalg.clients, sigalg.of],
        risk: worst(found.map((f) => f.risk_level)),
        classes: [...new Set(found.map((f) => f.remediation_class).filter(Boolean))],
        findings: found,
        remediation: open ?? null,
        lifecycle: open?.state ?? 'discovered',
      }
    }),
  )
}

/** Services per crypto state, from where their migrations stand. */
export function cryptoShare(rows) {
  const share = { classical: 0, hybrid: 0, pqc: 0 }
  for (const row of rows) share[cryptoState(row.lifecycle)] += 1
  return share
}

/** Findings per risk level, plus those the scorer has not reached. */
export function riskCounts(findings) {
  const counts = Object.fromEntries([...RISKS, 'unscored'].map((r) => [r, 0]))
  for (const f of findings) counts[f.risk_level ?? 'unscored'] += 1
  return counts
}
