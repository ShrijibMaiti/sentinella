export const NODE_W = 272
export const NODE_H = 78
const COL_GAP = 200
const ROW_GAP = 28
const PAD = 24

/**
 * Places the dependency graph left to right: each node one column right of the furthest node
 * that calls it. Clients that are not listening services and addresses outside the inventory
 * get nodes of their own.
 */
export function layout(graph, rows) {
  const byId = Object.fromEntries(rows.map((row) => [row.id, row]))
  const nodes = new Map()
  const add = (id, node) => nodes.has(id) || nodes.set(id, { id, ...node })
  const service = (id, fallback) => (byId[id] ? { row: byId[id], title: byId[id].name } : fallback)
  for (const s of graph.nodes) add(s.id, service(s.id, { title: `:${s.port}`, external: true }))
  const edges = graph.edges.map((e, key) => {
    const from = e.from_service_id ?? `host:${e.from_host_id}`
    const to = e.to_service_id ?? `addr:${e.to_addr}`
    const client = rows.find((r) => r.host_id === e.from_host_id)?.fqdn ?? 'client host'
    add(from, e.from_service_id ? service(from, { title: client, external: true }) : { title: client, client: true })
    add(to, e.to_service_id ? service(to, { title: e.to_addr, external: true }) : { title: e.to_addr, external: true })
    return { ...e, key, from, to }
  })
  const level = new Map([...nodes.keys()].map((id) => [id, 0]))
  // Longest path, bounded by the node count so a cycle cannot loop forever.
  for (let pass = 0; pass < nodes.size; pass++) {
    let moved = false
    for (const e of edges) {
      if (e.from !== e.to && level.get(e.to) <= level.get(e.from) && level.get(e.from) + 1 < nodes.size) {
        level.set(e.to, level.get(e.from) + 1)
        moved = true
      }
    }
    if (!moved) break
  }
  const columns = []
  for (const [id, l] of level) (columns[l] ??= []).push(nodes.get(id))
  const placed = new Map()
  columns.forEach((column = [], c) =>
    column.forEach((node, r) => placed.set(node.id, { ...node, x: PAD + c * (NODE_W + COL_GAP), y: PAD + r * (NODE_H + ROW_GAP) })),
  )
  const filled = columns.length || 1
  return {
    nodes: [...placed.values()],
    edges,
    placed,
    width: PAD * 2 + filled * NODE_W + (filled - 1) * COL_GAP,
    height: PAD * 2 + Math.max(1, ...columns.map((c) => c?.length ?? 0)) * (NODE_H + ROW_GAP) - ROW_GAP,
  }
}
