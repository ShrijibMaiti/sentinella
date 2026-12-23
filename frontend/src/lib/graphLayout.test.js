import { expect, test } from 'vitest'
import { layout } from './graphLayout.js'

const rows = [
  { id: 'a', host_id: 'h1', fqdn: 'edge', name: 'edge:443' },
  { id: 'b', host_id: 'h2', fqdn: 'db', name: 'db:8443' },
]
const edge = (from_service_id, to_service_id, to_addr = '10.0.0.9:443') => ({ from_host_id: 'h1', from_service_id, to_service_id, to_addr })

test('puts each callee one column right of its caller and names every node', () => {
  const { placed } = layout({ nodes: [{ id: 'a' }], edges: [edge('a', 'b'), edge(null, null)] }, rows)
  expect(placed.get('b')).toMatchObject({ title: 'db:8443', row: rows[1] })
  expect(placed.get('b').x).toBeGreaterThan(placed.get('a').x)
  expect(placed.get('host:h1')).toMatchObject({ title: 'edge', client: true })
  expect(placed.get('addr:10.0.0.9:443')).toMatchObject({ external: true })
})

test('ends on a cycle', () => {
  const { nodes } = layout({ nodes: [{ id: 'a' }, { id: 'b' }], edges: [edge('a', 'b'), edge('b', 'a')] }, rows)
  expect(nodes).toHaveLength(2)
})
