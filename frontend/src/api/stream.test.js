import { expect, test } from 'vitest'
import { sseParser } from './stream.js'

test('reads named events across chunk boundaries and skips heartbeats', () => {
  const seen = []
  const feed = sseParser((message) => seen.push(message))
  feed('event: handshake.completed\r\nda')
  feed('ta: {"success":true}\r')
  feed('\n\r\n:heartbeat\n\n')
  feed('data: line one\ndata: line two\n\nevent: x\n')
  expect(seen).toEqual([
    { event: 'handshake.completed', data: '{"success":true}' },
    { event: 'message', data: 'line one\nline two' },
  ])
})
