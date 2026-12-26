import { expect, test } from 'vitest'
import { checkScope, MANIFEST } from './scopeCheck.js'

const today = new Date('2026-12-21T12:00:00Z')
const ok = { tampered: false, now: today, host_id: MANIFEST.hosts[0].host_id, port: 443, proto: 'tcp' }
const unlisted = 'c3a85f20-7e1d-5b49-8f62-1d9e0a4b7c53'
const failed = (change) => checkScope(MANIFEST, { ...ok, ...change }).failed

test('authorises a listed service on a listed host', () => {
  expect(checkScope(MANIFEST, ok)).toEqual({ failed: null, message: 'payments-api.internal:443/tcp' })
})

test('refuses in the agent order: signatures before expiry before host before service', () => {
  const everythingWrong = { tampered: true, now: new Date('2027-02-01'), host_id: unlisted, port: 22 }
  expect(failed(everythingWrong)).toBe('signatures')
  expect(failed({ ...everythingWrong, tampered: false })).toBe('expiry')
  expect(failed({ host_id: unlisted, port: 22 })).toBe('host')
  expect(failed({ port: 22 })).toBe('service')
  expect(failed({ proto: 'udp' })).toBe('service')
})

test('matches the host by its ID, not its name', () => {
  // The name another host had, or will have once DNS changes, gives it nothing.
  expect(failed({ host_id: MANIFEST.hosts[1].host_id })).toBe('service')
  expect(checkScope(MANIFEST, { ...ok, fqdn: 'orders.internal' }).message).toBe('payments-api.internal:443/tcp')
})

test('expiry is exclusive, as in the agent', () => {
  expect(failed({ now: new Date(MANIFEST.expires_at) })).toBe('expiry')
  expect(failed({ now: new Date(Date.parse(MANIFEST.expires_at) - 1) })).toBe(null)
})
