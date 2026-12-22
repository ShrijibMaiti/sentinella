import { expect, test } from 'vitest'
import { checkScope, MANIFEST } from './scopeCheck.js'

const today = new Date('2026-12-21T12:00:00Z')
const ok = { tampered: false, now: today, fqdn: 'payments-api.internal', port: 443, proto: 'tcp' }
const failed = (change) => checkScope(MANIFEST, { ...ok, ...change }).failed

test('authorises a listed service on a listed host', () => {
  expect(checkScope(MANIFEST, ok)).toEqual({ failed: null, message: 'payments-api.internal:443/tcp' })
})

test('refuses in the agent order: signatures before expiry before host before service', () => {
  const everythingWrong = { tampered: true, now: new Date('2027-02-01'), fqdn: 'billing.internal', port: 22 }
  expect(failed(everythingWrong)).toBe('signatures')
  expect(failed({ ...everythingWrong, tampered: false })).toBe('expiry')
  expect(failed({ fqdn: 'billing.internal', port: 22 })).toBe('host')
  expect(failed({ port: 22 })).toBe('service')
  expect(failed({ proto: 'udp' })).toBe('service')
})

test('expiry is exclusive, as in the agent', () => {
  expect(failed({ now: new Date(MANIFEST.expires_at) })).toBe('expiry')
  expect(failed({ now: new Date(Date.parse(MANIFEST.expires_at) - 1) })).toBe(null)
})
