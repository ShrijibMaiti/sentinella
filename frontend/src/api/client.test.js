import { afterEach, expect, test, vi } from 'vitest'
import { api, ApiError, getSession, login, logout } from './client.js'

const respond = (status, body) =>
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(body === undefined ? null : JSON.stringify(body), { status })),
  )

afterEach(() => vi.unstubAllGlobals())

test('returns the parsed body', async () => {
  respond(200, { items: [1] })
  expect(await api('/api/findings')).toEqual({ items: [1] })
})

test("turns the gateway's error body into an ApiError", async () => {
  respond(501, { error: { code: 'auth_not_implemented', message: 'later' } })
  const err = await api('/api/remediations/x/stage', { method: 'POST' }).catch((e) => e)
  expect(err).toBeInstanceOf(ApiError)
  expect([err.status, err.code, err.message]).toEqual([501, 'auth_not_implemented', 'later'])
})

test('still fails cleanly when the error body is not JSON', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response('Bad Gateway', { status: 502 })),
  )
  const err = await api('/api/estate').catch((e) => e)
  expect([err.status, err.code]).toEqual([502, 'http_error'])
})

test('sends JSON bodies and returns null for 204', async () => {
  respond(204)
  expect(await api('/api/auth/logout', { method: 'POST', body: {} })).toBeNull()
  const [, init] = fetch.mock.calls[0]
  expect(init.headers).toEqual({ 'content-type': 'application/json' })
  expect(init.body).toBe('{}')
})

const token = (name) => ({ access_token: name, token_type: 'Bearer', expires_at: '2030-01-01T00:00:00Z', role: 'viewer' })
const json = (status, body) => new Response(JSON.stringify(body), { status })

test('refreshes once on a 401, shares the refresh between calls, and retries with the new token', async () => {
  let refreshes = 0
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path, init) => {
      if (path === '/api/auth/refresh') return json(200, token(`t${++refreshes}`))
      return init.headers?.authorization === 'Bearer t1' ? json(200, { path }) : json(401, {})
    }),
  )
  const [a, b] = await Promise.all([api('/api/estate'), api('/api/findings')])
  expect([a, b]).toEqual([{ path: '/api/estate' }, { path: '/api/findings' }])
  expect(refreshes).toBe(1)
  expect(getSession()).toMatchObject({ token: 't1', role: 'viewer' })
})

test('a 401 with no refresh cookie signs out and fails with the original error', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path) => (path === '/api/auth/refresh' ? json(401, {}) : json(401, { error: { code: 'missing_token', message: 'm' } }))),
  )
  const err = await api('/api/estate').catch((e) => e)
  expect([err.status, err.code]).toEqual([401, 'missing_token'])
  expect(getSession()).toBeNull()
})

test('logout forgets the token even when the gateway call fails', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path) => (path === '/api/auth/login' ? json(200, token('t')) : json(500, {}))),
  )
  await login('viewer', 'pw')
  expect(getSession()).not.toBeNull()
  await logout().catch(() => {})
  expect(getSession()).toBeNull()
})
