import { afterEach, expect, test, vi } from 'vitest'
import { api, ApiError } from './client.js'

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
