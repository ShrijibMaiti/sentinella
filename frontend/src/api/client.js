/** A failed gateway call, carrying the gateway's `{ error: { code, message } }`. */
export class ApiError extends Error {
  constructor(status, code, message) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

// The access token lives only in memory. The refresh token is an httpOnly cookie the gateway sets
// on /api/auth, so script never sees it and a reload signs back in through refresh().
let session = null
let refreshing = null
const listeners = new Set()

/** `{ token, expiresAt, role }`, or null when signed out. */
export const getSession = () => session

export function onSessionChange(listener) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

function setSession(next) {
  session = next
  listeners.forEach((listener) => listener(session))
}

const toSession = (body) => ({ token: body.access_token, expiresAt: new Date(body.expires_at), role: body.role })

function send(path, { method = 'GET', body, signal, token }) {
  const headers = {}
  if (body !== undefined) headers['content-type'] = 'application/json'
  if (token) headers.authorization = `Bearer ${token}`
  return fetch(path, {
    method,
    signal,
    headers: Object.keys(headers).length ? headers : undefined,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

async function read(res) {
  if (res.status === 204) return null
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    throw new ApiError(res.status, data?.error?.code ?? 'http_error', data?.error?.message ?? `HTTP ${res.status}`)
  }
  return data
}

/**
 * Trades the refresh cookie for a new access token. Concurrent callers share one request, because
 * the gateway rotates the cookie and treats a reused one as theft. Resolves null when signed out.
 */
export function refresh() {
  refreshing ??= send('/api/auth/refresh', { method: 'POST' })
    .then(read)
    .then(
      (body) => {
        setSession(toSession(body))
        return session
      },
      (error) => {
        if (error.status !== 401 && error.status !== 403) throw error
        setSession(null)
        return null
      },
    )
    .finally(() => {
      refreshing = null
    })
  return refreshing
}

export async function login(username, password) {
  const body = await read(await send('/api/auth/login', { method: 'POST', body: { username, password } }))
  setSession(toSession(body))
  return session
}

export async function logout() {
  try {
    await read(await send('/api/auth/logout', { method: 'POST', token: session?.token }))
  } finally {
    setSession(null)
  }
}

/** Calls the gateway on the same origin with the access token, refreshing it once on a 401. */
export async function api(path, { method = 'GET', body, signal } = {}) {
  let res = await send(path, { method, body, signal, token: session?.token })
  // A 401 means the request was not carried out, so repeating it after a refresh is safe.
  if (res.status === 401 && !path.startsWith('/api/auth/') && (await refresh())) {
    res = await send(path, { method, body, signal, token: session.token })
  }
  return read(res)
}
