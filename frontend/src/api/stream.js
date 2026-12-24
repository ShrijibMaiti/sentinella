import { getSession, refresh } from './client.js'

/**
 * Splits a text/event-stream into `{ event, data }` messages. Feed it decoded chunks in order; it
 * keeps a partial line until the rest arrives. Comment lines (the gateway's heartbeat) are skipped.
 */
export function sseParser(onMessage) {
  let buffer = ''
  let event = 'message'
  let data = []
  return (chunk) => {
    buffer += chunk
    const lines = buffer.split('\n')
    buffer = lines.pop()
    for (const raw of lines) {
      const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
      if (line === '') {
        if (data.length) onMessage({ event, data: data.join('\n') })
        event = 'message'
        data = []
      } else if (!line.startsWith(':')) {
        const colon = line.indexOf(':')
        const field = colon < 0 ? line : line.slice(0, colon)
        const value = colon < 0 ? '' : line.slice(colon + 1).replace(/^ /, '')
        if (field === 'event') event = value
        else if (field === 'data') data.push(value)
      }
    }
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * Keeps one `/api/stream` connection open. The gateway ends it at the access token's expiry, or
 * when this client falls behind; either way it reconnects with a fresh token and calls
 * `onReconnect`, because events missed in between are not replayed. Returns a function that stops it.
 */
export function openStream({ onMessage, onStatus, onReconnect }) {
  let stopped = false
  let controller
  ;(async () => {
    let delay = 1000
    let connectedBefore = false
    let forceRefresh = false
    while (!stopped) {
      let current = getSession()
      if (forceRefresh || !current || current.expiresAt - Date.now() < 15_000) {
        current = await refresh().catch(() => getSession())
        forceRefresh = false
      }
      if (stopped) return
      if (!current) return onStatus('signed-out')
      controller = new AbortController()
      const opened = Date.now()
      try {
        const res = await fetch('/api/stream', {
          headers: { authorization: `Bearer ${current.token}`, accept: 'text/event-stream' },
          signal: controller.signal,
        })
        if (res.status === 401) forceRefresh = true
        else if (!res.ok || !res.body) throw new Error(`the stream answered ${res.status}`)
        else {
          onStatus('live')
          if (connectedBefore) onReconnect()
          connectedBefore = true
          const feed = sseParser(onMessage)
          const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
          for (;;) {
            const { value, done } = await reader.read()
            if (done) break
            feed(value)
          }
        }
      } catch {
        if (stopped) return
      }
      onStatus('reconnecting')
      // A connection that lasted reconnects at once; one that keeps failing backs off up to 30s.
      if (Date.now() - opened > 10_000 && !forceRefresh) delay = 1000
      else {
        await sleep(delay)
        delay = Math.min(delay * 2, 30_000)
      }
    }
  })()
  return () => {
    stopped = true
    controller?.abort()
  }
}
