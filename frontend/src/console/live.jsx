import { useQueryClient } from '@tanstack/react-query'
import { createContext, use, useEffect, useRef, useState } from 'react'
import { openStream } from '../api/stream.js'

const WINDOW = 300_000
// shortcut: keeps at most this many events in memory; past it the oldest go first, so a rate
// above ~65/s shortens the 5-minute window. Server-side rollups when estates get that busy.
const CAP = 20_000

const Live = createContext(null)

/** `{ events, now, status, paused, setPaused, lastEventAt }` for the last five minutes of handshakes. */
export const useLive = () => use(Live)

export function LiveProvider({ children }) {
  const queryClient = useQueryClient()
  const buffer = useRef([])
  const [snapshot, setSnapshot] = useState(() => ({ events: [], now: Date.now() }))
  const [status, setStatus] = useState('connecting')
  const [paused, setPaused] = useState(false)

  useEffect(() => {
    if (paused) return
    return openStream({
      onStatus: setStatus,
      // Events sent while disconnected are not replayed: refetch rather than trust the gap.
      onReconnect: () => queryClient.invalidateQueries(),
      onMessage: ({ event, data }) => {
        if (event === 'migration.state_changed') return queryClient.invalidateQueries({ queryKey: ['/api/remediations'] })
        if (event !== 'handshake.completed') return
        try {
          buffer.current.push(JSON.parse(data))
        } catch {
          // A malformed event is dropped; the next one still counts.
        }
        if (buffer.current.length > CAP) buffer.current.splice(0, buffer.current.length - CAP)
      },
    })
  }, [paused, queryClient])

  // One tick a second slides the window and re-renders, however fast events arrive.
  useEffect(() => {
    const tick = setInterval(() => {
      const now = Date.now()
      const kept = buffer.current.filter((e) => now - Date.parse(e.at) < WINDOW)
      buffer.current = kept
      setSnapshot({ events: kept.slice(), now })
    }, 1000)
    return () => clearInterval(tick)
  }, [])

  const setPausedAndStatus = (next) => {
    setPaused(next)
    setStatus(next ? 'paused' : 'connecting')
  }
  const lastEventAt = snapshot.events.at(-1)?.at ?? null
  return <Live value={{ ...snapshot, status, paused, setPaused: setPausedAndStatus, lastEventAt }}>{children}</Live>
}
