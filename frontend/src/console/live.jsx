import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { openStream } from '../api/stream.js'
import { useHealth } from './data.js'
import { Live } from './liveContext.js'

// The gateway counts every handshake; these are only the ones its last read has not, which it
// reads again every five seconds. Past this many, more wait for that read instead.
const CAP = 20_000

export function LiveProvider({ children }) {
  const queryClient = useQueryClient()
  const buffer = useRef([])
  const [snapshot, setSnapshot] = useState(() => ({ events: [], now: Date.now() }))
  const [status, setStatus] = useState('connecting')
  const [paused, setPaused] = useState(false)
  const checkedAt = useHealth().data?.checked_at
  const since = useRef(-Infinity)
  useEffect(() => {
    since.current = checkedAt ? Date.parse(checkedAt) : -Infinity
  }, [checkedAt])

  useEffect(() => {
    if (paused) return
    return openStream({
      onStatus: setStatus,
      // Events sent while disconnected are not replayed: refetch rather than trust the gap.
      onReconnect: () => queryClient.invalidateQueries(),
      onMessage: ({ event, data }) => {
        if (event === 'migration.state_changed') return queryClient.invalidateQueries({ queryKey: ['/api/remediations'] })
        if (event !== 'handshake.completed') return
        if (buffer.current.length >= CAP) return
        try {
          buffer.current.push(JSON.parse(data))
        } catch {
          // A malformed event is dropped; the next one still counts.
        }
      },
    })
  }, [paused, queryClient])

  // One tick a second slides the window and re-renders, however fast events arrive.
  useEffect(() => {
    const tick = setInterval(() => {
      const now = Date.now()
      const kept = buffer.current.filter((e) => Date.parse(e.at) > since.current)
      buffer.current = kept
      setSnapshot({ events: kept.slice(), now })
    }, 1000)
    return () => clearInterval(tick)
  }, [])

  const setPausedAndStatus = (next) => {
    setPaused(next)
    setStatus(next ? 'paused' : 'connecting')
  }
  return <Live value={{ ...snapshot, status, paused, setPaused: setPausedAndStatus }}>{children}</Live>
}
