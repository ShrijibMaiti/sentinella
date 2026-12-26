import { createContext, use } from 'react'
import { combine } from '../lib/handshakes.js'
import { useHealth } from './data.js'

export const Live = createContext(null)

/** `{ events, now, status, paused, setPaused }`: the stream, and the handshakes it brought since the last health read. */
export const useLive = () => use(Live)

/** Handshakes over the last five minutes, as `combine` gives them. */
export function useHandshakes() {
  const { events, now } = useLive()
  return combine(useHealth().data, events, now)
}
