import { createContext, use } from 'react'

export const Live = createContext(null)

/** `{ events, now, status, paused, setPaused, lastEventAt }` for the last five minutes of handshakes. */
export const useLive = () => use(Live)
