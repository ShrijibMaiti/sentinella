import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useSyncExternalStore } from 'react'
import { api, getSession, onSessionChange } from '../api/client.js'
import { keyFingerprint, verifyEntry } from '../lib/verifyInclusion.js'

export const useSession = () => useSyncExternalStore(onSessionChange, getSession)

/** Viewers read; operators and admins act. The gateway enforces this too. */
export const canAct = (session) => session?.role === 'operator' || session?.role === 'admin'

const read = (path) => ({ queryKey: [path], queryFn: ({ signal }) => api(path, { signal }) })

export const useEstate = () => useQuery(read('/api/estate'))
export const useCoverage = () => useQuery(read('/api/coverage'))
export const useGraph = () => useQuery(read('/api/estate/graph'))
export const usePlanItems = () => useQuery({ ...read('/api/plan-items'), select: (page) => page.items })
export const useRemediations = () => useQuery({ ...read('/api/remediations'), select: (page) => page.items })
// The handshake figures are the gateway's, so they are read often.
export const useHealth = () => useQuery({ ...read('/api/health'), refetchInterval: 5_000 })
export const usePolicy = (serviceId) => useQuery(read(`/api/policy/${serviceId}`))
export const useFinding = (id) => useQuery({ ...read(`/api/findings/${id}`), enabled: Boolean(id) })
// The standalone gateway has no ledger and answers 501; asking again will not change that.
export const useLedger = () => useQuery({ ...read('/api/ledger'), retry: false })
// The gateway serves the key it vouches for, so only a key built into the console says who signed.
const PINNED = import.meta.env.VITE_LEDGER_KEY_SHA256?.toLowerCase().replace(/[^0-9a-f]/g, '') || null

/** The ledger's key, its fingerprint, and whether it is the key this console was built to trust. */
export const useLedgerKey = () =>
  useQuery({
    queryKey: ['/api/ledger/public-key'],
    queryFn: async ({ signal }) => {
      const key = await api('/api/ledger/public-key', { signal })
      const fingerprint = await keyFingerprint(key)
      return { ...key, fingerprint, pinned: PINNED !== null, trusted: PINNED === null || PINNED === fingerprint }
    },
    staleTime: Infinity,
  })

/** Checks one entry in the browser: its proof, against a tree head both signatures hold for. */
export const useVerifiedEntry = (entry, key) =>
  useQuery({
    queryKey: ['verified', entry.id, entry.leaf],
    queryFn: async ({ signal }) => verifyEntry(entry, await api(`/api/ledger/${entry.id}/proof`, { signal }), key),
    enabled: Boolean(key?.trusted),
    staleTime: Infinity,
  })

/** Findings counted per service and per risk level, by the gateway. */
export const useFindingSummary = () => useQuery(read('/api/findings/summary'))

/** Findings, a page at a time. `all` is the pages loaded so far, flattened; `total` is how many there are. */
/** Scan requests from the public site, newest first. Admins only: the gateway refuses anyone else. */
export function useScanRequests() {
  const query = useInfiniteQuery({
    queryKey: ['/api/scan-requests'],
    queryFn: ({ pageParam, signal }) =>
      api(pageParam ? `/api/scan-requests?cursor=${encodeURIComponent(pageParam)}` : '/api/scan-requests', { signal }),
    initialPageParam: null,
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
  return { ...query, all: query.data?.pages.flatMap((page) => page.items) }
}

export function useFindings() {
  const query = useInfiniteQuery({
    queryKey: ['/api/findings'],
    queryFn: ({ pageParam, signal }) =>
      api(pageParam ? `/api/findings?cursor=${encodeURIComponent(pageParam)}` : '/api/findings', { signal }),
    initialPageParam: null,
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
  return {
    ...query,
    all: query.data?.pages.flatMap((page) => page.items),
    total: query.data?.pages[0]?.total,
  }
}
