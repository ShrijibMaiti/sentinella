import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useSyncExternalStore } from 'react'
import { api, getSession, onSessionChange } from '../api/client.js'
import { verifyEntry } from '../lib/verifyInclusion.js'

export const useSession = () => useSyncExternalStore(onSessionChange, getSession)

/** Viewers read; operators and admins act. The gateway enforces this too. */
export const canAct = (session) => session?.role === 'operator' || session?.role === 'admin'

const read = (path) => ({ queryKey: [path], queryFn: ({ signal }) => api(path, { signal }) })

export const useEstate = () => useQuery(read('/api/estate'))
export const useCoverage = () => useQuery(read('/api/coverage'))
export const useGraph = () => useQuery(read('/api/estate/graph'))
export const usePlanItems = () => useQuery({ ...read('/api/plan-items'), select: (page) => page.items })
export const useRemediations = () => useQuery({ ...read('/api/remediations'), select: (page) => page.items })
export const useHealth = () => useQuery({ ...read('/api/health'), refetchInterval: 30_000 })
export const usePolicy = (serviceId) => useQuery(read(`/api/policy/${serviceId}`))
export const useFinding = (id) => useQuery({ ...read(`/api/findings/${id}`), enabled: Boolean(id) })
// The standalone gateway has no ledger and answers 501; asking again will not change that.
export const useLedger = () => useQuery({ ...read('/api/ledger'), retry: false })
// shortcut: the key comes from the gateway it vouches for, so this shows the ledger is consistent, not
// who signed it; build the key into the console, or show its fingerprint to compare, before relying on it.
export const useLedgerKey = () => useQuery({ ...read('/api/ledger/public-key'), staleTime: Infinity })

/** Checks one entry in the browser: its proof, against a tree head both signatures hold for. */
export const useVerifiedEntry = (entry, key) =>
  useQuery({
    queryKey: ['verified', entry.id, entry.leaf],
    queryFn: async ({ signal }) => verifyEntry(entry, await api(`/api/ledger/${entry.id}/proof`, { signal }), key),
    enabled: Boolean(key),
    staleTime: Infinity,
  })

/** Every finding, a page at a time. `all` is the pages loaded so far, flattened. */
export function useFindings() {
  const query = useInfiniteQuery({
    queryKey: ['/api/findings'],
    queryFn: ({ pageParam, signal }) =>
      api(pageParam ? `/api/findings?cursor=${encodeURIComponent(pageParam)}` : '/api/findings', { signal }),
    initialPageParam: null,
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
  return { ...query, all: query.data?.pages.flatMap((page) => page.items) }
}
