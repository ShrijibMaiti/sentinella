import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router'
import { refresh } from '../api/client.js'
import ConsoleTopBar from './ConsoleTopBar.jsx'
import { useSession } from './data.js'
import { LiveProvider } from './live.jsx'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      // A 4xx will not change on retry; a 5xx or a dropped connection might.
      retry: (count, error) => count < 2 && !(error?.status >= 400 && error.status < 500),
    },
  },
})

/** Signs back in from the refresh cookie once per page load. */
function useRestoredSession() {
  const session = useSession()
  const [checked, setChecked] = useState(Boolean(session))
  useEffect(() => {
    if (checked) return
    refresh()
      .catch(() => null)
      .finally(() => setChecked(true))
  }, [checked])
  return { session, checked }
}

export default function ConsoleApp() {
  const { session, checked } = useRestoredSession()
  const location = useLocation()

  if (!checked) {
    return (
      <div className="grid min-h-dvh place-items-center">
        <p role="status" className="font-mono text-[13px] text-muted">
          Signing in…
        </p>
      </div>
    )
  }
  if (!session) {
    return <Navigate to={`/login?next=${encodeURIComponent(location.pathname + location.search)}`} replace />
  }
  return (
    <QueryClientProvider client={queryClient}>
      <LiveProvider>
        <div className="flex min-h-dvh flex-col">
          <ConsoleTopBar />
          <main id="main" className="flex-1">
            <Outlet />
          </main>
        </div>
      </LiveProvider>
    </QueryClientProvider>
  )
}
