import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Inbox } from 'lucide-react'
import { api } from '../../api/client.js'
import { ago } from '../../lib/format.js'
import { useScanRequests } from '../data.js'
import { Empty, Node, PageHead, QueryError, Skeleton, field, secondaryButton } from '../ui.jsx'

const STATUSES = [
  ['new', 'New'],
  ['contacted', 'Contacted'],
  ['closed', 'Closed'],
]

function Status({ request }) {
  const queryClient = useQueryClient()
  const set = useMutation({
    mutationFn: (status) => api(`/api/scan-requests/${request.id}/status`, { method: 'POST', body: { status } }),
    // The confirmed row replaces the old one; nothing changes on screen before the gateway answers.
    onSuccess: (confirmed) =>
      queryClient.setQueryData(
        ['/api/scan-requests'],
        (data) =>
          data && {
            ...data,
            pages: data.pages.map((page) => ({
              ...page,
              items: page.items.map((r) => (r.id === confirmed.id ? confirmed : r)),
            })),
          },
      ),
  })
  return (
    <div className="flex flex-wrap items-center gap-2">
      <label className="sr-only" htmlFor={`status-${request.id}`}>
        Status of the request from {request.name}
      </label>
      <select
        id={`status-${request.id}`}
        value={request.status}
        disabled={set.isPending}
        onChange={(event) => set.mutate(event.target.value)}
        className={`${field} pr-7 disabled:opacity-40`}
      >
        {STATUSES.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
      <span aria-live="polite" className="text-[13px] text-muted">
        {set.isPending ? 'Saving…' : set.isError ? set.error.message : null}
      </span>
    </div>
  )
}

function Request({ request }) {
  return (
    <li className="grid gap-3 border-b border-line px-3 py-3 last:border-b-0 md:grid-cols-[minmax(0,16rem)_minmax(0,1fr)_auto]">
      <div className="min-w-0 space-y-0.5">
        <p className="truncate font-mono text-[13px] text-ink">{request.name}</p>
        <p className="truncate text-sm text-muted">{request.organisation}</p>
        <a
          href={`mailto:${request.email}`}
          className="block truncate font-mono text-xs text-ink underline underline-offset-4"
        >
          {request.email}
        </a>
        <p className="font-mono text-[11px] text-faint">
          received {ago(request.received_at)}
          {request.updated_by && ` · ${request.status} by ${request.updated_by}`}
        </p>
      </div>
      <p className="min-w-0 text-sm leading-relaxed break-words whitespace-pre-line text-ink">{request.estate}</p>
      <Status request={request} />
    </li>
  )
}

export default function Requests() {
  const query = useScanRequests()
  return (
    <>
      <PageHead title="Scan requests" />
      <div className="p-4 md:p-6">
        <Node icon={Inbox} title="From the public site" aside="newest first · admins only" bodyClassName="">
          {query.isPending ? (
            <Skeleton rows={4} className="p-3" />
          ) : query.isError ? (
            <div className="p-3">
              <QueryError error={query.error} onRetry={() => query.refetch()} />
            </div>
          ) : query.all.length === 0 ? (
            <div className="p-3">
              <Empty title="No requests yet.">Requests sent from the site's Request a scan form appear here.</Empty>
            </div>
          ) : (
            <>
              <ul>
                {query.all.map((request) => (
                  <Request key={request.id} request={request} />
                ))}
              </ul>
              {query.hasNextPage && (
                <div className="border-t border-line p-3">
                  <button
                    type="button"
                    disabled={query.isFetchingNextPage}
                    onClick={() => query.fetchNextPage()}
                    className={secondaryButton}
                  >
                    {query.isFetchingNextPage ? 'Loading…' : 'Show older requests'}
                  </button>
                </div>
              )}
            </>
          )}
        </Node>
      </div>
    </>
  )
}
