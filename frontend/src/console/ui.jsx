import { AlertCircle, RotateCw } from 'lucide-react'

// The console's node-editor vocabulary, shared with the landing page's figures (DESIGN.md, Components).

export const primaryButton =
  'inline-flex h-9 items-center gap-2 rounded-md bg-primary px-3.5 font-mono text-[13px] font-medium text-primary-ink transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-primary'
export const secondaryButton =
  'inline-flex h-9 items-center gap-2 rounded-md border border-line bg-panel px-3.5 font-mono text-[13px] text-ink transition-colors hover:bg-well disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-panel'
export const field =
  'h-9 rounded-md border border-line bg-well px-2.5 font-mono text-[13px] text-ink placeholder:text-faint focus-visible:border-edge'

/** A panel with a 40px title bar: icon, name, and an aside pushed right. */
export function Node({ icon: Icon, title, aside, className = '', bodyClassName = 'p-3', children, ...rest }) {
  return (
    <section className={`min-w-0 rounded-md border border-line bg-panel ${className}`} {...rest}>
      <h2 className="flex h-10 items-center gap-2 border-b border-line px-3 font-mono text-xs font-normal text-ink">
        {Icon && <Icon aria-hidden="true" className="size-3.5 shrink-0 text-muted" />}
        <span className="truncate">{title}</span>
        {aside && <span className="ml-auto shrink-0 text-[11px] text-faint">{aside}</span>}
      </h2>
      <div className={bodyClassName}>{children}</div>
    </section>
  )
}

export function Well({ className = '', children }) {
  return <div className={`flex items-center gap-2 rounded bg-well px-2 py-1.5 font-mono text-[11px] text-ink ${className}`}>{children}</div>
}

const STATE_CHIP = {
  classical: 'bg-classical/10 text-classical',
  hybrid: 'bg-hybrid/10 text-hybrid',
  pqc: 'bg-pqc/10 text-pqc',
  refused: 'bg-refused/10 text-refused',
}
const STATE_WORD = { classical: 'classical', hybrid: 'hybrid', pqc: 'post-quantum', refused: 'refused' }

/** A crypto or authorisation state: its colour, always with its word. `children` adds detail after the word. */
export function StateChip({ state, children, className = '' }) {
  if (!state) return null
  return (
    <span className={`inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px] whitespace-nowrap ${STATE_CHIP[state]} ${className}`}>
      {STATE_WORD[state]}
      {children && <span className="opacity-80">· {children}</span>}
    </span>
  )
}

export function Chip({ children, className = '' }) {
  return (
    <span className={`inline-flex shrink-0 items-center rounded border border-line px-1.5 py-0.5 font-mono text-[11px] whitespace-nowrap text-muted ${className}`}>
      {children}
    </span>
  )
}

/** Marks a feature that is not built yet, wherever it is named. */
export function InDevelopment({ className = '' }) {
  return <span className={`rounded border border-line px-1.5 font-mono text-[11px] text-faint ${className}`}>in development</span>
}

/** Placeholder rows while a query loads. */
export function Skeleton({ rows = 3, className = '' }) {
  return (
    <div aria-hidden="true" className={`space-y-1.5 ${className}`}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="h-7 rounded bg-well motion-safe:animate-pulse" />
      ))}
    </div>
  )
}

/** A failed query: what the gateway said, and a way to try again. */
export function QueryError({ error, onRetry, className = '' }) {
  return (
    <div role="alert" className={`flex flex-wrap items-center gap-x-3 gap-y-2 rounded bg-well px-3 py-2.5 text-sm text-ink ${className}`}>
      <AlertCircle aria-hidden="true" className="size-4 shrink-0 text-muted" />
      <span className="min-w-0 flex-1">
        <span className="font-mono text-[13px]">Could not load this.</span>{' '}
        <span className="text-muted">{error?.message ?? 'The gateway did not answer.'}</span>
      </span>
      {onRetry && (
        <button type="button" onClick={onRetry} className={secondaryButton}>
          <RotateCw aria-hidden="true" className="size-3.5" />
          Try again
        </button>
      )}
    </div>
  )
}

/** What an empty region means and what fills it. */
export function Empty({ title, children }) {
  return (
    <div className="rounded border border-dashed border-line px-3 py-4">
      <p className="font-mono text-[13px] text-ink">{title}</p>
      {children && <p className="mt-1 max-w-[40rem] text-sm leading-relaxed text-muted">{children}</p>}
    </div>
  )
}

/** Loading, error and data states of one query, in that order. */
export function Loaded({ query, rows, children }) {
  if (query.isPending) return <Skeleton rows={rows} />
  if (query.isError) return <QueryError error={query.error} onRetry={() => query.refetch()} />
  return children(query.data)
}

export function PageHead({ title, children }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-3 border-b border-line px-4 py-5 md:px-6">
      <h1 className="font-mono text-xl font-medium tracking-[-0.02em] text-ink">{title}</h1>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  )
}
