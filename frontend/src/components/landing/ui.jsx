// Shared pieces of the landing page's framed layout.

export const primaryButton =
  'inline-flex h-10 items-center gap-2 rounded-md bg-primary px-4 font-mono text-sm font-medium text-primary-ink transition-colors hover:bg-white'
export const secondaryButton =
  'inline-flex h-10 items-center gap-2 rounded-md border border-line bg-panel px-4 font-mono text-sm text-ink transition-colors hover:bg-well'

/** A construction mark where a section rule meets the page frame. */
export function Crosshair({ className = '' }) {
  return (
    <svg
      viewBox="0 0 11 11"
      aria-hidden="true"
      className={`pointer-events-none absolute hidden size-[11px] text-edge md:block ${className}`}
    >
      <path d="M5.5 0v11M0 5.5h11" stroke="currentColor" strokeWidth="1" />
    </svg>
  )
}

/** Heading on the left, its explanation on the right, as every section opens. */
export function SectionHead({ title, children }) {
  return (
    <div className="grid gap-6 lg:grid-cols-2 lg:gap-16">
      <h2 className="font-mono text-[clamp(1.75rem,3vw,2.5rem)] leading-[1.15] font-medium tracking-[-0.04em] text-balance">
        {title}
      </h2>
      <div className="max-w-[36rem] leading-relaxed text-muted lg:pt-2">{children}</div>
    </div>
  )
}

/** A dashed node-editor edge. `d` runs from source to target inside a `box` viewBox; handles sit at `from` and `to`. */
export function Edge({ d, box, from, to, className }) {
  const handle = 'absolute size-2 rounded-full border border-[#808080] bg-[#616161]'
  return (
    <span aria-hidden="true" className={`pointer-events-none absolute ${className}`}>
      <svg
        viewBox={`0 0 ${box[0]} ${box[1]}`}
        preserveAspectRatio="none"
        className="absolute inset-0 size-full overflow-visible"
      >
        <path
          d={d}
          fill="none"
          stroke="var(--color-edge)"
          strokeWidth="1.25"
          strokeDasharray="4 4"
          vectorEffect="non-scaling-stroke"
          className="edge-flow"
        />
      </svg>
      <span className={`${handle} ${from}`} />
      <span className={`${handle} ${to}`} />
    </span>
  )
}
