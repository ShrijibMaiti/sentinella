import { ArrowDown, Radar, ScrollText, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { GitHubMark, REPO } from '../../links.jsx'
import MigrationGraph from './MigrationGraph.jsx'
import { Crosshair, primaryButton } from './ui.jsx'

const STAGES = [
  {
    id: 'discover',
    icon: Radar,
    name: 'Discover',
    text: "Three methods find the crypto in use, including in binaries you didn't build.",
    nodes: ['discover'],
  },
  {
    id: 'remediate',
    icon: ShieldCheck,
    name: 'Remediate',
    text: 'Auto-fix, proxy or an owned plan, one reversible step at a time.',
    nodes: ['classify', 'remediate'],
  },
  {
    id: 'assure',
    icon: ScrollText,
    name: 'Assure',
    text: 'Every step recorded in a signed, append-only ledger.',
    nodes: ['ledger'],
    building: true,
  },
]

export default function Hero() {
  const [selected, setSelected] = useState(null)
  const stage = STAGES.find((s) => s.id === selected)

  return (
    <section>
      <div className="grid gap-12 px-6 pt-14 pb-14 md:px-10 lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)] lg:items-center lg:pt-20 lg:pb-16">
        <div>
          <h1 className="font-mono text-[clamp(2.1rem,3.9vw,3.4rem)] leading-[1.08] font-medium tracking-[-0.05em]">
            <span className="block text-muted">Make the crypto</span>
            <span className="block text-muted">you didn't write</span>
            <span className="block text-ink">quantum-safe.</span>
          </h1>
          <p className="mt-7 max-w-[30rem] text-[17px] leading-relaxed text-muted">
            Find the classical crypto in software you can't recompile. Upgrade what is safe to post-quantum TLS, and
            plan the rest.
          </p>
          <div className="mt-9 flex flex-wrap items-center gap-6">
            <a href={REPO} className={primaryButton}>
              <GitHubMark />
              View the source
            </a>
            <a
              href="#how"
              className="inline-flex items-center gap-2 font-mono text-sm text-ink transition-colors hover:text-white"
            >
              How it works
              <ArrowDown aria-hidden="true" className="size-3.5" />
            </a>
          </div>
          <p className="mt-10 text-[13px] text-faint">
            Open source, written in Rust. <span className="font-mono whitespace-nowrap text-muted">X25519MLKEM768</span>{' '}
            key exchange, <span className="font-mono whitespace-nowrap text-muted">ML-DSA-65</span> signatures.
          </p>
        </div>
        <MigrationGraph stage={stage ? stage.nodes : null} />
      </div>

      <div className="relative grid border-t border-line sm:grid-cols-3">
        <Crosshair className="-top-[6px] -left-[6px]" />
        <Crosshair className="-top-[6px] -right-[6px]" />
        {STAGES.map((s) => {
          const on = selected === s.id
          return (
            <button
              key={s.id}
              type="button"
              aria-pressed={on}
              onClick={() => setSelected(on ? null : s.id)}
              className={`flex flex-col items-start border-line px-6 py-6 text-left transition-colors not-first:border-t sm:not-first:border-t-0 sm:not-first:border-l md:px-10 ${
                on ? 'bg-panel shadow-[inset_0_-2px_0_var(--color-primary)]' : 'hover:bg-panel/60'
              }`}
            >
              <span className="flex h-6 items-center gap-2.5 font-mono text-sm text-ink">
                <s.icon aria-hidden="true" className="size-4 text-muted" />
                {s.name}
                {s.building && (
                  <span className="rounded border border-line px-1.5 text-[11px] leading-5 text-faint">
                    in development
                  </span>
                )}
              </span>
              <span className="mt-2 block text-sm leading-relaxed text-muted">{s.text}</span>
            </button>
          )
        })}
      </div>
    </section>
  )
}
