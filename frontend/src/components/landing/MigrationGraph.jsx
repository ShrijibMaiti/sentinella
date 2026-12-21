import { MousePointer2, Radar, ScrollText, ShieldCheck, Split } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Edge } from './ui.jsx'

const STATES = ['discovered', 'staged', 'hybrid', 'pqc_preferred', 'classical_deprecated']

// Sample data: one service moving from discovered to hybrid behind the proxy.
const SCRIPT = [
  { group: 'X25519' },
  { group: 'X25519' },
  { event: 'staged', state: 1 },
  { group: 'X25519' },
  { event: 'hybrid', state: 2 },
  { group: 'X25519MLKEM768' },
  { group: 'X25519MLKEM768' },
  { group: 'X25519', note: 'no PQC' },
  { group: 'X25519MLKEM768' },
].map((row, i) => ({ ...row, id: i, time: `14:02:${String(7 + i * 2).padStart(2, '0')}` }))

const HOLD = 5 // ticks to rest on the finished run before replaying

function useTick() {
  const [reduced] = useState(() => window.matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [tick, setTick] = useState(reduced ? SCRIPT.length : 1)
  useEffect(() => {
    if (reduced) return
    const id = setInterval(() => setTick((t) => (t >= SCRIPT.length + HOLD ? 1 : t + 1)), 1100)
    return () => clearInterval(id)
  }, [reduced])
  return Math.min(tick, SCRIPT.length)
}

// Nodes in a row are staggered 32px (sm:mt-8), so each sideways edge is an S-curve between the title-bar handles.
const S_RIGHT = { d: 'M0 0C28 0 28 32 56 32', box: [56, 32], from: '-top-1 -left-1', to: '-bottom-1 -right-1' }
const S_LEFT = { d: 'M56 0C28 0 28 32 0 32', box: [56, 32], from: '-top-1 -right-1', to: '-bottom-1 -left-1' }
const DOWN = { d: 'M0 0V48', box: [1, 48], from: '-top-1 -left-1', to: '-bottom-1 -left-1' }
// Classify (row 1) to Remediate (row 2) in the same column: down and across, one row gap (gap-y-12) tall.
const S_DOWN = { d: 'M100 0C100 24 0 24 0 48', box: [100, 48], from: '-top-1 -right-1', to: '-bottom-1 -left-1' }

function Node({ icon: Icon, title, aside, dim, lit, className = '', children }) {
  return (
    <div
      className={`relative rounded-md border bg-panel transition-colors duration-300 ${lit ? 'border-[#737373]' : 'border-line'} shadow-[0_10px_15px_-3px_rgb(0_0_0/0.35)] ${className}`}
    >
      <div
        className={`flex h-10 items-center gap-2 border-b border-line px-3 font-mono text-xs text-ink transition-opacity duration-300 ${dim ? 'opacity-35' : ''}`}
      >
        <Icon aria-hidden="true" className="size-3.5 text-muted" />
        {title}
        {aside && <span className="ml-auto text-[11px] text-faint">{aside}</span>}
      </div>
      <div className={`space-y-2 p-3 font-mono text-[11px] transition-opacity duration-300 ${dim ? 'opacity-35' : ''}`}>
        {children}
      </div>
    </div>
  )
}

const Well = ({ children, className = '' }) => (
  <div className={`flex items-center gap-2 rounded bg-well px-2 py-1.5 text-ink ${className}`}>{children}</div>
)

function StateChip({ group, note }) {
  const classical = group === 'X25519'
  return (
    <span
      className={`ml-auto shrink-0 rounded px-1.5 py-0.5 ${classical ? 'bg-classical/10 text-classical' : 'bg-hybrid/10 text-hybrid'}`}
    >
      {classical ? 'classical' : 'hybrid'}
      {note && `, ${note}`}
    </span>
  )
}

/** Sentinella's pipeline for one service, as a node graph. `stage` dims every node outside it. */
export default function MigrationGraph({ stage }) {
  const shown = SCRIPT.slice(0, useTick())
  const state = Math.max(0, ...shown.map((r) => r.state ?? 0))
  const handshakes = shown.filter((r) => r.group).slice(-3)
  const ledger = shown.filter((r) => r.event)
  const dim = (node) => stage !== null && !stage.includes(node)
  const lit = (node) => stage !== null && stage.includes(node)

  return (
    <figure className="min-w-0">
      <figcaption className="sr-only">
        Sample data: the service payments-api is found with classical X25519 key exchange, sorted to the proxy because
        it is statically linked, then staged and promoted to hybrid. New handshakes negotiate X25519MLKEM768, a client
        without post-quantum support still connects classically, and each step is recorded in the ledger.
      </figcaption>
      <div aria-hidden="true" className="canvas-dots rounded-lg border border-line px-5 pt-4 pb-5 sm:px-7">
        <div className="mb-6 flex justify-between font-mono text-[11px] text-faint">
          <span>estate / payments-api</span>
          <span>Sample data</span>
        </div>

        <div className="grid gap-y-12 sm:grid-cols-2 sm:gap-x-14">
          <Node icon={Radar} title="Discover" dim={dim('discover')} lit={lit('discover')}>
            <Well>payments-api · 10.0.4.12:443</Well>
            <div className="flex gap-1.5 text-muted">
              {['eBPF', 'probe', 'static'].map((m) => (
                <span key={m} className="rounded bg-well px-1.5 py-0.5">
                  {m}
                </span>
              ))}
            </div>
            <Well>
              X25519
              <StateChip group="X25519" />
            </Well>
            <Edge {...S_RIGHT} className="top-[19px] left-full hidden h-8 w-14 sm:block" />
            <Edge {...DOWN} className="top-full left-6 h-12 w-px sm:hidden" />
          </Node>

          <Node
            icon={Split}
            title="Classify"
            aside="in development"
            dim={dim('classify')}
            lit={lit('classify')}
            className="sm:mt-8"
          >
            <Well>linked statically</Well>
            <Well>
              interposer cannot load
              <span className="ml-auto rounded border border-line px-1.5 py-0.5 text-muted">proxy</span>
            </Well>
            <Edge {...DOWN} className="top-full left-6 h-12 w-px sm:hidden" />
            <Edge {...S_DOWN} className="top-full left-1/4 hidden h-12 w-1/4 sm:block" />
          </Node>

          <Node
            icon={ShieldCheck}
            title="Remediate"
            aside="proxy"
            dim={dim('remediate')}
            lit={lit('remediate')}
            className="sm:col-start-2 sm:row-start-2"
          >
            <div className="grid grid-cols-5 gap-1">
              {STATES.map((s, i) => (
                <span
                  key={s}
                  className={`h-1 rounded-full transition-colors duration-700 ${i <= state ? 'bg-primary' : 'bg-well'}`}
                />
              ))}
            </div>
            <div className="text-ink">{STATES[state]}</div>
            <div className="h-[6.5rem] space-y-1">
              {handshakes.map((r) => (
                <Well key={r.id} className="row-in">
                  <span className="truncate">{r.group}</span>
                  <StateChip group={r.group} note={r.note} />
                </Well>
              ))}
            </div>
            <Edge {...S_LEFT} className="top-[19px] right-full hidden h-8 w-14 sm:block" />
            <Edge {...DOWN} className="top-full left-6 h-12 w-px sm:hidden" />
          </Node>

          <Node
            icon={ScrollText}
            title="Ledger"
            aside="in development"
            dim={dim('ledger')}
            lit={lit('ledger')}
            className="sm:col-start-1 sm:row-start-2 sm:mt-8"
          >
            <div className="h-[4.25rem] space-y-1">
              {ledger.length === 0 && <div className="px-2 py-1.5 text-faint">no entries yet</div>}
              {ledger.map((r, i) => (
                <Well key={r.id} className="row-in">
                  <span className="text-faint">#{41 + i}</span>
                  {r.event}
                  <span className="ml-auto text-faint">signed</span>
                </Well>
              ))}
            </div>
          </Node>
        </div>

        <div className="mt-6 flex items-center gap-1.5 font-mono text-[11px] text-faint">
          <MousePointer2 className="size-3" />
          Select a stage below to trace it
        </div>
      </div>
    </figure>
  )
}
