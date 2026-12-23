import { ClipboardCheck, Radar, ScrollText, ShieldCheck, Undo2 } from 'lucide-react'
import { Crosshair, Edge, SectionHead } from './ui.jsx'

const RIGHT = { d: 'M0 0H56', box: [56, 1], from: '-top-1 -left-1', to: '-top-1 -right-1' }
const DOWN = { d: 'M0 0V48', box: [1, 48], from: '-top-1 -left-1', to: '-bottom-1 -left-1' }

const STEPS = [
  {
    name: 'Discover',
    icon: Radar,
    text: "Three methods, so one method's blind spot is another's view: eBPF probes on libssl, active TLS probing and static scanning. What eBPF sees also maps which services talk to which.",
  },
  {
    name: 'Inventory',
    icon: ClipboardCheck,
    text: 'Every finding goes into a cryptographic bill of materials (CycloneDX), ranked by risk: long-lived keys and signatures first.',
    building: true,
  },
  {
    name: 'Remediate',
    icon: ShieldCheck,
    text: 'Each service moves one step at a time through its lifecycle, behind the interposer or the proxy.',
  },
  {
    name: 'Assure',
    icon: ScrollText,
    text: 'Every step is written to a signed, append-only ledger with inclusion proofs anyone can check.',
    building: true,
  },
]

const STATES = ['discovered', 'staged', 'hybrid', 'pqc_preferred', 'classical_deprecated']

export default function FlowSection() {
  return (
    <>
      <section id="how" className="border-t border-line px-6 py-24 md:px-10">
        <SectionHead title="From the first scan to proof of what changed.">
          Discovery feeds one inventory. Every change to a service is a step you can see, undo and audit, from the first
          finding to the last classical handshake.
        </SectionHead>

        <div className="canvas-dots mt-14 rounded-lg border border-line px-5 pt-4 pb-7 sm:px-7">
          <div aria-hidden="true" className="mb-6 flex justify-between font-mono text-[11px] text-faint">
            <span>sentinella / pipeline</span>
            <span>4 stages</span>
          </div>
          <ol className="grid gap-12 lg:grid-cols-4 lg:gap-14">
            {STEPS.map((s, i) => (
              <li
                key={s.name}
                className="relative rounded-md border border-line bg-panel shadow-[0_10px_15px_-3px_rgb(0_0_0/0.35)]"
              >
                <div className="flex h-10 items-center gap-2 border-b border-line px-3 font-mono text-xs text-ink">
                  <s.icon aria-hidden="true" className="size-3.5 text-muted" />
                  <h3 className="font-medium">{s.name}</h3>
                  {s.building && <span className="ml-auto text-[11px] text-faint">in development</span>}
                </div>
                <p className="p-3 text-sm leading-relaxed text-muted">{s.text}</p>
                {i < STEPS.length - 1 && (
                  <>
                    <Edge {...RIGHT} className="top-[19px] left-full hidden h-px w-14 lg:block" />
                    <Edge {...DOWN} className="top-full left-6 h-12 w-px lg:hidden" />
                  </>
                )}
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section aria-labelledby="rollback" className="relative bg-primary px-6 py-20 text-primary-ink md:px-10">
        <Crosshair className="-top-[6px] -left-[6px]" />
        <Crosshair className="-top-[6px] -right-[6px]" />
        <div className="grid gap-10 lg:grid-cols-2 lg:gap-16">
          <h2
            id="rollback"
            className="font-mono text-[clamp(1.75rem,3.2vw,2.75rem)] leading-[1.12] font-medium tracking-[-0.04em]"
          >
            <span className="block">Every step reversible.</span>
            <span className="block text-[#525252]">Until you decide it isn't.</span>
          </h2>
          <div>
            <p className="max-w-[34rem] leading-relaxed text-[#404040]">
              Any service can be rolled back to its previous state until a person marks it non-downgradable. From then
              on, classical handshakes are refused.
            </p>
          </div>
          <div className="lg:col-span-2">
            <ol className="flex flex-col items-start font-mono text-xs lg:flex-row lg:items-center">
              {STATES.map((s, i) => (
                <li key={s} className="flex flex-col items-start lg:flex-row lg:items-center">
                  <span className="rounded border border-[#d4d4d4] px-2 py-1">{s}</span>
                  {i < STATES.length - 1 && (
                    <span aria-hidden="true" className="ml-4 h-3 w-px bg-[#a3a3a3] lg:mx-3 lg:h-px lg:w-8" />
                  )}
                </li>
              ))}
            </ol>
            <p className="mt-4 flex items-center gap-2 font-mono text-xs text-[#525252]">
              <Undo2 aria-hidden="true" className="size-3.5" />a rollback returns a service to an earlier state
            </p>
          </div>
        </div>
      </section>
    </>
  )
}
