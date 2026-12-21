import { Plus } from 'lucide-react'

const QUESTIONS = [
  [
    "Does it change my application's code?",
    'No. The interposer is loaded into the process when it starts, and the proxy sits in front of the service. Anything that would need a code change becomes a plan item instead.',
  ],
  [
    "What happens to clients that can't do post-quantum?",
    'While a service is hybrid they keep connecting with classical key exchange. Classical handshakes are refused only after a person marks the service non-downgradable.',
  ],
  [
    "What can't it fix?",
    "Anything the interposer and the proxy can't reach safely, such as keys held in hardware or vendor appliances. Those get a plan item with an owner and a reason, not a fix.",
  ],
  [
    'What stops it touching the wrong server?',
    'The signed scope manifest. Agents verify both of its signatures, then check expiry, host and service before acting, and refuse anything outside it. The Security section above runs the same checks.',
  ],
  [
    'Is it ready for production?',
    'Not yet. Discovery, the interposer, the proxy, rollback and the signed scope are built and tested. The inventory, the ledger and the operator console are in development. Everything built so far is in the open-source repository.',
  ],
]

export default function Faq() {
  return (
    <section
      id="questions"
      className="grid gap-12 border-t border-line px-6 py-24 md:px-10 lg:grid-cols-[5fr_7fr] lg:gap-16"
    >
      <div>
        <h2 className="font-mono text-[clamp(1.75rem,3vw,2.5rem)] leading-[1.15] font-medium tracking-[-0.04em]">
          <span className="block">Good questions.</span>
          <span className="block text-muted">Straight answers.</span>
        </h2>
        <p className="mt-6 max-w-[24rem] leading-relaxed text-muted">
          What it does, what it doesn't, and what is still being built.
        </p>
      </div>
      <div className="divide-y divide-line border-y border-line">
        {QUESTIONS.map(([q, a]) => (
          <details key={q} className="group">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-6 py-5 font-mono text-sm text-ink [&::-webkit-details-marker]:hidden">
              {q}
              <Plus
                aria-hidden="true"
                className="size-4 shrink-0 text-muted motion-safe:transition-transform motion-safe:duration-200 group-open:rotate-45"
              />
            </summary>
            <p className="max-w-[40rem] pb-6 leading-relaxed text-muted">{a}</p>
          </details>
        ))}
      </div>
    </section>
  )
}
