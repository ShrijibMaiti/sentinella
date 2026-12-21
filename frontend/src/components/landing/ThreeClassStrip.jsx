import { ArrowDown, ArrowLeftRight, ClipboardList, Zap } from 'lucide-react'

const CLASSES = [
  {
    name: 'Auto-fix',
    how: 'interposer',
    icon: Zap,
    sample: ['nginx · web-01', 'X25519MLKEM768 via LD_PRELOAD', 'hybrid'],
    what: 'A small library loaded with LD_PRELOAD adds X25519MLKEM768 to the key exchanges the service offers. Clients without post-quantum support still connect classically.',
    reaches: 'Services dynamically linked against OpenSSL.',
    cost: 'Restarts that one process with LD_PRELOAD set in its environment. No recompile, no code change.',
  },
  {
    name: 'Proxy',
    how: 'post-quantum proxy',
    icon: ArrowLeftRight,
    sample: ['orders · app-03', 'X25519MLKEM768 at proxy → :8443', 'hybrid'],
    what: 'A proxy in front of the service terminates hybrid TLS and forwards to the port it already listens on.',
    reaches: 'Statically linked binaries and anything else the interposer cannot load into.',
    cost: 'One extra hop. The service and its own TLS stay as they are.',
  },
  {
    name: 'Plan only',
    how: 'owned plan item',
    icon: ClipboardList,
    sample: ['code-signing · hsm-01', 'RSA-3072 · owner: platform team', 'plan'],
    what: 'When neither fix can be applied safely, Sentinella says so. The finding becomes a plan item with an owner and a reason, never a pretend fix.',
    reaches: 'Keys held in hardware, vendor appliances, and anything that cannot change from outside.',
    cost: 'Someone still does the work. Sentinella tracks it until it is done.',
  },
]

export default function ThreeClassStrip() {
  return (
    <section
      id="product"
      className="grid gap-12 border-t border-line px-6 py-24 md:px-10 lg:grid-cols-[5fr_7fr] lg:gap-16"
    >
      <div className="lg:sticky lg:top-28 lg:self-start">
        <h2 className="font-mono text-[clamp(1.75rem,3vw,2.5rem)] leading-[1.15] font-medium tracking-[-0.04em]">
          <span className="block">Every service gets</span>
          <span className="block text-muted">one of three answers.</span>
        </h2>
        <p className="mt-6 max-w-[26rem] leading-relaxed text-muted">
          Which answer a service gets depends on what can safely be changed. The ones it can't fix are shown as plainly
          as the ones it can. Sorting services automatically is in development.
        </p>
        <a
          href="#how"
          className="mt-8 inline-flex items-center gap-2 font-mono text-sm text-ink transition-colors hover:text-white"
        >
          See the whole pipeline
          <ArrowDown aria-hidden="true" className="size-3.5" />
        </a>
      </div>

      <div>
        <ul className="divide-y divide-line border-y border-line">
          {CLASSES.map((c) => (
            <li key={c.name} className="grid gap-x-5 py-9 sm:grid-cols-[auto_1fr]">
              <c.icon aria-hidden="true" className="mt-1 hidden size-4 text-muted sm:block" />
              <div className="min-w-0">
                <h3 className="flex items-baseline gap-3 font-mono text-[15px] font-medium text-ink">
                  {c.name}
                  <span className="text-xs font-normal text-faint">{c.how}</span>
                </h3>
                <p className="mt-3 max-w-[36rem] leading-relaxed text-muted">{c.what}</p>
                <div className="mt-5 flex max-w-[26rem] items-center gap-3 rounded-md border border-line bg-panel px-3 py-2.5 font-mono text-xs">
                  <div className="min-w-0">
                    <div className="truncate text-ink">{c.sample[0]}</div>
                    <div className="mt-1 truncate text-faint">{c.sample[1]}</div>
                  </div>
                  <span
                    className={`ml-auto shrink-0 rounded px-1.5 py-0.5 text-[11px] ${
                      c.sample[2] === 'hybrid' ? 'bg-hybrid/10 text-hybrid' : 'border border-line text-muted'
                    }`}
                  >
                    {c.sample[2]}
                  </span>
                </div>
                <dl className="mt-5 grid gap-4 text-sm sm:grid-cols-2">
                  <div>
                    <dt className="font-mono text-xs text-faint">Reaches</dt>
                    <dd className="mt-1.5 leading-relaxed text-ink">{c.reaches}</dd>
                  </div>
                  <div>
                    <dt className="font-mono text-xs text-faint">Costs</dt>
                    <dd className="mt-1.5 leading-relaxed text-ink">{c.cost}</dd>
                  </div>
                </dl>
              </div>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-right font-mono text-[11px] text-faint">Example rows are sample data.</p>
      </div>
    </section>
  )
}
