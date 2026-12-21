import { GitHubMark, REPO, Wordmark } from '../../links.jsx'
import { primaryButton } from './ui.jsx'

const LINKS = [
  ['Product', '#product'],
  ['How it works', '#how'],
  ['Security', '#security'],
  ['GitHub', REPO],
]

export default function Footer() {
  return (
    <>
      <section className="flex flex-col gap-8 border-t border-line px-6 py-20 md:px-10 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="font-mono text-[clamp(1.6rem,2.6vw,2.25rem)] leading-tight font-medium tracking-[-0.04em]">
            Start with the source.
          </h2>
          <p className="mt-3 max-w-[34rem] leading-relaxed text-muted">
            Everything this page describes as built is in the repository. The rest is marked in development.
          </p>
        </div>
        <a href={REPO} className={`${primaryButton} self-start lg:self-auto`}>
          <GitHubMark />
          View the source
        </a>
      </section>

      <footer className="flex flex-col gap-6 border-t border-line px-6 py-8 text-[13px] text-faint md:px-10 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <Wordmark />
          <span>Post-quantum migration for the crypto you didn't write.</span>
        </div>
        <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2 font-mono text-xs">
          {LINKS.map(([label, href]) => (
            <a key={label} href={href} className="transition-colors hover:text-ink">
              {label}
            </a>
          ))}
        </nav>
      </footer>
    </>
  )
}
