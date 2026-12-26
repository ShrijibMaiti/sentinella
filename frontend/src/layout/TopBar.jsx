import { ArrowRight } from 'lucide-react'
import { Link } from 'react-router'
import { REQUEST_SCAN, Wordmark } from '../links.jsx'

const ANCHORS = [
  ['Product', '#product'],
  ['How it works', '#how'],
  ['Security', '#security'],
  ['Questions', '#questions'],
]

export default function TopBar() {
  return (
    <header className="sticky top-0 z-20 border-b border-line bg-ground">
      <nav
        aria-label="Main"
        className="mx-auto flex max-w-[78rem] flex-wrap items-center gap-x-4 px-6 sm:gap-x-6 md:border-x md:border-line md:px-10"
      >
        <a href="#top" className="flex h-16 items-center rounded-sm" aria-label="Sentinella, back to top">
          {/* Only the mark on a phone, so the bar keeps Sign in and Request a scan on one line. */}
          <Wordmark nameClassName="max-sm:sr-only" />
        </a>
        {/* Below lg the anchors drop to a second row rather than behind a menu: there are only four. */}
        <ul className="order-last -mx-1 flex w-full gap-4 overflow-x-auto px-1 pb-3 font-mono text-[13px] text-muted lg:order-none lg:mx-auto lg:w-auto lg:gap-8 lg:overflow-visible lg:p-0">
          {ANCHORS.map(([label, href]) => (
            <li key={href} className="shrink-0">
              <a href={href} className="transition-colors hover:text-ink">
                {label}
              </a>
            </li>
          ))}
        </ul>
        <Link
          to="/login"
          className="ml-auto rounded-sm font-mono text-[13px] text-muted transition-colors hover:text-ink lg:ml-0"
        >
          Sign in
        </Link>
        <Link
          to={REQUEST_SCAN}
          className="inline-flex h-9 items-center gap-2 rounded-md border border-line bg-panel px-3.5 font-mono text-[13px] text-ink transition-colors hover:bg-well"
        >
          Request a scan
          <ArrowRight aria-hidden="true" className="size-3.5 max-sm:hidden" />
        </Link>
      </nav>
    </header>
  )
}
