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
        className="mx-auto flex max-w-[78rem] flex-wrap items-center gap-x-6 px-6 md:border-x md:border-line md:px-10"
      >
        <a href="#top" className="flex h-16 items-center rounded-sm" aria-label="Sentinella, back to top">
          <Wordmark />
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
          to={REQUEST_SCAN}
          className="ml-auto inline-flex h-9 items-center gap-2 rounded-md border border-line bg-panel px-3.5 font-mono text-[13px] text-ink transition-colors hover:bg-well lg:ml-0"
        >
          Request a scan
          <ArrowRight aria-hidden="true" className="size-3.5" />
        </Link>
      </nav>
    </header>
  )
}
