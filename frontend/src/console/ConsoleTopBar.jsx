import { useQueryClient } from '@tanstack/react-query'
import { ChevronDown, LogOut, Pause, Play } from 'lucide-react'
import { NavLink, useNavigate } from 'react-router'
import { logout } from '../api/client.js'
import { Wordmark } from '../links.jsx'
import { useSession } from './data.js'
import { useLive } from './live.jsx'

const TABS = [
  ['Overview', '/app', true],
  ['Estate', '/app/estate'],
  ['Inventory', '/app/inventory'],
  ['Remediation', '/app/remediation'],
  ['Ledger', '/app/ledger'],
]

// shortcut: every read route but the stream serves the gateway's built-in fixtures until the
// inventory store is wired in; set this to false in the same change that wires it.
const SAMPLE_DATA = true

const STATUS = {
  live: ['Live', 'bg-primary'],
  connecting: ['Connecting', 'bg-edge motion-safe:animate-pulse'],
  reconnecting: ['Reconnecting', 'bg-edge motion-safe:animate-pulse'],
  paused: ['Paused', 'bg-edge'],
  'signed-out': ['Signed out', 'bg-edge'],
}

function StreamControl() {
  const { status, paused, setPaused } = useLive()
  const [word, dot] = STATUS[status] ?? STATUS.connecting
  return (
    <button
      type="button"
      aria-pressed={paused}
      onClick={() => setPaused(!paused)}
      title={paused ? 'Resume live handshakes' : 'Pause live handshakes'}
      className="inline-flex h-8 items-center gap-2 rounded-md border border-line px-2.5 font-mono text-xs text-ink transition-colors hover:bg-well"
    >
      <span aria-hidden="true" className={`size-1.5 rounded-full ${dot}`} />
      <span aria-live="polite">{word}</span>
      {paused ? (
        <Play aria-hidden="true" className="hidden size-3 text-muted sm:block" />
      ) : (
        <Pause aria-hidden="true" className="hidden size-3 text-muted sm:block" />
      )}
      <span className="sr-only">{paused ? ', resume the stream' : ', pause the stream'}</span>
    </button>
  )
}

function AccountMenu() {
  const session = useSession()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const signOut = async () => {
    await logout().catch(() => {})
    queryClient.clear()
    navigate('/login', { replace: true })
  }
  return (
    <>
      <button
        type="button"
        popoverTarget="account-menu"
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-panel px-2.5 font-mono text-xs text-ink transition-colors hover:bg-well"
      >
        {session?.role}
        <ChevronDown aria-hidden="true" className="size-3 text-muted" />
      </button>
      <div
        id="account-menu"
        popover="auto"
        className="fixed inset-auto top-14 right-3 m-0 w-60 rounded-md border border-line bg-panel p-1 font-mono text-xs text-ink"
      >
        <dl className="space-y-1 px-2.5 py-2">
          <div className="flex justify-between">
            <dt className="text-faint">Role</dt>
            <dd>{session?.role}</dd>
          </div>
          <div className="flex justify-between">
            <dt className="text-faint">Session ends</dt>
            <dd>{session?.expiresAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</dd>
          </div>
        </dl>
        <p className="border-t border-line px-2.5 py-2 font-sans text-[13px] leading-snug text-muted">
          {session?.role === 'viewer' ? 'Viewers read everything and change nothing.' : 'You can stage, promote and roll back migrations.'}
        </p>
        <button
          type="button"
          onClick={signOut}
          className="flex h-8 w-full items-center gap-2 rounded px-2.5 text-left transition-colors hover:bg-well"
        >
          <LogOut aria-hidden="true" className="size-3.5 text-muted" />
          Sign out
        </button>
      </div>
    </>
  )
}

export default function ConsoleTopBar() {
  return (
    <header className="sticky top-0 z-20 border-b border-line bg-ground">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:bg-panel focus:px-3 focus:py-2">
        Skip to content
      </a>
      <div className="flex flex-wrap items-center gap-x-6 px-4 md:px-6">
        <NavLink to="/app" end className="flex h-14 items-center rounded-sm" aria-label="Sentinella console, overview">
          <Wordmark />
        </NavLink>
        <nav aria-label="Console" className="order-last -mx-4 w-[calc(100%+2rem)] overflow-x-auto px-4 lg:order-none lg:mx-0 lg:w-auto lg:px-0">
          <ul className="flex font-mono text-xs lg:gap-1 lg:text-[13px]">
            {TABS.map(([label, to, end]) => (
              <li key={to} className="shrink-0">
                <NavLink
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    `flex h-11 items-center px-1.5 transition-colors sm:px-2.5 lg:h-14 ${
                      isActive ? 'text-ink shadow-[inset_0_-2px_0_var(--color-primary)]' : 'text-muted hover:text-ink'
                    }`
                  }
                >
                  {label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <div className="ml-auto flex items-center gap-2">
          {SAMPLE_DATA && (
            <span
              title="Every view but live handshakes shows the gateway's built-in sample data until the inventory store is connected."
              className="hidden rounded border border-line px-2 py-1 font-mono text-[11px] text-faint lg:inline"
            >
              Sample data, except live handshakes
            </span>
          )}
          <StreamControl />
          <AccountMenu />
        </div>
      </div>
      {SAMPLE_DATA && (
        <p className="border-t border-line px-4 py-1.5 font-mono text-[11px] text-faint lg:hidden">
          Sample data, except live handshakes
        </p>
      )}
    </header>
  )
}
