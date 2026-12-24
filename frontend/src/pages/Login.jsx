import { KeyRound } from 'lucide-react'
import { useState } from 'react'
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router'
import { login } from '../api/client.js'
import { Node, field, primaryButton } from '../console/ui.jsx'
import { useSession } from '../console/data.js'
import { Wordmark } from '../links.jsx'

/** Only same-site console paths, so a crafted link cannot send someone elsewhere after sign-in. */
const safeNext = (next) => (next?.startsWith('/app') && !next.startsWith('//') ? next : '/app')

export default function Login() {
  const session = useSession()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const next = safeNext(params.get('next'))
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  if (session) return <Navigate to={next} replace />

  const submit = async (event) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setBusy(true)
    setError(null)
    try {
      await login(form.get('username'), form.get('password'))
      navigate(next, { replace: true })
    } catch (e) {
      setError(e.status === 401 ? 'That username and password did not match an account.' : e.message)
      setBusy(false)
    }
  }

  return (
    <div className="canvas-dots grid min-h-dvh place-items-center px-4 py-12">
      <main className="w-full max-w-[22rem]">
        <Link to="/" className="mb-8 inline-flex rounded-sm" aria-label="Sentinella home">
          <Wordmark />
        </Link>
        <Node icon={KeyRound} title="Sign in to the console" className="shadow-[0_10px_15px_-3px_rgb(0_0_0/0.35)]" bodyClassName="p-4">
          <form onSubmit={submit} className="space-y-4">
            <label className="block space-y-1.5">
              <span className="font-mono text-xs text-muted">Username</span>
              <input name="username" required autoComplete="username" autoFocus className={`${field} w-full`} />
            </label>
            <label className="block space-y-1.5">
              <span className="font-mono text-xs text-muted">Password</span>
              <input name="password" type="password" required autoComplete="current-password" className={`${field} w-full`} />
            </label>
            <div aria-live="polite">
              {error && <p className="rounded bg-well px-2.5 py-2 text-sm leading-snug text-ink">{error}</p>}
            </div>
            <button type="submit" disabled={busy} className={`${primaryButton} w-full justify-center`}>
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
        </Node>
      </main>
    </div>
  )
}
