import { CheckCircle2, ScanSearch } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client.js'
import { Node, field, primaryButton } from '../console/ui.jsx'
import { Wordmark } from '../links.jsx'

// The limits the gateway enforces (gateway/src/scan_requests.rs), so people learn them before sending.
const MAX = { name: 100, email: 254, organisation: 200, estate: 2000 }

function Field({ label, name, hint, ...input }) {
  return (
    <label className="block space-y-1.5">
      <span className="font-mono text-xs text-muted">{label}</span>
      <input name={name} required maxLength={MAX[name]} className={`${field} w-full`} {...input} />
      {hint && <span className="block text-[13px] leading-snug text-faint">{hint}</span>}
    </label>
  )
}

export default function RequestScan() {
  const [state, setState] = useState({ busy: false, error: null, sent: false })

  const submit = async (event) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setState({ busy: true, error: null, sent: false })
    try {
      await api('/api/scan-requests', {
        method: 'POST',
        body: {
          name: form.get('name'),
          email: form.get('email'),
          organisation: form.get('organisation'),
          estate: form.get('estate'),
          authorised: form.get('authorised') === 'on',
          website: form.get('website'),
        },
      })
      setState({ busy: false, error: null, sent: true })
    } catch (e) {
      setState({ busy: false, error: e.message, sent: false })
    }
  }

  return (
    <div className="canvas-dots grid min-h-dvh place-items-center px-4 py-12">
      <main className="w-full max-w-[34rem]">
        <Link to="/" className="mb-8 inline-flex rounded-sm" aria-label="Sentinella home">
          <Wordmark />
        </Link>
        <Node
          icon={ScanSearch}
          title="Request a scan"
          className="shadow-[0_10px_15px_-3px_rgb(0_0_0/0.35)]"
          bodyClassName="p-4"
        >
          {state.sent ? (
            <div role="status" className="space-y-3">
              <p className="flex items-center gap-2 font-mono text-[13px] text-ink">
                <CheckCircle2 aria-hidden="true" className="size-4 text-pqc" />
                Request received.
              </p>
              <p className="text-sm leading-relaxed text-muted">
                Someone will reply to the address you gave to agree a scope before anything is scanned. Nothing runs
                against your systems until you have signed that scope.
              </p>
              <Link to="/" className="inline-block font-mono text-[13px] text-ink underline underline-offset-4">
                Back to the overview
              </Link>
            </div>
          ) : (
            <form onSubmit={submit} className="space-y-4">
              <p className="text-sm leading-relaxed text-muted">
                Tell us what you would like scanned. We reply to agree a signed scope first: an agent touches only the
                hosts and ports that scope lists.
              </p>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Name" name="name" autoComplete="name" autoFocus />
                <Field label="Work email" name="email" type="email" autoComplete="email" />
              </div>
              <Field label="Organisation" name="organisation" autoComplete="organization" />
              <label className="block space-y-1.5">
                <span className="font-mono text-xs text-muted">What should be scanned</span>
                <textarea
                  name="estate"
                  required
                  maxLength={MAX.estate}
                  rows={5}
                  placeholder="For example: three web servers behind nginx, a payments API on 8443, an internal Postgres."
                  className={`${field} h-auto w-full py-2 leading-relaxed`}
                />
              </label>
              {/* Hidden from people and from assistive technology; a bot that fills every field gives itself away. */}
              <div aria-hidden="true" className="absolute -left-[9999px] size-px overflow-hidden">
                <label>
                  Website
                  <input name="website" tabIndex={-1} autoComplete="off" />
                </label>
              </div>
              <label className="flex gap-2.5 text-sm leading-snug text-ink">
                <input name="authorised" type="checkbox" required className="mt-0.5 size-4 shrink-0 accent-primary" />I
                own these systems, or I am allowed to have them scanned.
              </label>
              <div aria-live="polite">
                {state.error && (
                  <p className="rounded bg-well px-2.5 py-2 text-sm leading-snug text-ink">{state.error}</p>
                )}
              </div>
              <button type="submit" disabled={state.busy} className={`${primaryButton} w-full justify-center`}>
                {state.busy ? 'Sending…' : 'Send request'}
              </button>
              <p className="text-[13px] leading-snug text-faint">
                Only Sentinella admins read requests. A closed request is deleted 90 days after it was closed.
              </p>
            </form>
          )}
        </Node>
      </main>
    </div>
  )
}
