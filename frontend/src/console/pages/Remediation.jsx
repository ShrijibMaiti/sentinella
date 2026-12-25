import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeftRight, ClipboardList, ShieldAlert, Undo2, Zap } from 'lucide-react'
import { useRef } from 'react'
import { useSearchParams } from 'react-router'
import { api } from '../../api/client.js'
import { CLASS_LABEL, LIFECYCLE, STATE_LABEL, cryptoState, serviceRows } from '../../lib/estate.js'
import { ago } from '../../lib/format.js'
import { classReason } from '../../lib/why.js'
import { canAct, useEstate, useFindings, usePlanItems, usePolicy, useRemediations, useSession } from '../data.js'
import { Empty, InDevelopment, Loaded, Node, PageHead, QueryError, StateChip, Well, primaryButton, secondaryButton } from '../ui.jsx'

const CLASSES = [
  ['interposer', Zap],
  ['proxy', ArrowLeftRight],
  ['plan', ClipboardList],
]

/** Sends one step to the gateway and shows the state it answers with. Nothing changes on screen before that. */
function useStep(remediation) {
  const queryClient = useQueryClient()
  const previous = LIFECYCLE[LIFECYCLE.indexOf(remediation.state) - 1]
  return useMutation({
    mutationFn: (action) =>
      api(`/api/remediations/${remediation.id}/${action}`, { method: 'POST', body: action === 'rollback' ? { to: previous } : undefined }),
    onSuccess: (confirmed) =>
      queryClient.setQueryData(['/api/remediations'], (page) => page && { ...page, items: page.items.map((r) => (r.id === confirmed.id ? confirmed : r)) }),
  })
}

function Lifecycle({ current, pending }) {
  return (
    <ol className="grid grid-cols-5 gap-1.5">
      {LIFECYCLE.map((step, i) => {
        const reached = i <= current
        const waiting = i === pending
        return (
          <li key={step} className="min-w-0 space-y-1.5" aria-current={i === current ? 'step' : undefined}>
            <span
              aria-hidden="true"
              className={`block h-1 rounded-full transition-colors duration-200 ${waiting ? 'bg-edge motion-safe:animate-pulse' : reached ? 'bg-primary' : 'bg-well'}`}
            />
            <span className={`sr-only font-mono text-[11px] sm:not-sr-only sm:block sm:truncate ${i === current ? 'text-ink' : waiting ? 'text-muted' : 'text-faint'}`}>
              {STATE_LABEL[step]}
              {waiting && <span className="block">pending</span>}
            </span>
          </li>
        )
      })}
      {/* Five labels do not fit a phone's width: name where it stands and where it goes next. */}
      <li aria-hidden="true" className="col-span-5 font-mono text-[11px] text-faint sm:hidden">
        <span className="text-ink">{STATE_LABEL[LIFECYCLE[current]]}</span>, step {current + 1} of 5
        {pending != null ? ` · ${STATE_LABEL[LIFECYCLE[pending]]} pending` : LIFECYCLE[current + 1] && ` · next ${STATE_LABEL[LIFECYCLE[current + 1]]}`}
      </li>
    </ol>
  )
}

function MigrationCard({ remediation, name, mayAct }) {
  const step = useStep(remediation)
  const current = LIFECYCLE.indexOf(remediation.state)
  const action = step.isPending ? step.variables : null
  const pending = action === 'stage' ? 1 : action === 'promote' ? current + 1 : action === 'rollback' ? current - 1 : null
  const next = LIFECYCLE[current + 1]
  const previous = LIFECYCLE[current - 1]
  // The gateway refuses to roll back a service that refuses classical clients.
  const strict = usePolicy(remediation.service_id).data?.non_downgradable
  const Icon = CLASSES.find(([c]) => c === remediation.class)[1]

  return (
    <Node icon={Icon} title={name} aside={CLASS_LABEL[remediation.class]} aria-busy={step.isPending} bodyClassName="space-y-3 p-3">
      <Lifecycle current={current} pending={pending} />
      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted">
        <span>Clients get</span>
        <StateChip state={cryptoState(remediation.state)} />
        <span className="ml-auto text-faint">updated {ago(remediation.updated_at)}</span>
      </div>
      {mayAct && !remediation.closed_at && (
        <div className="flex flex-wrap gap-2 border-t border-line pt-3">
          {remediation.state === 'discovered' ? (
            <button type="button" disabled={step.isPending} onClick={() => step.mutate('stage')} className={primaryButton}>
              Stage
            </button>
          ) : (
            next && (
              <button type="button" disabled={step.isPending} onClick={() => step.mutate('promote')} className={primaryButton}>
                Promote to {STATE_LABEL[next]}
              </button>
            )
          )}
          {previous &&
            (strict ? (
              <p className="self-center font-mono text-[11px] text-muted">Refuses classical clients: allow them below to roll back</p>
            ) : (
              <button type="button" disabled={step.isPending} onClick={() => step.mutate('rollback')} className={secondaryButton}>
                <Undo2 aria-hidden="true" className="size-3.5" />
                Roll back to {STATE_LABEL[previous]}
              </button>
            ))}
        </div>
      )}
      <div aria-live="polite" className="empty:hidden">
        {step.isPending && <p className="font-mono text-[11px] text-muted">Waiting for the gateway to confirm…</p>}
        {step.isError && (
          <p className="flex flex-wrap items-center gap-2 text-sm text-ink">
            {step.error.status === 403 && <StateChip state="refused" />}
            {step.error.message}
          </p>
        )}
      </div>
    </Node>
  )
}

/** Refusing classical clients on one service. */
function PolicyToggle({ row, mayAct }) {
  const dialog = useRef(null)
  const queryClient = useQueryClient()
  const current = usePolicy(row.id)
  const set = useMutation({
    mutationFn: (on) => api(`/api/policy/${row.id}/non-downgradable`, { method: 'POST', body: { non_downgradable: on } }),
    onSuccess: (policy) => queryClient.setQueryData([`/api/policy/${row.id}`], policy),
  })
  const policy = current.data
  const ready = LIFECYCLE.indexOf(row.lifecycle) >= LIFECYCLE.indexOf('hybrid')
  const choice = set.isPending ? null : policy?.non_downgradable

  return (
    <Well className="flex-wrap py-2">
      <span className="min-w-[12rem] flex-1 truncate">{row.name}</span>
      <span className="text-faint">
        {set.isPending
          ? 'waiting for the gateway…'
          : current.isPending
            ? 'reading the setting…'
            : current.isError
              ? `setting unknown: ${current.error.message}`
              : policy.set_by
                ? `${policy.non_downgradable ? 'refuses classical' : 'allows classical'} · set by ${policy.set_by} ${ago(policy.set_at)}`
                : ready
                  ? 'allows classical · never changed'
                  : 'refusing classical is offered once it serves hybrid'}
      </span>
      {mayAct && ready && (
          <fieldset className="flex gap-1" disabled={set.isPending}>
            <legend className="sr-only">Classical clients on {row.name}</legend>
            {[
              [false, 'Allow classical'],
              [true, 'Refuse classical'],
            ].map(([on, label]) => (
              <label
                key={label}
                className="cursor-pointer rounded border border-line px-2 py-1 text-muted transition-colors hover:text-ink has-checked:border-primary has-checked:bg-panel has-checked:text-ink has-focus-visible:outline-2 has-focus-visible:outline-primary"
              >
                <input
                  type="radio"
                  name={`policy-${row.id}`}
                  checked={choice === on}
                  onChange={() => (on ? dialog.current.showModal() : set.mutate(false))}
                  className="sr-only"
                />
                {label}
              </label>
            ))}
          </fieldset>
      )}
      {set.isError && <QueryError error={set.error} className="w-full" />}
      <dialog
        ref={dialog}
        aria-labelledby={`policy-title-${row.id}`}
        className="m-auto w-[min(28rem,calc(100%-2rem))] rounded-md border border-line bg-panel p-0 text-ink backdrop:bg-ground/70"
      >
        <form method="dialog">
          <h2 id={`policy-title-${row.id}`} className="flex h-10 items-center gap-2 border-b border-line px-3 font-mono text-xs">
            <ShieldAlert aria-hidden="true" className="size-3.5 text-muted" />
            Refuse classical clients?
          </h2>
          <div className="space-y-3 p-4 font-sans text-sm leading-relaxed text-muted">
            <p>
              <span className="text-ink">{row.name}</span> will refuse every client that offers only classical key exchange, such as X25519,
              P-256 or RSA on its own. Those clients fail to connect, and their attempts show as{' '}
              <StateChip state="refused" /> in live handshakes.
            </p>
            <p>Clients that offer X25519MLKEM768 are not affected. Choosing allow classical undoes this.</p>
          </div>
          <div className="flex justify-end gap-2 border-t border-line p-3">
            <button value="cancel" className={secondaryButton}>
              Keep allowing
            </button>
            <button type="button" onClick={() => {
                dialog.current.close()
                set.mutate(true)
              }} className={primaryButton}>
              Refuse classical clients
            </button>
          </div>
        </form>
      </dialog>
    </Well>
  )
}

function PlanList({ findings, rows }) {
  const plans = usePlanItems()
  return (
    <Loaded query={plans} rows={3}>
      {(items) =>
        items.length ? (
          <ul className="space-y-2">
            {items.map((item) => {
              const finding = findings.find((f) => f.id === item.finding_id)
              const service = finding && rows.find((r) => r.id === finding.service_id)
              return (
                <li key={item.id} className="space-y-2 rounded border border-line p-3">
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs">
                    <span className="text-ink">{finding?.location ?? item.finding_id}</span>
                    <span className="text-muted">{item.status.replace('_', ' ')}</span>
                    <span className={item.owner ? 'text-muted' : 'text-faint'}>{item.owner ?? 'no owner yet'}</span>
                    <span className="ml-auto text-faint">{item.due ? `due ${ago(item.due)}` : 'no due date'}</span>
                  </div>
                  {finding && <p className="max-w-[48rem] text-sm leading-relaxed text-muted">{classReason({ ...finding, remediation_class: 'plan' }, service)}</p>}
                </li>
              )
            })}
          </ul>
        ) : (
          <Empty title="No plan items">Findings that no fix can reach become plan items with an owner and a due date.</Empty>
        )
      }
    </Loaded>
  )
}

export default function Remediation() {
  const session = useSession()
  const mayAct = canAct(session)
  const [params, setParams] = useSearchParams()
  const remediations = useRemediations()
  // Open on the first class with work in it, so a migration is never hidden behind an empty tab.
  const busiest = CLASSES.find(([c]) => (remediations.data ?? []).some((r) => r.class === c && !r.closed_at))?.[0] ?? 'interposer'
  const tab = CLASSES.some(([c]) => c === params.get('class')) ? params.get('class') : busiest
  const estate = useEstate()
  const findings = useFindings({ complete: true })
  const rows = serviceRows(estate.data, findings.all, undefined, remediations.data)
  const name = (id) => rows.find((r) => r.id === id)?.name ?? id
  const items = (remediations.data ?? []).filter((r) => r.class === tab)
  const waiting = rows.filter((r) => r.classes.includes(tab) && !r.remediation)
  const count = (c) => (c === 'plan' ? rows.filter((r) => r.classes.includes('plan')).length : (remediations.data ?? []).filter((r) => r.class === c).length)
  const migrating = rows.filter((r) => r.remediation)

  return (
    <>
      <PageHead title="Remediation">
        {!mayAct && <span className="font-mono text-xs text-muted">Signed in as a viewer: read only</span>}
      </PageHead>
      <div className="space-y-4 p-4 md:p-6">
        <fieldset className="flex flex-wrap gap-1.5">
          <legend className="sr-only">Fix class</legend>
          {CLASSES.map(([c, Icon]) => (
            <label
              key={c}
              className="flex cursor-pointer items-center gap-2 rounded-md border border-line bg-panel px-3 py-2 font-mono text-xs text-muted transition-colors hover:text-ink has-checked:border-edge has-checked:bg-well has-checked:text-ink has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-primary"
            >
              <input type="radio" name="class" checked={tab === c} onChange={() => setParams({ class: c }, { replace: true })} className="sr-only" />
              <Icon aria-hidden="true" className="size-3.5" />
              {CLASS_LABEL[c][0].toUpperCase() + CLASS_LABEL[c].slice(1)}
              <span className="text-faint tabular-nums">{count(c)}</span>
            </label>
          ))}
        </fieldset>

        {tab === 'plan' ? (
          <Node icon={ClipboardList} title="Plan items" aside="carried out by people" bodyClassName="p-3">
            <PlanList findings={findings.all ?? []} rows={rows} />
          </Node>
        ) : (
          <Loaded query={remediations} rows={3}>
            {() => (
              <div className="space-y-4">
                {items.length ? (
                  <div className="grid gap-4 lg:grid-cols-2">
                    {items.map((r) => (
                      <MigrationCard key={r.id} remediation={r} name={name(r.service_id)} mayAct={mayAct} />
                    ))}
                  </div>
                ) : (
                  <Empty title={`No ${CLASS_LABEL[tab]} migrations`}>
                    {tab === 'interposer'
                      ? 'Services on dynamically linked OpenSSL 3.5 or newer land here. Each takes one restart and no code change.'
                      : 'Services the interposer cannot reach land here, fronted by a hybrid TLS proxy.'}
                  </Empty>
                )}
                {waiting.length > 0 && (
                  <section className="space-y-1.5">
                    <h2 className="flex items-center gap-2 font-mono text-xs text-muted">
                      Sorted here, not started <InDevelopment />
                    </h2>
                    {waiting.map((r) => (
                      <Well key={r.id} className="flex-wrap">
                        <span className="min-w-0 break-all">{r.name}</span>
                        <span className="ml-auto text-faint">starting a migration from the console comes with the orchestrator</span>
                      </Well>
                    ))}
                  </section>
                )}
              </div>
            )}
          </Loaded>
        )}

        <Node icon={ShieldAlert} title="Non-downgradable" aside="per service" bodyClassName="space-y-1.5 p-3">
          <p className="max-w-[48rem] pb-1 text-sm leading-relaxed text-muted">
            A non-downgradable service refuses clients that cannot do hybrid key exchange. It is offered once a service serves hybrid, so no
            client is cut off before it could have connected another way.
          </p>
          {migrating.length ? (
            migrating.map((row) => <PolicyToggle key={row.id} row={row} mayAct={mayAct} />)
          ) : (
            <Empty title="No service is migrating yet">Services appear here once a migration has started.</Empty>
          )}
        </Node>
      </div>
    </>
  )
}
