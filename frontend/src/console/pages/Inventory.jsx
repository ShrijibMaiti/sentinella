import { Download, FileSearch, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { api } from '../../api/client.js'
import { CLASS_LABEL, METHOD_LABEL, RISKS, primitiveState, serviceRows } from '../../lib/estate.js'
import { classReason } from '../../lib/why.js'
import { useEstate, useFinding, useFindings } from '../data.js'
import { Chip, Empty, Loaded, Node, PageHead, QueryError, Skeleton, StateChip, field, secondaryButton } from '../ui.jsx'

const PRIMITIVE = {
  rsa: 'RSA',
  dsa: 'DSA',
  dh: 'DH',
  ecdh: 'ECDH',
  ecdsa: 'ECDSA',
  ec: 'EC',
  x25519: 'X25519',
  ed25519: 'Ed25519',
  ml_kem: 'ML-KEM',
  ml_dsa: 'ML-DSA',
  x25519_mlkem768: 'X25519MLKEM768',
}
const USAGE = { key_exchange: 'key exchange', signature: 'signature', unknown: 'unknown use' }
const FILTERS = [
  ['usage', 'Use', USAGE],
  ['risk_level', 'Risk', { ...Object.fromEntries(RISKS.map((r) => [r, r])), none: 'not scored' }],
  ['how_found', 'Found by', METHOD_LABEL],
  ['remediation_class', 'Fix', { ...CLASS_LABEL, none: 'not sorted' }],
]

const algorithm = (f) => `${PRIMITIVE[f.primitive] ?? f.primitive}${f.parameter ? ` ${f.parameter}` : ''}`

/** Downloads the CBOM through the authenticated client, so the token never goes in a URL. */
function ExportBar() {
  const [state, setState] = useState({ busy: false, error: null })
  const download = async () => {
    setState({ busy: true, error: null })
    try {
      const cbom = await api('/api/cbom/export')
      const url = URL.createObjectURL(new Blob([JSON.stringify(cbom, null, 2)], { type: 'application/json' }))
      const link = Object.assign(document.createElement('a'), { href: url, download: `sentinella-cbom-${new Date().toISOString().slice(0, 10)}.json` })
      link.click()
      URL.revokeObjectURL(url)
      setState({ busy: false, error: null })
    } catch (error) {
      setState({ busy: false, error })
    }
  }
  return (
    <>
      <span className="font-mono text-[11px] text-faint">CycloneDX export is provisional</span>
      <button type="button" onClick={download} disabled={state.busy} className={secondaryButton}>
        <Download aria-hidden="true" className="size-3.5" />
        {state.busy ? 'Preparing…' : 'Download CBOM'}
      </button>
      {state.error && <QueryError error={state.error} className="w-full" />}
    </>
  )
}

/** One finding, opened from the top of the page so the table stays in view below it. */
function FindingDrawer({ id, services, onClose }) {
  const dialog = useRef(null)
  const detail = useFinding(id)
  useEffect(() => {
    if (id && !dialog.current.open) dialog.current.showModal()
    if (!id && dialog.current.open) dialog.current.close()
  }, [id])
  const f = detail.data
  const service = f && services.find((s) => s.id === f.service_id)
  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      onClick={(e) => e.target === dialog.current && dialog.current.close()}
      aria-labelledby="finding-title"
      className="fixed inset-x-0 top-0 m-0 max-h-[85dvh] w-full max-w-none overflow-y-auto border-0 border-b border-line bg-panel p-0 text-ink backdrop:bg-ground/70 motion-safe:open:animate-[drawer-in_220ms_cubic-bezier(0.16,1,0.3,1)]"
    >
      <div className="flex h-12 items-center gap-3 border-b border-line px-4 md:px-6">
        <FileSearch aria-hidden="true" className="size-4 text-muted" />
        <h2 id="finding-title" className="truncate font-mono text-sm text-ink">
          {f ? `${algorithm(f)} · ${f.location}` : 'Finding'}
        </h2>
        <button type="button" onClick={() => dialog.current.close()} className="ml-auto rounded p-1.5 text-muted transition-colors hover:bg-well hover:text-ink">
          <X aria-hidden="true" className="size-4" />
          <span className="sr-only">Close</span>
        </button>
      </div>
      <div className="p-4 md:p-6">
        {detail.isPending ? (
          <Skeleton rows={4} />
        ) : detail.isError ? (
          <QueryError error={detail.error} onRetry={() => detail.refetch()} />
        ) : (
          <div className="grid gap-6 lg:grid-cols-3">
            <dl className="space-y-1.5 font-mono text-xs">
              {[
                ['Algorithm', algorithm(f), primitiveState(f.primitive)],
                ['Used for', USAGE[f.usage]],
                ['Where', f.location],
                ['Service', service ? `${service.name} · ${service.tls_library ?? 'unknown'} ${service.tls_library_version ?? ''}` : 'none, not a listening service'],
                ['Found by', METHOD_LABEL[f.how_found]],
              ].map(([term, value, state]) => (
                <div key={term} className="flex items-center gap-3 rounded bg-well px-2.5 py-2">
                  <dt className="w-20 shrink-0 text-faint">{term}</dt>
                  <dd className="min-w-0 break-words text-ink">{value}</dd>
                  {state && <StateChip state={state} className="ml-auto" />}
                </div>
              ))}
            </dl>
            <section className="space-y-2">
              <h3 className="font-mono text-xs text-muted">
                Risk <span className="ml-1 text-ink">{f.risk_level ?? 'not scored'}</span>
              </h3>
              <p className="max-w-[40rem] text-sm leading-relaxed text-muted first-letter:uppercase">
                {f.risk_rationale ?? 'The risk scorer has not reached this finding yet.'}
              </p>
            </section>
            <section className="space-y-2">
              <h3 className="font-mono text-xs text-muted">
                Fix <span className="ml-1 text-ink">{f.remediation_class ? CLASS_LABEL[f.remediation_class] : 'not sorted'}</span>
              </h3>
              <p className="max-w-[40rem] text-sm leading-relaxed text-muted">{classReason(f, service)}</p>
            </section>
          </div>
        )}
      </div>
    </dialog>
  )
}

function CbomBrowser({ findings, total, services, onOpen }) {
  const [params, setParams] = useSearchParams()
  const text = params.get('q') ?? ''
  const set = (key, value) =>
    setParams(
      (p) => {
        if (value) p.set(key, value)
        else p.delete(key)
        return p
      },
      { replace: true },
    )
  const shown = findings.filter(
    (f) =>
      FILTERS.every(([key]) => !params.get(key) || (f[key] ?? 'none') === params.get(key)) &&
      (!text || `${algorithm(f)} ${f.location}`.toLowerCase().includes(text.toLowerCase())),
  )
  const filtered = FILTERS.some(([key]) => params.get(key)) || text

  return (
    <div className="space-y-3">
      <div role="search" className="flex flex-wrap items-end gap-2">
        <label className="space-y-1">
          <span className="block font-mono text-[11px] text-faint">Search</span>
          <input type="search" value={text} onChange={(e) => set('q', e.target.value)} placeholder="Algorithm or host" className={`${field} w-56`} />
        </label>
        {FILTERS.map(([key, label, options]) => (
          <label key={key} className="space-y-1">
            <span className="block font-mono text-[11px] text-faint">{label}</span>
            <select value={params.get(key) ?? ''} onChange={(e) => set(key, e.target.value)} className={field}>
              <option value="">Any</option>
              {Object.entries(options).map(([value, name]) => (
                <option key={value} value={value}>
                  {name}
                </option>
              ))}
            </select>
          </label>
        ))}
        {filtered && (
          <button type="button" onClick={() => setParams({}, { replace: true })} className={`${secondaryButton} ml-auto`}>
            Clear filters
          </button>
        )}
      </div>
      <p aria-live="polite" className="font-mono text-[11px] text-faint">
        {shown.length} of {total} findings
      </p>
      {shown.length ? (
        <div className="scroll-table">
          <table className="w-full font-mono text-xs whitespace-nowrap">
            <caption className="sr-only">Cryptography found in the estate. Open a row for its risk and fix.</caption>
            <thead className="text-left text-[11px] text-faint">
              <tr className="border-b border-line">
                {['Algorithm', 'Use', 'Where', 'Found by', 'Risk', 'Fix'].map((h) => (
                  <th key={h} scope="col" className="px-3 py-2 font-normal">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {shown.map((f) => (
                <tr key={f.id} className="border-b border-line last:border-0 hover:bg-well/40">
                  <th scope="row" className="px-3 py-2 text-left font-normal">
                    <button type="button" onClick={() => onOpen(f.id)} className="flex items-center gap-2 text-ink underline-offset-4 hover:underline">
                      {algorithm(f)}
                      <StateChip state={primitiveState(f.primitive)} />
                    </button>
                  </th>
                  <td className="px-3 py-2 text-muted">{USAGE[f.usage]}</td>
                  <td className="px-3 py-2 text-ink">
                    {f.location}
                    {!services.some((s) => s.id === f.service_id) && f.service_id && <span className="block text-[11px] text-faint">service not in estate</span>}
                  </td>
                  <td className="px-3 py-2">
                    <Chip>{METHOD_LABEL[f.how_found]}</Chip>
                  </td>
                  <td className={`px-3 py-2 ${f.risk_level ? 'text-ink' : 'text-faint'}`}>{f.risk_level ?? 'not scored'}</td>
                  <td className="px-3 py-2">{f.remediation_class ? <Chip>{CLASS_LABEL[f.remediation_class]}</Chip> : <span className="text-faint">not sorted</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : findings.length ? (
        <Empty title="No finding matches these filters">Clear a filter or the search to see more.</Empty>
      ) : (
        <Empty title="No cryptography found yet">Findings arrive as agents, probes and the static scanner report what they see.</Empty>
      )}
    </div>
  )
}

export default function Inventory() {
  const findings = useFindings()
  const estate = useEstate()
  const services = serviceRows(estate.data)
  const [open, setOpen] = useState(null)
  return (
    <>
      <PageHead title="Inventory">
        <ExportBar />
      </PageHead>
      <div className="p-4 md:p-6">
        <Node icon={FileSearch} title="Cryptographic bill of materials" bodyClassName="p-3">
          <Loaded query={findings} rows={6}>
            {() => (
              <>
                <CbomBrowser findings={findings.all} total={findings.total} services={services} onOpen={setOpen} />
                {findings.hasNextPage && (
                  <button type="button" onClick={() => findings.fetchNextPage()} disabled={findings.isFetchingNextPage} className={`${secondaryButton} mt-3`}>
                    {findings.isFetchingNextPage ? 'Loading…' : 'Load more findings'}
                  </button>
                )}
              </>
            )}
          </Loaded>
        </Node>
      </div>
      <FindingDrawer id={open} services={services} onClose={() => setOpen(null)} />
    </>
  )
}
