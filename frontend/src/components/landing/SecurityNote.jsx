import { Check, FileJson, Info, KeyRound, Lock, MapPin, Minus, Timer, X } from 'lucide-react'
import { useState } from 'react'
import { checkScope, MANIFEST, STEPS } from '../../lib/scopeCheck.js'
import { SectionHead } from './ui.jsx'

const CONTROLS = [
  {
    name: 'request',
    legend: 'Request',
    options: [
      { label: 'payments-api :443', value: { host_id: MANIFEST.hosts[0].host_id, port: 443, proto: 'tcp' } },
      { label: 'payments-api :22', value: { host_id: MANIFEST.hosts[0].host_id, port: 22, proto: 'tcp' } },
      // A host no manifest lists.
      { label: 'billing :443', value: { host_id: 'c3a85f20-7e1d-5b49-8f62-1d9e0a4b7c53', port: 443, proto: 'tcp' } },
    ],
  },
  {
    name: 'when',
    legend: 'When',
    options: [
      { label: '21 Dec 2026', value: { now: new Date('2026-12-21T12:00:00Z') } },
      { label: '1 Feb 2027', value: { now: new Date('2027-02-01T12:00:00Z') } },
    ],
  },
  {
    name: 'manifest',
    legend: 'Manifest bytes',
    options: [
      { label: 'as signed', value: { tampered: false } },
      { label: 'one byte changed', value: { tampered: true } },
    ],
  },
]

const POINTS = [
  [
    MapPin,
    'Pinned addresses',
    'Each host lists the only addresses that may be probed, so a DNS change cannot widen scope.',
  ],
  [
    KeyRound,
    'Post-quantum mTLS',
    'Agents and the control plane accept only X25519MLKEM768 key exchange and ML-DSA-65 certificates.',
  ],
  [
    Timer,
    'Expires by design',
    'Every manifest has an end date. After it, the agent refuses everything until a new one is signed.',
  ],
]

/** The manifest as code lines, each tagged with what a check would point at. */
function manifestLines(tampered) {
  const m = MANIFEST
  const lines = [
    ['{'],
    [`  "version": ${tampered ? m.version + 1 : m.version},`, 'signatures'],
    [`  "issued_at": "${m.issued_at}",`],
    [`  "expires_at": "${m.expires_at}",`, 'expiry'],
    ['  "hosts": [', 'host'],
  ]
  m.hosts.forEach((h, i) => {
    lines.push(['    {'], [`      "host_id": "${h.host_id}",`, `host:${h.host_id}`], [`      "fqdn": "${h.fqdn}",`])
    lines.push([`      "subnet": ${JSON.stringify(h.subnet)},`])
    lines.push([`      "addresses": [${h.addresses.map((a) => `"${a}"`).join(', ')}],`])
    const services = h.services.map((s) => `{ "port": ${s.port}, "proto": "${s.proto}" }`).join(', ')
    lines.push([`      "services": [${services}],`, `service:${h.host_id}`])
    lines.push([`      "scan_paths": []`], [`    }${i < m.hosts.length - 1 ? ',' : ''}`])
  })
  lines.push(['  ]'], ['}'])
  return lines
}

function Segmented({ control, value, onChange }) {
  return (
    <fieldset>
      <legend className="font-mono text-xs text-faint">{control.legend}</legend>
      <div className="mt-2 flex flex-wrap gap-2">
        {control.options.map((o, i) => (
          <label
            key={o.label}
            className="cursor-pointer rounded-md border border-line bg-panel px-3 py-2 font-mono text-xs text-muted transition-colors hover:text-ink has-checked:border-edge has-checked:bg-well has-checked:text-ink has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-primary"
          >
            <input
              type="radio"
              name={control.name}
              className="sr-only"
              checked={value === i}
              onChange={() => onChange(i)}
            />
            {o.label}
          </label>
        ))}
      </div>
    </fieldset>
  )
}

export default function SecurityNote() {
  const [picked, setPicked] = useState({ request: 0, when: 0, manifest: 0 })
  const input = Object.assign({}, ...CONTROLS.map((c) => c.options[picked[c.name]].value))
  const result = checkScope(MANIFEST, input)
  const at = result.failed ? STEPS.indexOf(result.failed) : STEPS.length
  // The manifest line each outcome points at; a service check points at the host's services.
  const mark = !result.failed || result.failed === 'service' ? `service:${input.host_id}` : result.failed

  return (
    <section id="security" className="border-t border-line px-6 py-24 md:px-10">
      <SectionHead title="It only touches what you have signed off.">
        Agents act only on what a scope manifest allows, and only if it carries valid Ed25519 and ML-DSA-65 signatures.
        Change the request below and see what an agent would do.
      </SectionHead>

      <div className="mt-14 overflow-hidden rounded-lg border border-line bg-panel">
        <div className="flex items-center gap-2 border-b border-line px-5 py-3 font-mono text-xs">
          <FileJson aria-hidden="true" className="size-3.5 text-muted" />
          <span className="text-ink">scope.json</span>
          <span className="ml-auto text-faint">Interactive · sample manifest</span>
        </div>

        <div className="grid lg:grid-cols-2">
          <pre className="overflow-x-auto border-line py-4 font-mono text-[12.5px] leading-6 lg:border-r">
            <code>
              {manifestLines(input.tampered).map(([text, tag], i) => (
                <span
                  key={i}
                  className={`flex pr-5 ${tag === mark ? (result.failed ? 'bg-refused/10' : 'bg-well') : ''}`}
                >
                  <span aria-hidden="true" className="w-12 shrink-0 pr-4 text-right text-faint select-none">
                    {i + 1}
                  </span>
                  <span className={tag === mark ? 'text-ink' : 'text-muted'}>{text}</span>
                </span>
              ))}
            </code>
          </pre>

          <div className="space-y-6 border-t border-line p-5 lg:border-t-0 lg:p-6">
            <div className="font-mono text-sm text-ink">Would the agent act?</div>
            {CONTROLS.map((c) => (
              <Segmented
                key={c.name}
                control={c}
                value={picked[c.name]}
                onChange={(i) => setPicked((p) => ({ ...p, [c.name]: i }))}
              />
            ))}

            <div className="rounded-md border border-line bg-ground p-4" aria-live="polite">
              <ol className="grid grid-cols-2 gap-2 font-mono text-xs sm:grid-cols-4">
                {STEPS.map((s, i) => (
                  <li
                    key={s}
                    className={`flex items-center gap-1.5 ${
                      i < at ? 'text-ink' : i === at ? 'text-refused' : 'text-faint'
                    }`}
                  >
                    {i < at ? (
                      <Check aria-hidden="true" className="size-3.5" />
                    ) : i === at ? (
                      <X aria-hidden="true" className="size-3.5" />
                    ) : (
                      <Minus aria-hidden="true" className="size-3.5" />
                    )}
                    {s}
                    <span className="sr-only">{i < at ? ' passed' : i === at ? ' refused' : ' not reached'}</span>
                  </li>
                ))}
              </ol>
              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-4 font-mono text-sm">
                <span
                  className={`rounded px-1.5 py-0.5 text-xs ${
                    result.failed ? 'bg-refused/10 text-refused' : 'bg-primary text-primary-ink'
                  }`}
                >
                  {result.failed ? 'refused' : 'authorised'}
                </span>
                <span className={result.failed ? 'text-ink' : 'whitespace-nowrap text-ink'}>{result.message}</span>
              </div>
            </div>
          </div>
        </div>

        <div className="flex items-start gap-2 border-t border-line px-5 py-3 font-mono text-xs text-faint">
          <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
          Checked in the agent's order: both signatures, expiry, host, then port and protocol.
        </div>
      </div>

      <div className="mt-4 flex flex-col justify-between gap-2 text-[13px] text-faint sm:flex-row">
        <p className="max-w-[36rem]">
          Runs in your browser with the agent's rules. Abridged sample: real entries also carry host_id, subnet and
          scan_paths, and hosts are matched by host_id.
        </p>
        <p className="flex shrink-0 items-center gap-1.5">
          <Lock aria-hidden="true" className="size-3.5" />
          Nothing is sent.
        </p>
      </div>

      <ul className="mt-16 grid gap-10 sm:grid-cols-3">
        {POINTS.map(([Icon, title, text]) => (
          <li key={title}>
            <Icon aria-hidden="true" className="size-4 text-muted" />
            <h3 className="mt-4 font-mono text-sm font-medium text-ink">{title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-muted">{text}</p>
          </li>
        ))}
      </ul>
    </section>
  )
}
