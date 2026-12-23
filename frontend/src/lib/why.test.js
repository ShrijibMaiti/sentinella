import { expect, test } from 'vitest'
import { classReason } from './why.js'

const service = (over) => ({ link_type: 'dynamic', tls_library: 'openssl', tls_library_version: '3.0.13', proto: 'tcp', ...over })
const finding = (over) => ({ service_id: 's', usage: 'key_exchange', remediation_class: 'proxy', ...over })

test('explains each class from the facts the backend rule used', () => {
  expect(classReason(finding({ remediation_class: null }))).toMatch(/Not sorted yet/)
  expect(classReason(finding({ remediation_class: 'plan' }), service({ key_in_hardware: true }))).toMatch(/hardware security module/)
  expect(classReason(finding({ remediation_class: 'plan', service_id: null }))).toMatch(/keys at rest/)
  expect(classReason(finding({ remediation_class: 'plan' }), service({ proto: 'udp' }))).toMatch(/UDP/)
  expect(classReason(finding({ remediation_class: 'interposer' }), service({ tls_library_version: '3.5.1' }))).toMatch(/OpenSSL 3\.5\.1/)
  expect(classReason(finding(), service())).toMatch(/3\.0\.13 has no X25519MLKEM768/)
  expect(classReason(finding({ usage: 'signature' }), service())).toMatch(/cannot change a certificate/)
  expect(classReason(finding(), service({ link_type: 'static' }))).toMatch(/statically linked/)
})
