import { CLASS_LABEL } from './estate.js'

const hasHybrid = (version) => {
  const [major, minor] = (version ?? '').split('.').map(Number)
  return major > 3 || (major === 3 && minor >= 5)
}

/**
 * Why a finding was sorted into its class, in words, from the facts the backend's rule used
 * (sentinella_types::remediation::RemediationClass::for_finding). The class itself always comes
 * from the backend; this only explains it.
 */
export function classReason(finding, service) {
  const cls = finding.remediation_class
  if (!cls) return 'Not sorted yet. Sorting runs on stored findings once the risk scorer is in place.'
  if (cls === 'plan') {
    if (!finding.service_id) return 'Nothing listens here for a fix to stand in front of: keys at rest, binaries and firmware are planned by people.'
    if (service?.key_in_hardware) return 'Its private key is held in a hardware security module. A proxy would replace that key with a software one, so people plan this service.'
    if (service?.proto === 'udp') return 'Both fixes speak TLS over TCP, and this service uses UDP.'
    if (service?.link_type === 'appliance') return 'An appliance cannot be changed from outside.'
    return 'No automatic fix applies, so it is planned by people.'
  }
  if (cls === 'interposer') {
    return `It runs on dynamically linked OpenSSL ${service?.tls_library_version ?? '3.5 or newer'}, which has X25519MLKEM768, so the interposer adds hybrid key exchange with one restart and no code change.`
  }
  if (finding.usage !== 'key_exchange') {
    return 'The interposer cannot change a certificate. The proxy offers an ML-DSA certificate to clients that can check one.'
  }
  if (service?.link_type === 'dynamic' && service.tls_library === 'openssl' && !hasHybrid(service.tls_library_version)) {
    return `OpenSSL ${service.tls_library_version ?? 'of an unknown version'} has no X25519MLKEM768 (3.5 does), so a proxy terminates hybrid TLS in front of it.`
  }
  if (service?.link_type === 'static') return 'It is statically linked, so nothing can be loaded into it. A proxy terminates hybrid TLS in front of it.'
  return `A proxy terminates hybrid TLS in front of it (${CLASS_LABEL.proxy}).`
}
