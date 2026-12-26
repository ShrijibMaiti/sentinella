// Checks a ledger entry in the browser, trusting nothing the gateway says beyond the bytes:
// the leaf is in the tree whose root the tree head names (backend/control_plane/src/ledger/
// proof.rs, RFC 6962), and both signatures on that tree head hold (signed_head.rs).
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

const DOMAIN = new TextEncoder().encode('SENTINELLA_LEDGER_TREE_HEAD')
const VERSION = 1

export function fromHex(text) {
  if (typeof text !== 'string' || text.length % 2 || /[^0-9a-f]/i.test(text)) throw new Error('not hex')
  return Uint8Array.from(text.match(/../g) ?? [], (byte) => parseInt(byte, 16))
}

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  parts.reduce((at, p) => (out.set(p, at), at + p.length), 0)
  return out
}

const sha256 = async (...parts) => new Uint8Array(await crypto.subtle.digest('SHA-256', concat(...parts)))
const leafHash = (data) => sha256(Uint8Array.of(0), data)

/** SHA-256 of both halves of the ledger key, as hex: what the control plane logs as `ledger_key`. */
export async function keyFingerprint(publicKey) {
  const digest = await sha256(fromHex(publicKey.ed25519), fromHex(publicKey.ml_dsa_65))
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('')
}
const nodeHash = (left, right) => sha256(Uint8Array.of(1), left, right)
const equal = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i])

function largestPowerOfTwoBelow(n) {
  let k = 1
  while (k * 2 < n) k *= 2
  return k
}

/** The root that `path` leads to from `leaf`, or null if the path has the wrong length. */
async function recomputeRoot(leaf, index, size, path) {
  async function go(size, index) {
    if (size === 1) return [leaf, 0]
    const split = largestPowerOfTwoBelow(size)
    const [hash, used] = index < split ? await go(split, index) : await go(size - split, index - split)
    if (used >= path.length) return null
    const sibling = path[used]
    return [index < split ? await nodeHash(hash, sibling) : await nodeHash(sibling, hash), used + 1]
  }
  const result = await go(size, index)
  return result && result[1] === path.length ? result[0] : null
}

/** True if `proof.leaf` is entry `proof.leaf_index` of the tree its tree head commits to. */
export async function verifyInclusion(proof) {
  const { leaf_index: index, tree_size: size } = proof
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) return false
  if (proof.tree_head.tree_size !== size) return false
  const root = await recomputeRoot(await leafHash(fromHex(proof.leaf)), index, size, proof.audit_path.map(fromHex))
  return root !== null && equal(root, fromHex(proof.tree_head.root_hash))
}

/** The exact bytes both keys signed. */
export function treeHeadMessage(head) {
  const fields = new DataView(new ArrayBuffer(8 + 8 + 4))
  fields.setBigUint64(0, BigInt(head.tree_size))
  fields.setBigInt64(8, BigInt(head.timestamp_unix))
  fields.setUint32(16, head.timestamp_nanos)
  const bytes = new Uint8Array(fields.buffer)
  return concat(DOMAIN, Uint8Array.of(VERSION), bytes.subarray(0, 8), fromHex(head.root_hash), bytes.subarray(8))
}

/** True only if both the Ed25519 and the ML-DSA-65 signature hold. */
export async function verifyTreeHead(head, publicKey) {
  const message = treeHeadMessage(head)
  const ed25519 = await crypto.subtle.importKey('raw', fromHex(publicKey.ed25519), { name: 'Ed25519' }, false, ['verify'])
  const classical = await crypto.subtle.verify('Ed25519', ed25519, fromHex(head.signature.ed25519), message)
  return classical && ml_dsa65.verify(fromHex(head.signature.ml_dsa_65), message, fromHex(publicKey.ml_dsa_65))
}

/**
 * Checks an entry with its proof and the ledger's key. `event` is decoded from the leaf itself,
 * so what the console shows is what was signed. Any failure, malformed input included, is false.
 */
export async function verifyEntry(entry, proof, publicKey) {
  try {
    const verified =
      proof.leaf === entry.leaf && proof.leaf_index === entry.index && (await verifyInclusion(proof)) && (await verifyTreeHead(proof.tree_head, publicKey))
    return { verified, event: verified ? JSON.parse(new TextDecoder().decode(fromHex(entry.leaf))) : null }
  } catch {
    return { verified: false, event: null }
  }
}
