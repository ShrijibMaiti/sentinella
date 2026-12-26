import { describe, expect, test } from 'vitest'
import fixture from './ledger.fixture.json'
import { keyFingerprint, verifyEntry, verifyInclusion, verifyTreeHead } from './verifyInclusion.js'

// Written by the control plane's own LedgerService, with the test seed its tests use.
const { entries, proofs, public_key: key } = fixture

/** Flips one bit of a hex string. */
const flip = (hex, at = 0) => hex.slice(0, at) + (parseInt(hex[at], 16) ^ 1).toString(16) + hex.slice(at + 1)

describe('a ledger entry, checked in the browser', () => {
  test('every entry the control plane wrote verifies, and reads as what was signed', async () => {
    for (const [i, entry] of entries.entries()) {
      const { verified, event } = await verifyEntry(entry, proofs[i], key)
      expect(verified, `entry ${i}`).toBe(true)
      expect(event).toEqual(entry.event)
    }
  })

  test('a changed leaf, path or root is not included', async () => {
    const proof = proofs[1]
    expect(await verifyInclusion({ ...proof, leaf: flip(proof.leaf, 10) })).toBe(false)
    expect(await verifyInclusion({ ...proof, audit_path: [flip(proof.audit_path[0]), proof.audit_path[1]] })).toBe(false)
    expect(await verifyInclusion({ ...proof, audit_path: proof.audit_path.slice(1) })).toBe(false)
    expect(await verifyInclusion({ ...proof, leaf_index: 2 })).toBe(false)
    expect(await verifyInclusion({ ...proof, tree_head: { ...proof.tree_head, root_hash: flip(proof.tree_head.root_hash) } })).toBe(false)
  })

  test('both signatures must hold', async () => {
    const head = proofs[0].tree_head
    expect(await verifyTreeHead(head, key)).toBe(true)
    const signature = (part) => ({ ...head, signature: { ...head.signature, [part]: flip(head.signature[part], 4) } })
    expect(await verifyTreeHead(signature('ed25519'), key)).toBe(false)
    expect(await verifyTreeHead(signature('ml_dsa_65'), key)).toBe(false)
    expect(await verifyTreeHead({ ...head, timestamp_nanos: head.timestamp_nanos + 1 }, key)).toBe(false)
    expect(await verifyTreeHead({ ...head, tree_size: head.tree_size + 1 }, key)).toBe(false)
  })

  test('an entry shown with another entry’s proof, or nonsense, does not verify', async () => {
    expect((await verifyEntry(entries[0], proofs[1], key)).verified).toBe(false)
    expect((await verifyEntry({ ...entries[0], leaf: 'zz' }, proofs[0], key)).verified).toBe(false)
    expect((await verifyEntry(entries[0], { ...proofs[0], audit_path: null }, key)).verified).toBe(false)
  })

  test('the key fingerprint is SHA-256 over both halves, as the control plane logs it', async () => {
    // Python's hashlib over the fixture's key, Ed25519 half first.
    expect(await keyFingerprint(key)).toBe('7213a65149ebf0b48c7ded9d06e7469ea21a21fc166f5a222375e3d278c28d84')
  })
})
