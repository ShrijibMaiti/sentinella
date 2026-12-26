// Checks every ledger entry from a terminal, with the code the console runs in the browser: each
// entry's inclusion proof, and both signatures on the tree head it leads to. With
// VITE_LEDGER_KEY_SHA256 set, as for the console, no other key is trusted.
//
//   SENTINELLA_TOKEN=<access token> node scripts/verify-ledger.mjs [http://127.0.0.1:3000]
import { keyFingerprint, verifyEntry } from '../src/lib/verifyInclusion.js'

const base = process.argv[2] ?? 'http://127.0.0.1:3000'
const token = process.env.SENTINELLA_TOKEN
if (!token) {
  console.error('set SENTINELLA_TOKEN to an access token')
  process.exit(2)
}

const get = async (path) => {
  const response = await fetch(base + path, { headers: { authorization: `Bearer ${token}` } })
  if (!response.ok) throw new Error(`${path}: ${response.status} ${await response.text()}`)
  return response.json()
}

const key = await get('/api/ledger/public-key')
const fingerprint = await keyFingerprint(key)
const pinned = process.env.VITE_LEDGER_KEY_SHA256?.toLowerCase().replace(/[^0-9a-f]/g, '') || null
if (pinned && pinned !== fingerprint) {
  console.error(`the ledger is signed with ${fingerprint}, not the pinned key`)
  process.exit(1)
}
console.log(`signed by ${fingerprint} (${pinned ? 'pinned' : "not pinned: compare it with the control plane's ledger_key"})`)

let cursor = null
let count = 0
let failed = 0
do {
  const page = await get(cursor ? `/api/ledger?cursor=${encodeURIComponent(cursor)}` : '/api/ledger')
  for (const entry of page.items) {
    const { verified } = await verifyEntry(entry, await get(`/api/ledger/${entry.id}/proof`), key)
    const { from, to, non_downgradable, success, actor } = entry.event
    const step = from === to ? to : `${from} -> ${to}`
    const notes = `${non_downgradable ? ', refuses classical' : ''}${success ? '' : ', failed'}`
    console.log(`  #${entry.index} ${step}${notes}, by ${actor}: ${verified ? 'verified' : 'DOES NOT VERIFY'}`)
    count += 1
    if (!verified) failed += 1
  }
  cursor = page.next_cursor
} while (cursor)
console.log(`${count - failed} of ${count} entries verified`)
process.exit(failed ? 1 : 0)
