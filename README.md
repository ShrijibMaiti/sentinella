# Sentinella

**Make the crypto you didn't write quantum-safe.**

Sentinella finds the classical cryptography running in software you can't recompile, such as vendor
binaries, statically linked services and appliances. It moves each service to post-quantum TLS one
reversible step at a time. Whatever it can't fix safely becomes a plan item with an owner, never a
pretend fix.

[![CI](https://github.com/ShrijibMaiti/sentinella/actions/workflows/ci.yml/badge.svg)](https://github.com/ShrijibMaiti/sentinella/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/backend-Rust-b7410e)
![React](https://img.shields.io/badge/frontend-React%2019-149eca)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![PQC](https://img.shields.io/badge/PQC-X25519MLKEM768%20%C2%B7%20ML--DSA--65-2eb88a)

> **Status: built and tested, not yet deployed.** Discovery, both remediations, the lifecycle with
> rollback, the signed scope and the CBOM export are built and tested. The operator console reads
> the stored estate, and its commands reach agents and are recorded on a signed ledger. See
> [Status](#status).

---

## Why

A quantum computer that can break RSA and elliptic curves would expose recorded traffic today
("harvest now, decrypt later"). Rewriting your own code to use ML-KEM is the easy part. The hard part
is everything else: the Java service from a vendor, the Go binary with its key compiled in, the IoT
appliance with mbedTLS. Sentinella is for that part.

## How it works

```mermaid
flowchart LR
  subgraph host["Each host"]
    direction TB
    agent["Agent<br/>discovery · remediation"]
    svc["Services<br/>(unchanged)"]
    agent -- "interposer or proxy" --> svc
  end
  cp["Control plane<br/>signed scope · lifecycle"]
  gw["Gateway<br/>REST + SSE"]
  ui["Operator console"]
  cp <-- "gRPC over mTLS<br/>X25519MLKEM768 · ML-DSA-65 only" --> agent
  ui --> gw
  gw -- "live handshakes<br/>(same process)" --> cp
```

1. **Discover.** The agent finds TLS and crypto in three ways. Each finding records which method
   produced it (`how_found`):

   | Method | Finds | Cannot find |
   |---|---|---|
   | `active_probe` | Everything a server in scope *would* accept | Clients, servers that are down, anything but TLS over TCP |
   | `static_scan` | Keys and crypto constants in files under `scan_paths` | Crypto computed by CPU instructions, such as X25519, and packed or encrypted files |
   | `ebpf` | What real connections *do* use, including clients, and which service calls which | TLS not done by a dynamic OpenSSL 3 at either end |

   The full list of blind spots is in [`backend/agent/COVERAGE.md`](backend/agent/COVERAGE.md).

2. **Remediate.** Each service gets one of three answers:

   | Answer | How | When | Cost |
   |---|---|---|---|
   | **Auto-fix** | An interposer library loaded with `LD_PRELOAD` adds `X25519MLKEM768` to the OpenSSL the service already has | Dynamic OpenSSL 3.5+, run by systemd or Docker | One restart, at `hybrid` |
   | **Proxy** | A proxy takes over the service's port inside the host and terminates hybrid TLS in front of it | Anything that speaks TLS over TCP, including static binaries | One local hop |
   | **Plan only** | A plan item with an owner and a reason | Keys in hardware, appliances, anything that can't change from outside | Someone still does the work |

   The answer is chosen per finding, and only for what the fix really does. The interposer changes
   key exchange but not the certificate, so a classical certificate on an interposed service is a
   proxy finding. A service whose key is in an HSM is planned whole: a proxy would replace that key.

   Details are in [`INTERPOSER.md`](backend/agent/INTERPOSER.md) and [`PROXY.md`](backend/agent/PROXY.md).

3. **Move it through its lifecycle, one step at a time:**

   ```
   discovered → staged → hybrid → pqc_preferred → classical_deprecated
   ```

   Each step forward makes real connections, one modern and one classical, before it counts. If a
   step fails, the previous state is restored. You can go back to any earlier state directly until a
   person marks the service `non_downgradable`. From then on, classical handshakes are refused, and
   going back first takes allowing classical clients again, which is a command of its own.

4. **Stay in scope.** Agents act only on hosts and services listed in a **scope manifest** that
   carries valid **Ed25519 and ML-DSA-65** signatures over its exact bytes. The agent checks, in
   this order: signatures, expiry, host, then port and protocol. Addresses are pinned, so a DNS
   change can't widen the scope.

## Status

| Part | State |
|---|---|
| Discovery: active probe, static scan, eBPF, dependency map | ✅ Built and tested |
| Interposer (`LD_PRELOAD`, dynamic OpenSSL 3.5+) | ✅ Built and tested |
| Post-quantum proxy (TLS 1.3, `X25519MLKEM768`, ML-DSA-65 certificates) | ✅ Built and tested |
| Lifecycle, rollback, `non_downgradable`, lost-protection reports | ✅ Built and tested |
| Signed scope manifest (Ed25519 + ML-DSA-65) | ✅ Built and tested |
| Control plane ↔ agent mTLS, post-quantum only | ✅ Built and tested |
| ML-KEM-768 and ML-DSA-65 checked against NIST's FIPS 203/204 vectors | ✅ In CI |
| Landing page | ✅ Built. Its Request a scan form sends to the gateway, and admins read the requests in the console |
| Gateway REST API and live stream | ✅ Runs inside the control plane; the stream carries real handshakes. Other routes read what the control plane stores in Postgres; findings come a page at a time, and coverage counts the hosts in scope seen in the last two hours. Operators sign in with Argon2id passwords, and sessions survive a restart |
| Inventory store (Postgres) and risk scoring | ✅ Built and tested; discoveries are stored, and each finding gets a risk level |
| CBOM (CycloneDX) export | ✅ Built and tested: `/api/cbom/export` and the console's Inventory page give the estate's findings as CycloneDX 1.6, checked against the official schema |
| Signed, append-only ledger with inclusion proofs | ✅ Built and tested: stored in Postgres, which refuses changes and deletions, with a tree head signed by Ed25519 and ML-DSA-65 after each entry. Every command an agent answers is recorded, and the console checks each entry's proof and both signatures itself, against a key it can be built to pin |
| Health monitor (handshake success rate and latency SLO) and OpenTelemetry traces | ✅ `/api/health` checks handshake success and latency against the SLO, with the services in breach for signed-in users. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to export a span per brokered handshake, at INFO level |
| Operator console | ✅ Built: every view reads the real estate. Each stored finding opens a remediation of its service, or a plan item when no agent can fix it, and commands act on those |
| Automatic sorting into auto-fix, proxy or plan | ✅ Built and tested; runs on every stored finding, and agents detect keys held in hardware |
| Migration orchestrator (Temporal workflows that move each service through its lifecycle) | ✅ Built and tested: stage, promote, rollback and the non-downgradable setting each run as a workflow that gives the agent the command, then records its answer in Postgres, on the ledger and on the live stream. One command per remediation at a time, and one cut off by a restart is finished by the next control plane |

## Repository

```
backend/                 Rust workspace
  shared/types/          types shared by every crate (findings, remediations, scope, events)
  shared/proto/          the agent ↔ control plane gRPC API (agent.proto)
  crypto/                post-quantum TLS providers, dual signatures, scope verification
  control_plane/         control plane, plus the sentinella-scope and sentinella-remediate tools
  agent/                 discovery (eBPF, probe, static scan) and remediation (interposer, proxy)
  gateway/               REST + SSE API for the console (axum)
  scripts/dev-setup.sh   throwaway certificates and a signed scope for local runs
docker/testbed/          five deliberately quantum-vulnerable servers to find and fix
frontend/                landing page and operator console (Vite, React 19, Tailwind v4)
```

## Quick start

### Requirements

- Linux with kernel 5.8+ and BTF for eBPF. WSL2 works.
- Rust 1.100.1 (the version CI pins), clang, `libbpf-dev`, `protobuf-compiler`, `nftables`, `iproute2`.
- **OpenSSL 3.5 or newer**, for ML-DSA and `X25519MLKEM768`.
- PostgreSQL 15 or newer, for the control plane's store. The Docker command below works.
- The [Temporal CLI](https://docs.temporal.io/cli), whose dev server carries out commands to agents.
- Docker with Compose, for the testbed.
- Node 26, for the frontend.
- Root, for eBPF and the proxy. Without root the agent warns and uses the other discovery methods.

### 1. Start the testbed

```bash
cd docker/testbed
docker compose up -d --build --wait
./check.sh                       # confirms all five servers are up and vulnerable
```

| Server | Port | Expected answer |
|---|---|---|
| `nginx-rsa2048` (dynamic OpenSSL) | 8443 | Interposer |
| `java-jks` | 8444 | Proxy |
| `go-static` | 8445 | Proxy |
| `mbedtls-iot` | 8446 | Proxy |
| `softhsm` (key can't leave the HSM) | 8447 | Plan only |

The servers listen on `127.0.0.1` only, use test keys, and generate them at build time. Never expose
them.

### 2. Create local certificates and a signed scope

```bash
cd backend
./scripts/dev-setup.sh           # writes backend/.dev (git-ignored)
```

### 3. Run the control plane and an agent

```bash
# once: a local database. The control plane runs its migrations and fills in the scope at startup.
docker run -d --name sentinella-db --restart unless-stopped \
  -e POSTGRES_PASSWORD=sentinella -e POSTGRES_DB=sentinella \
  -p 127.0.0.1:5432:5432 postgres:17

# terminal 1: Temporal, which the control plane gives commands to agents through
temporal server start-dev

# terminal 2: agents connect on :7443, the console API listens on :3000. Settings come from
# backend/.env, which is git-ignored; start from the example.
cp -n .env.example .env
SENTINELLA_DEV_LOGINS=1 cargo run -p sentinella-control-plane --bin sentinella-control-plane -- \
  .dev/control-plane 127.0.0.1:7443 127.0.0.1:3000 http://localhost:5173

# terminal 3: as root, so the agent sees live traffic and can run proxies
cargo build && sudo target/debug/sentinella-agent .dev/agent https://localhost:7443
```

### 4. Move a service through its lifecycle

With the control plane running, from the console or from a terminal:

```bash
cargo run -p sentinella-control-plane --bin sentinella-remediate -- \
  .dev/control-plane agent.dev.test 8443 stage
```

Then `promote` one state at a time, `rollback <state>` to go back, and `refuse-classical` or
`allow-classical` once it serves hybrid. It takes the same path as the console: the control plane's
worker carries the command out, and it is recorded on the ledger with `cli:<you>` as the actor.

### 5. Frontend

```bash
cd frontend
npm ci
npm run dev                      # http://localhost:5173, /api forwarded to the gateway on :3000
```

To pin the ledger's key, set `VITE_LEDGER_KEY_SHA256` to the `ledger_key` in the control plane's
`control plane ready` line, before `npm run dev` or `npm run build`: in the environment, or in
`frontend/.env.local` (see [`frontend/.env.example`](frontend/.env.example)). Without it, the Ledger page shows
the key's fingerprint for you to compare.

The console is at http://localhost:5173/app. With `SENTINELLA_DEV_LOGINS=1` set on the control plane, sign in
as `viewer`, `operator` or `admin`, each with the password `<name>-dev-pw`. Without it, add the people who
may sign in, each a `viewer`, `operator` or `admin`:

```bash
cargo run -p sentinella-control-plane --bin sentinella-operator -- <username> operator
```

### 6. The demo

With all of the above running, this takes one proxied testbed service from classical to hybrid to
refusing classical clients through the console's API, checks each step with `openssl`, and then
checks every ledger entry with the console's own code:

```bash
backend/scripts/demo.sh 8445           # any proxied port; it must be at discovered
backend/scripts/demo.sh 8445 --reset   # allow classical clients again, back to discovered
```

Set `VITE_LEDGER_KEY_SHA256` for it as for the console, and the ledger check trusts no other key.
`frontend/scripts/verify-ledger.mjs` does that check on its own, given an access token.

### 7. Your own hosts

The scope says which hosts and services Sentinella may touch. Start from
[`backend/scope.example.json`](backend/scope.example.json). For each host, set:

- **`host_id`:** a new UUID (`uuidgen`).
- **`fqdn`:** the name on its agent's certificate.
- **`addresses`:** the only ones that may be probed.
- **`services`:** the ports in scope.
- **`scan_paths`:** the directories the static scanner may read.
- **`subnet`** (optional): lets agents on the same network probe a host that has no agent of its own.

Raise `version` with every change, and set `expires_at`: after that time, agents refuse everything.

Sign it on a machine that isn't the control plane, and copy across only the signed file and the
public key:

```bash
scope() { cargo run -q -p sentinella-control-plane --bin sentinella-scope -- "$@"; }
scope keygen scope.seed scope.pub                  # once; keep scope.seed off the control plane
scope sign scope.seed scope.json scope.signed      # refuses duplicate hosts and a past expiry
```

Put `scope.signed` and `scope.pub` in the control plane's directory, and `scope.pub` in each agent's.
A running control plane takes a newer `scope.signed` within 15 seconds and stores its hosts and
services. Agents get the new scope with their next heartbeat. A host dropped from the scope keeps its
findings and is marked out of scope.

## Tests

```bash
cd backend
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p sentinella-agent --test ebpf --no-run   # then: sudo <the path it prints> --ignored

cd ../frontend && npm run lint && npm test && npm run build
```

The orchestrator's test starts a Temporal dev server, downloading the CLI (about 120 MB) on its first
run. CI runs all of it on every pull request, in a privileged Ubuntu 26.04 container with OpenSSL 3.5. The
proxy's tests create network namespaces, and the eBPF test needs root. Workflow actions are pinned by
commit.

## Cost

Measured in WSL2 against the testbed:

| | Without | With |
|---|---|---|
| eBPF: small request on an open connection (nginx) | 0.13 ms | 0.18 ms |
| eBPF: full RSA-2048 handshake and one request (nginx) | 1.7 ms | 1.95 ms |
| Proxy: new connection (classical directly vs hybrid with ML-DSA-65) | 2.1 ms | 2.8 ms |
| Proxy: small request on an open connection | 0.28 ms | 0.43 ms |
| Interposer: handshake | no measurable difference (58,000 handshakes) | |

The eBPF probe only reads memory. It cannot change or block a connection.

## Security model

- **Signed scope.** Nothing is probed or changed unless a scope manifest with both signatures
  allows it. Every manifest expires; after that the agent refuses everything until a new one is signed.
- **Post-quantum control channel.** The agent and the control plane accept only `X25519MLKEM768` key
  exchange and ML-DSA-65 certificates.
- **Downgrades are explicit.** Only a failure caused by the service can trigger an automatic
  rollback, and never on a `non_downgradable` service.
- **Every command is on the record.** Each command an agent answers goes on a signed, append-only
  ledger with the operator who sent it, and the console checks each entry's proof and both
  signatures itself. Build it with `VITE_LEDGER_KEY_SHA256` set to the `ledger_key` the control
  plane logs at startup, and it checks against no other key, so a gateway can't vouch for itself.
- **Lost protection is reported.** Each minute the agent re-checks every service in `staged` or
  later and reports any it can no longer protect. A service that hasn't been reported for three
  minutes also counts as a problem.
- **A service that refuses classical clients fails closed.** If its agent stops, the firewall rules
  stay and refuse every client until the agent is back, rather than let classical clients through.
  The rules live in the kernel, so after the host restarts they are gone until the agent starts:
  run the agent at boot, before the services it protects take traffic.
- **The proxy covers the host's port, and containers next to the service.** With br_netfilter, which
  Docker turns on, a container on the same Docker network as the service's own container goes
  through the proxy too. Containers reach it by address translation, so the host firewall must let
  them reach the proxy's port, and if the agent stops, that lapses after three minutes unless the
  service refuses classical clients. Without br_netfilter, such a container gets the service's own
  TLS. The Estate shows the weakest crypto any current client gets, and a service that refuses
  classical clients is flagged when one still gets through.
- **Public routes are limited.** Each address may try to sign in 20 times in 15 minutes, each
  account 10 times from anywhere, and each address may send 3 scan requests an hour, 100 a day in
  all. Behind a reverse proxy on the same host, the address is the one it appends to
  `X-Forwarded-For`; that header is ignored from anywhere else. Only admins read scan requests, and
  a closed one is deleted 90 days after it was closed.
- **No secrets in Git.** Keys for development and the testbed are generated locally and ignored.

## Documentation

- [What discovery finds and misses](backend/agent/COVERAGE.md)
- [The interposer](backend/agent/INTERPOSER.md)
- [The proxy](backend/agent/PROXY.md)
- [The testbed](docker/testbed/README.md)
- [Frontend](frontend/README.md) · [Product context](frontend/PRODUCT.md) · [Design system](frontend/DESIGN.md)

## License

[Apache License 2.0](LICENSE).
