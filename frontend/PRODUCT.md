# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Three audiences, all served by the public site:

- **Hackathon judges** who need to understand the idea and that it works within seconds.
- **Security and platform engineers** who would run Sentinella on servers they are responsible for.
- **Security leaders** (CISOs, heads of security) deciding whether their organisation should adopt it.

The operator console (`/app`) is used by engineers running a migration: inspecting the estate, reading the cryptographic bill of materials, staging, promoting and rolling back migrations, and checking the ledger.

## Product Purpose

Sentinella finds the classical public-key cryptography running across an estate, including crypto in software the operator did not write and cannot recompile, and migrates it to post-quantum cryptography (hybrid X25519MLKEM768 key exchange, ML-DSA signatures) without code changes where that is possible. Success is an estate where every service is either migrated, protected, or carries an owned plan, with a tamper-evident record of who changed what.

## Positioning

It migrates crypto you didn't write. Discovery combines three methods (eBPF uprobes on libssl, active TLS probing, static scanning) so one method's blind spot is covered by another, and maps which services talk to which from what eBPF observes. Remediation is honest about its limits: services fall into three classes, auto-fix (an LD_PRELOAD interposer for dynamically linked OpenSSL), proxy (a PQC-terminating proxy in front of the service), and plan-only (everything that cannot be fixed safely gets an owned plan item, never a pretend fix).

## Operating Context

- Agents run as a single static binary on each authorised host and act only inside a signed scope manifest (Ed25519 + ML-DSA-65 dual signature).
- Each service moves through `discovered → staged → hybrid → pqc_preferred → classical_deprecated`, and can be rolled back. A service can be marked non-downgradable, after which classical handshakes are refused.
- Control plane and agents talk over mTLS restricted to post-quantum key exchange.
- Every migration step is written to a signed transparency ledger with inclusion proofs.

## Capabilities and Constraints

- Built: discovery (eBPF, active probe, static scan, dependency map), proxy and interposer remediation, the lifecycle with rollback, live handshake telemetry to the control plane, signed scope manifest.
- In progress: the API gateway (auth, live stream), the inventory/CBOM data layer and orchestrator, the ledger and its proofs.
- The interposer reaches only dynamically linked OpenSSL processes; statically linked binaries go to proxy or plan-only.
- "Request a scan": links to the GitHub repository for now. Open decision: a backend-backed request flow once the backend is running.

## Brand Commitments

Visual references the user made binding (2026-12-21): FlowForge (https://v0-flowf.vercel.app/) for look, feel, typography, colours and the tool, dark; Stratum (https://impeccable.style/gallery/view/12383c9fd1f15e94/) for the overall page layout. The operator console follows the FlowForge tool style.

## Evidence on Hand

- Public source repository: https://github.com/ShrijibMaiti/sentinella (show now).
- To add later, once the user confirms they are ready: the testbed demo (handshakes upgraded classical → hybrid and rolled back without service code changes) and the ML-KEM-768 / ML-DSA-65 NIST known-answer test results.
- No customers, deployments, testimonials, benchmarks or performance numbers exist. Never invent them.

## Product Principles

1. Honest about limits: the plan-only class is part of the product's story, not a footnote.
2. Authorised only: nothing acts outside the signed scope manifest, and the UI never implies otherwise.
3. Backend-confirmed truth: the interface never shows a migration as done before the backend confirms it.
4. Reversible by default: every migration step can be rolled back until a human makes it non-downgradable.

## Accessibility & Inclusion

WCAG 2.2 AA. Risk levels, lifecycle states and chart series always carry text, never colour alone.
