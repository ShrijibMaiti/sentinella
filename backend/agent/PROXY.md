# The proxy

Gives a service post-quantum TLS without touching it. The agent takes over the service's port inside
the host, speaks TLS 1.3 with `X25519MLKEM768` to clients, and speaks the service's own classical TLS
to the service. Clients keep the same address and port, and host firewalls still see that port.

## What each state does

| State | Clients | If the agent dies |
|---|---|---|
| `discovered` | Reach the service. No proxy, no rules | nothing changes |
| `staged` | Reach the service. The proxy runs and has tested itself | nothing changes |
| `hybrid` | Reach the proxy. Hybrid for those that prefer it, classical for the others | they reach the service |
| `pqc_preferred` | Hybrid for all that can, classical for the others | they reach the service |
| `classical_deprecated` | Hybrid only, others are refused | **refused until the agent is back** |

With `non_downgradable`, `hybrid` and `pqc_preferred` behave like `classical_deprecated`.

Forward goes one state at a time, and back to any earlier one directly. Each step
forward makes a real connection through to the service before it counts as done. If that fails, the
previous state is restored. Going back works even if the service is down. A step applies to new connections; those already open run on to their end.

## What a host needs

- The agent as root (or with `CAP_NET_ADMIN`), and `nft` from nftables.
- Port 7444 reachable from the control plane.
- Certificates in `<config-dir>/proxy/<port>/`: any number of `<name>.crt` (PEM chain) with
  `<name>.key`. Each client gets the first that fits the name it asked for and that it can verify,
  ML-DSA before classical ones. Clients must trust them, so use the CA they already trust, or give
  the proxy the service's own certificate and key. Renewed files are picked up within a minute.

`<config-dir>/remediations.json` is what the agent puts back after a restart.

## Limits

- The service sees connections from its own host, not the client's address.
- Between booting and the start of the agent, a service in `classical_deprecated` can be reached
  directly. Start the agent before the service.
- The service must speak TLS 1.2 with ECDHE, or TLS 1.3. With older TLS, RSA key transport or
  finite-field DH, staging fails and changes nothing.
- Services that ask for client certificates are refused: a proxy cannot pass those on.
- TLS that starts after some plain text (STARTTLS in SMTP, PostgreSQL and others) is not supported,
  nor is anything over UDP.
- The proxy only accepts the keys the service had when it was staged. Before the service gets a new
  key, put the same certificate in the proxy's directory, or go back to `discovered` and stage again.
- The stretch between proxy and service stays classical. It never leaves the host.

## Cost

Measured with one client against nginx in the testbed, in WSL2, medians:

| | Directly | Through the proxy |
|---|---|---|
| New connection (classical directly, hybrid with ML-DSA-65 through the proxy) | 2.1 ms | 2.8 ms |
| Small request on an open connection | 0.28 ms | 0.43 ms |
