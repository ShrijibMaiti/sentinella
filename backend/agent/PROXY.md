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

With `non_downgradable`, `hybrid` and `pqc_preferred` behave like `classical_deprecated`. Once set, it
stays: a command that goes forward without it is refused. Only going back can clear it.

Forward goes one state at a time, and back to any earlier one directly. Each step
forward makes a real connection through to the service before it counts as done. If that fails, the
previous state is restored. Going back works even if the service is down. A step applies to new connections; those already open run on to their end.

## What a host needs

- The agent as root (or with `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`), `nft` from nftables and
  `ip` from iproute2.
- Port 7444 reachable from the control plane.
- Certificates in `<config-dir>/proxy/<port>/`: any number of `<name>.crt` (PEM chain) with
  `<name>.key`. Each client gets the first that fits the name it asked for and that it can verify,
  ML-DSA before classical ones. Clients must trust them, so use the CA they already trust, or give
  the proxy the service's own certificate and key. Renewed files are picked up within a minute.

`<config-dir>/remediations.json` is what the agent puts back after a restart. It also renews its
firewall and routing rules every minute, in case other software removes them.

## What the service sees

The client's own address, so its logs and address rules keep working, but a source port below 32768.
The exception is a client on the same bridge as the service, such as another container: the service
sees the bridge's address then.

## Failed handshakes

Each handshake event says whom a failure is down to: `refused` (policy), `client` or `service`. Anyone
can cause the first two, so only `service` may trigger an automatic rollback, and never of a
non-downgradable service.

## Lost protection

Every minute, and after every command, the agent puts right what it can and tells the control plane
about each service in `staged` or further, whichever way it is migrated. The report says which state
the service is held to, and if clients may not get what that promises, why. Examples are a proxy that
cannot start again after a restart, and a container that was replaced.

An agent that is down, or whose scope has expired, reports nothing. So a service that was not reported
for three minutes counts as a problem as well.

## Limits

- Containers that talk to each other directly, rather than through the host, never pass the proxy.
- If the kernel module `br_netfilter` is active (`sysctl net.bridge.bridge-nf-call-iptables` says 1),
  containers on a bridge of this host that use the host's address do not get the proxy. They reach the
  service, or are refused where classical clients are.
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
