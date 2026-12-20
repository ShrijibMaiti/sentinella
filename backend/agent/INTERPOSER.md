# The interposer

Gives a service a post-quantum key exchange from within, without a new version of it. The agent loads
a small library (`src/remediation/interposer/preload.c`) into the service, which then offers
`X25519MLKEM768` with the OpenSSL it already has. Nothing stands between the service and its clients,
so there is no added hop, and client certificates keep working.

## Interposer or proxy

| | Interposer | Proxy |
|---|---|---|
| Service | Dynamic OpenSSL 3.5 or newer, run by systemd or Docker | Anything that speaks TLS over TCP |
| Restart of the service | Once, at `hybrid` | None |
| If the agent dies | Nothing changes | See [PROXY.md](PROXY.md) |
| Post-quantum certificates | No, the service keeps its own | Yes |
| Handshake events for the control plane | None | Every handshake |

Staging refuses what the interposer cannot do and says why. Use the proxy then.

## What each state does

| State | Clients |
|---|---|
| `discovered`, `staged` | Get what the service was configured with |
| `hybrid` | Hybrid for those that prefer it, classical for the others |
| `pqc_preferred` | Hybrid for all that can, classical for the others |
| `classical_deprecated`, or any from `hybrid` on with `non_downgradable` | Hybrid only, others are refused |

The step to `hybrid` **restarts the service** if the library is not in it yet. All later steps, and
going back, apply to the next connection without a restart. Each step forward makes real connections,
a modern and a classical one. If one does not go as the state promises, the previous state is
restored, with another restart if there was a first.

Only the service's own port changes. Other ports of the same program, and the connections it makes as a
client, stay as they are.

## What it leaves on the host

- `/usr/local/lib/sentinella-<unit>/`: the library, and a file with one byte per port that it follows.
  They stay after going back, because the running service still has them open.
- With systemd, `/etc/systemd/system/<unit>.d/sentinella.conf`. With Docker, `/etc/ld.so.preload` in the
  container. Going back removes the first and empties the second, so the next start is without the library.

The agent checks every minute that these are in place, and [reports](PROXY.md#lost-protection) if the
service runs without the library. It never restarts a service unasked: repeat the last command to have
it do so.

## Limits

- Only the key exchange changes. For a post-quantum signature the service needs another certificate,
  or the proxy.
- OpenSSL 3.0 to 3.4 have no `X25519MLKEM768`.
- Groups that were set in `openssl.cnf`, or with OpenSSL's `SSL_CONF` commands, cannot be extended. The
  step to `hybrid` then fails and is undone.
- A program that does not hand its connections to OpenSSL directly, such as Apache or HAProxy, is
  supported only if it listens on a single port.
- A Docker container that is replaced by a new one, as `docker compose up` does after a change, loses
  the library and is classical again, **also with `non_downgradable`**. The agent reports it within a
  minute. Go back to `discovered`, then stage the new container.
- If someone deletes the library, the service starts without it, and classical.
- Not supported: containers with musl (Alpine), read-only containers, Kubernetes, Podman, and services
  that preload something else already.

## Cost

A handshake takes as long as before, within what can be measured (0.7 ms with Python in WSL2, 58,000
handshakes), and the memory of the service does not grow.
