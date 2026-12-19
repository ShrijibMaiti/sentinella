# What discovery finds, and what it misses

Three methods run side by side, and every finding says which one produced it (`how_found`).

| Method | Finds | Cannot find |
|---|---|---|
| `active_probe` | Everything a server in scope *would* accept, used or not | Clients, servers that are down or not in scope, anything but TLS over TCP (no QUIC) |
| `static_scan` | Keys and crypto constants in files under `scan_paths`, running or not | Crypto computed by CPU instructions instead of tables, such as X25519, and packed or encrypted files |
| `ebpf` | What real connections *do* use, from clients too, and which service calls which | See below |

## The testbed

| Server | `active_probe` | `ebpf`, as a server | `ebpf`, through its client nginx |
|---|---|---|---|
| nginx (dynamic OpenSSL) | yes | yes | is the client |
| Java | yes | no, TLS is written in Java | yes |
| Go, static | yes | no, has its own TLS | yes |
| mbedTLS, static | yes | no, not OpenSSL | yes |
| SoftHSM (dynamic OpenSSL) | yes | yes | yes |

A connection is seen if either end uses a dynamic OpenSSL 3 and runs on a host with an agent.

## Blind spots of `ebpf`

- Needs root and Linux 5.8 or newer with BTF. Without them the agent warns and uses the other two.
- TLS in Java, Go, GnuTLS, NSS, mbedTLS, BoringSSL, or an OpenSSL linked statically. Their
  connections still appear in the dependency graph, only without `group` and `sigalg`.
- OpenSSL 1.1.1 shows the TLS 1.3 group but no signature.
- Resumed sessions sign nothing, so `sigalg` is empty until a full handshake is seen.
- Connections opened before the agent started, until they are opened again.
- The first run of a short-lived program, such as `curl` in a scheduled job, if nothing else uses
  the same OpenSSL. Later runs within two hours are seen.
- A client that starts its handshake with `BIO_write` on an SSL BIO.
- Ports published by anything other than Docker with its default `docker-proxy`. The container's
  own address is reported instead of the host's.
- UDP, so also QUIC and DTLS.
- If events arrive faster than the agent reads them, the surplus is dropped. Connections that
  recur are caught the next time.

## Cost

Measured on nginx in the testbed, in WSL2, as CPU time of the nginx worker:

| | Without | With |
|---|---|---|
| Small request on an open connection | 0.13 ms | 0.18 ms |
| Full handshake (RSA-2048) and one request | 1.7 ms | 1.95 ms |

The probe only reads memory. It cannot change or block a connection.
