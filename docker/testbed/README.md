# Testbed

Five deliberately quantum-vulnerable servers for Sentinella to find and fix.
They use test keys and passwords and listen on `127.0.0.1` only. Never expose them.

| Server | Port | What it is | Expected outcome |
|---|---|---|---|
| `nginx-rsa2048` | 8443 | nginx, dynamic OpenSSL 3.5, RSA-2048 | Interposer |
| `java-jks` | 8444 | Java 21, P-384 key in a JKS keystore | Proxy |
| `go-static` | 8445 | Static, stripped Go binary with its key embedded | Proxy |
| `mbedtls-iot` | 8446 | Static mbedTLS "appliance", TLS 1.2 only, one client at a time | Proxy |
| `softhsm` | 8447 | RSA-3072 key that cannot leave its HSM, one client at a time | Plan only |

`traffic` is a client that makes nginx call each of the other four every few seconds, so that there
are live connections to observe.

```bash
docker compose up -d --build --wait   # start
./check.sh                            # confirm all five are up and vulnerable (OpenSSL 3.5+)
docker compose down                   # stop
```

Keys are generated when an image is built, so they differ on every machine and are never in Git.
`docker compose build --no-cache` makes new ones.
