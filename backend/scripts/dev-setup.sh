#!/usr/bin/env bash
# Creates throwaway certificates and a signed scope in backend/.dev for running locally.
# Needs OpenSSL 3.5 or newer for ML-DSA. Building the agent needs clang and libbpf-dev.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
rm -rf .dev
mkdir -p .dev/control-plane .dev/agent

openssl req -x509 -newkey ml-dsa-65 -noenc -days 30 -subj "/CN=Sentinella dev CA" \
  -keyout .dev/ca.key -out .dev/ca.pem

issue() { # <directory> <dns name>
  openssl req -x509 -newkey ml-dsa-65 -noenc -days 30 -subj "/CN=$2" \
    -CA .dev/ca.pem -CAkey .dev/ca.key \
    -addext "subjectAltName=DNS:$2" -addext "basicConstraints=critical,CA:FALSE" \
    -keyout ".dev/$1/key.pem" -out ".dev/$1/cert.pem"
  cp .dev/ca.pem ".dev/$1/"
}
issue control-plane localhost
issue agent agent.dev.test
# Encrypts the console's access and refresh tokens.
head -c 32 /dev/urandom > .dev/control-plane/gateway.key
# Signs the ledger's tree heads, with both Ed25519 and ML-DSA-65.
head -c 64 /dev/urandom > .dev/control-plane/ledger.seed

# What the proxy shows to clients of the testbed: a classical certificate for those of today, and
# an ML-DSA one for those that can verify it.
port=8443
for name in nginx-rsa2048 java-jks go-static mbedtls-iot softhsm; do
  mkdir -p ".dev/agent/proxy/$port"
  for key in "ec -pkeyopt ec_paramgen_curve:P-256" ml-dsa-65; do
    # shellcheck disable=SC2086 # the options are separate words
    openssl req -x509 -newkey $key -noenc -days 30 -subj "/CN=$name.testbed.test" \
      -addext "subjectAltName=DNS:$name.testbed.test" \
      -keyout ".dev/agent/proxy/$port/${key%% *}.key" -out ".dev/agent/proxy/$port/${key%% *}.crt"
  done
  port=$((port + 1))
done

# The services are the ones in docker/testbed.
cat > .dev/manifest.json <<JSON
{
  "version": 1,
  "issued_at": "$(date -u +%FT%TZ)",
  "expires_at": "$(date -u -d '+7 days' +%FT%TZ)",
  "hosts": [
    {
      "host_id": "$(cat /proc/sys/kernel/random/uuid)",
      "fqdn": "agent.dev.test",
      "subnet": null,
      "addresses": ["127.0.0.1"],
      "services": [
        { "port": 8443, "proto": "tcp" },
        { "port": 8444, "proto": "tcp" },
        { "port": 8445, "proto": "tcp" },
        { "port": 8446, "proto": "tcp" },
        { "port": 8447, "proto": "tcp" }
      ],
      "scan_paths": ["/usr/sbin", "/usr/lib/x86_64-linux-gnu"]
    }
  ]
}
JSON
scope() { cargo run -q -p sentinella-control-plane --bin sentinella-scope -- "$@"; }
scope keygen .dev/scope.seed .dev/scope.pub
scope sign .dev/scope.seed .dev/manifest.json .dev/control-plane/scope.signed
cp .dev/scope.pub .dev/control-plane/
cp .dev/scope.pub .dev/agent/

cat <<'MSG'
Ready. Run these from backend/, in two terminals. The first also serves the console API on :3000:
  SENTINELLA_DEV_LOGINS=1 cargo run -p sentinella-control-plane --bin sentinella-control-plane -- \
    .dev/control-plane 127.0.0.1:7443 127.0.0.1:3000 http://localhost:5173
  cargo run -p sentinella-agent -- .dev/agent https://localhost:7443
The agent sees live traffic and puts proxies in front of services only as root:
  cargo build && sudo target/debug/sentinella-agent .dev/agent https://localhost:7443
Then move a service through its lifecycle from the console, or one state at a time with:
  cargo run -p sentinella-control-plane --bin sentinella-remediate -- .dev/control-plane agent.dev.test 8443 stage
MSG
