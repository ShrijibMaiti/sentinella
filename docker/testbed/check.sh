#!/usr/bin/env bash
# Checks that every testbed server is up and still quantum-vulnerable. Needs OpenSSL 3.5 or newer.
set -uo pipefail

failed=0
fail() { echo "FAIL  $*"; failed=1; }
client() { timeout 10 openssl s_client -connect "127.0.0.1:$1" "${@:2}" </dev/null 2>&1; }

check() { # <name> <port> <tls version> <group> <signature> <key bits>
  local out want
  for _ in {1..15}; do
    out=$(client "$2") && break
    sleep 1
  done
  for want in "New, $3," "Peer Temp Key: $4," "Peer signature type: $5" "Server public key is $6 bit"; do
    grep -qF "$want" <<<"$out" || { fail "$1: expected '$want'"; return; }
  done
  # Java drops the connection instead of sending an alert. A dead server matches neither.
  out=$(client "$2" -tls1_3 -groups X25519MLKEM768)
  grep -qE 'SSL alert number|unexpected eof while reading' <<<"$out" || { fail "$1: did not refuse a post-quantum-only client"; return; }
  echo "ok    $1: $3, $4, $5, $6-bit key"
}

check nginx-rsa2048 8443 TLSv1.3 X25519 rsa_pss_rsae_sha256 2048
check java-jks      8444 TLSv1.3 X25519 ecdsa_secp384r1_sha384 384
check go-static     8445 TLSv1.3 X25519 ecdsa_secp256r1_sha256 256
check mbedtls-iot   8446 TLSv1.2 "ECDH, prime256v1" ecdsa_secp256r1_sha256 256
check softhsm       8447 TLSv1.3 X25519 rsa_pss_rsae_sha256 3072
exit $failed
