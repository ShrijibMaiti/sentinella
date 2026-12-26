#!/usr/bin/env bash
# The showcase against the testbed: one service goes from classical to hybrid to refusing classical
# clients. Each step goes through the console's API, so it lands on the ledger, and is checked on
# the wire with openssl. Then the ledger is checked the way the console checks it.
#
# Needs the control plane on :3000 (with SENTINELLA_DEV_LOGINS=1 for the default account), an agent
# connected, the testbed up, OpenSSL 3.5 or newer, and Node with the frontend's packages installed.
#
#   backend/scripts/demo.sh [port]          a proxied testbed port, 8445 by default
#   backend/scripts/demo.sh [port] --reset  allow classical clients again and roll back to discovered
set -euo pipefail

PORT=${1:-8445}
API=${SENTINELLA_API:-http://127.0.0.1:3000}
ORIGIN=${SENTINELLA_ORIGIN:-http://localhost:5173}
NAME=${SENTINELLA_USER:-operator}
# The public development account unless you name another.
PASSWORD=${SENTINELLA_PASSWORD:-$NAME-dev-pw}
frontend="$(cd "$(dirname "$0")/../../frontend" && pwd)"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

# What a client offering only the group $1 gets from the service.
offer() {
  local out got
  out=$(echo | timeout 10 openssl s_client -connect "127.0.0.1:$PORT" -groups "$1" -brief 2>&1 || true)
  got=$(grep -m1 -oE 'Negotiated TLS1.3 group: .*|Peer Temp Key: [^,]*' <<<"$out" | sed 's/.*: //' || true)
  printf '  a client offering only %-15s gets %s\n' "$1" "${got:-refused}"
}
clients() { offer X25519MLKEM768; offer X25519; }

login=$(python3 -c 'import json, sys; print(json.dumps({"username": sys.argv[1], "password": sys.argv[2]}))' "$NAME" "$PASSWORD")
token=$(curl -fsS -X POST "$API/api/auth/login" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' -d "$login" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')

# call METHOD PATH [JSON]: prints the body; fails on an error status.
call() {
  curl -fsS -X "$1" "$API$2" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' ${3:+-d "$3"}
}

read -r service remediation state < <(python3 - "$API" "$token" "$PORT" <<'PY'
import json, sys, urllib.parse, urllib.request
api, token, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
def get(path):
    request = urllib.request.Request(api + path, headers={"Authorization": f"Bearer {token}"})
    return json.load(urllib.request.urlopen(request))
service = next((s for host in get("/api/estate") for s in host["services"] if s["port"] == port), None)
found, cursor = None, None
while service and not found:
    page = get("/api/remediations" + (f"?cursor={urllib.parse.quote(cursor)}" if cursor else ""))
    found = next((r for r in page["items"] if r["service_id"] == service["id"]), None)
    cursor = page.get("next_cursor")
    if not cursor:
        break
print(service["id"] if service else "-", found["id"] if found else "-", found["state"] if found else "-")
PY
)
if [ "$remediation" = - ]; then
  echo "no migration is open for port $PORT: is the agent connected, and has it reported the service?" >&2
  exit 1
fi

if [ "${2:-}" = --reset ]; then
  call POST "/api/policy/$service/non-downgradable" '{"non_downgradable":false}' >/dev/null
  [ "$state" = discovered ] || call POST "/api/remediations/$remediation/rollback" '{"to":"discovered"}' >/dev/null
  say "Port $PORT is back to discovered, and allows classical clients"
  clients
  exit 0
fi
if [ "$state" != discovered ]; then
  echo "port $PORT is $state; start from discovered with: $0 $PORT --reset" >&2
  exit 1
fi

say "1. Discovered: every client gets classical key exchange"
clients
call POST "/api/remediations/$remediation/stage" >/dev/null
say "2. Staged: the proxy is ready, and clients get what they got before"
clients
call POST "/api/remediations/$remediation/promote" >/dev/null
say "3. Hybrid: hybrid clients get X25519MLKEM768, classical ones still connect"
clients
call POST "/api/remediations/$remediation/promote" >/dev/null
say "4. PQC preferred"
clients
call POST "/api/policy/$service/non-downgradable" '{"non_downgradable":true}' >/dev/null
say "5. Refusing classical clients"
clients

say "6. Rolling back is refused while the service refuses classical clients"
answer=$(mktemp)
status=$(curl -sS -o "$answer" -w '%{http_code}' -X POST "$API/api/remediations/$remediation/rollback" \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d '{"to":"hybrid"}')
printf '  %s: %s\n' "$status" "$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["error"]["message"])' "$answer")"
rm -f "$answer"

say "7. The ledger, checked as the console checks it"
(cd "$frontend" && SENTINELLA_TOKEN="$token" node scripts/verify-ledger.mjs "$API")

say "Undo it with: $0 $PORT --reset"
