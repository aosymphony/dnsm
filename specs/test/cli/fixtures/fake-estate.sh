#!/usr/bin/env bash
# THE SCENARIOS' FAKE ESTATE: a ClouDNS API stand-in and a name-server
# stand-in answering from the same state, two zones, dnsm.yaml naming them.
#
#   fake-estate.sh start <dir>   start both; <dir> receives
#                                  state.json   the zones (example.net production, lab.example.net not)
#                                  api-port     the API's port (127.0.0.1)
#                                  dns-port     the name server's port (UDP, 127.0.0.1)
#                                  api.log      one line per API call (method, form keys)
#                                  pids         the two processes
#                                and writes $AO_HOME/config/dnsm/dnsm.yaml (the
#                                login by reference: two 0600 files in <dir>/secrets)
#   fake-estate.sh stop <dir>    stop exactly those processes
#
# A run that fails before its stop step leaves nothing behind: a guard
# stops the processes after FAKE_TTL seconds (default 900).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:?start|stop}"; dir="${2:?a directory}"
case "$cmd" in
start)
  mkdir -p "$dir/secrets" "$AO_HOME/config/dnsm"; chmod 700 "$dir/secrets"; dir="$(cd "$dir" && pwd)"
  ( umask 077; echo ao-dnsm-test > "$dir/secrets/cloudns-sub-auth-user"; echo 'fake-pa55 w&rd' > "$dir/secrets/cloudns-auth-password" )
  cat > "$dir/state.json" <<'JSON'
{"next": 2000, "zones": {
 "example.net": {
  "1001": {"id": "1001", "type": "NS", "host": "", "record": "pns31.cloudns.net", "ttl": "3600", "status": 1},
  "1002": {"id": "1002", "type": "NS", "host": "", "record": "pns32.cloudns.net", "ttl": "3600", "status": 1},
  "1003": {"id": "1003", "type": "A", "host": "www", "record": "192.0.2.1", "ttl": "3600", "status": 1},
  "1004": {"id": "1004", "type": "CNAME", "host": "wiki", "record": "ao01.example.net", "ttl": "300", "status": 1},
  "1005": {"id": "1005", "type": "TXT", "host": "", "record": "v=spf1 -all", "ttl": "3600", "status": 1},
  "1006": {"id": "1006", "type": "MX", "host": "", "record": "mx.example.net", "priority": "10", "ttl": "3600", "status": 1},
  "1007": {"id": "1007", "type": "TXT", "host": "_acme-challenge.ao", "record": "an-order-token", "ttl": "60", "status": 1}
 },
 "lab.example.net": {
  "1101": {"id": "1101", "type": "NS", "host": "", "record": "ns1.example.net", "ttl": "3600", "status": 1},
  "1102": {"id": "1102", "type": "A", "host": "old", "record": "192.0.2.50", "ttl": "300", "status": 1}
 }}}
JSON
  : > "$dir/api.log"
  setsid python3 "$here/standins/cloudns-api.py" --state "$dir/state.json" --port-file "$dir/api-port" --user ao-dnsm-test --password-file "$dir/secrets/cloudns-auth-password" --log "$dir/api.log" > "$dir/api.out" 2>&1 < /dev/null &
  echo $! > "$dir/pids"
  setsid python3 "$here/standins/dns-standin.py" --state "$dir/state.json" --port-file "$dir/dns-port" --stale-file "$dir/stale" > "$dir/dns.out" 2>&1 < /dev/null &
  echo $! >> "$dir/pids"
  { setsid bash -c "sleep ${FAKE_TTL:-900}; kill $(paste -sd' ' "$dir/pids") 2>/dev/null" > /dev/null 2>&1 < /dev/null & echo $! > "$dir/guard-pid"; }
  for _ in $(seq 100); do [ -s "$dir/api-port" ] && [ -s "$dir/dns-port" ] && break; sleep 0.1; done
  [ -s "$dir/api-port" ] && [ -s "$dir/dns-port" ] || { echo "fake-estate.sh: the stand-ins did not start — $(cat "$dir/api.out" "$dir/dns.out")" >&2; exit 1; }
  cat > "$AO_HOME/config/dnsm/dnsm.yaml" <<YAML
providers:
  cloudns:
    kind: cloudns
    sub_auth_user_ref: 'file:$dir/secrets/cloudns-sub-auth-user'
    auth_password_ref: 'file:$dir/secrets/cloudns-auth-password'
    api: 'http://127.0.0.1:$(cat "$dir/api-port")'
    min_interval_ms: 50
zones:
  example.net: { provider: cloudns }
  lab.example.net: { provider: cloudns, production: false }
YAML
  echo "fake estate: ClouDNS stand-in at 127.0.0.1:$(cat "$dir/api-port"), name server at 127.0.0.1:$(cat "$dir/dns-port")"
  ;;
stop)
  [ -s "$dir/pids" ] || exit 0
  for p in $(cat "$dir/pids"); do kill "$p" 2>/dev/null || true; done
  [ -s "$dir/guard-pid" ] && kill -- "-$(cat "$dir/guard-pid")" 2>/dev/null || true
  rm -f "$dir/pids" "$dir/guard-pid"
  ;;
*) echo "fake-estate.sh: start <dir> | stop <dir>" >&2; exit 2 ;;
esac
