#!/usr/bin/env bash
# THE INFOBLOX SCENARIOS' ESTATE: a WAPI stand-in (standins/infoblox-wapi.py)
# on the loopback holding one view with two zones, and dnsm.yaml naming it.
#
#   infoblox-estate.sh start <dir>   start it; <dir> receives
#                                      state.json   the view's zones and record objects
#                                      api-port     the WAPI's port (127.0.0.1)
#                                      api.log      one line per call (method, object)
#                                      pids         the process
#                                    and writes $AO_HOME/config/dnsm/dnsm.yaml (the
#                                    login by reference: two 0600 files in <dir>/secrets)
#   infoblox-estate.sh stop <dir>    stop exactly that process
#
# A run that fails before its stop step leaves nothing behind: a guard
# stops the process after FAKE_TTL seconds (default 900).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:?start|stop}"; dir="${2:?a directory}"
case "$cmd" in
start)
  mkdir -p "$dir/secrets" "$AO_HOME/config/dnsm"; chmod 700 "$dir/secrets"; dir="$(cd "$dir" && pwd)"
  ( umask 077; echo ao-dnsm > "$dir/secrets/infoblox-user"; echo 'fake-wapi:pa55 w&rd' > "$dir/secrets/infoblox-password" )
  cat > "$dir/state.json" <<'JSON'
{"next": 100, "zones": {
 "ddi.test": {"view": "default", "soa_default_ttl": 3600, "records": {
  "record:ns/ZG5zLm5zJDE:ddi.test/default": {"_ref": "record:ns/ZG5zLm5zJDE:ddi.test/default", "type": "record:ns", "name": "ddi.test", "view": "default", "nameserver": "ns1.ddi.test", "use_ttl": false},
  "record:a/ZG5zLmEkMQ:ns1.ddi.test/default": {"_ref": "record:a/ZG5zLmEkMQ:ns1.ddi.test/default", "type": "record:a", "name": "ns1.ddi.test", "view": "default", "ipv4addr": "192.0.2.53", "ttl": 300, "use_ttl": true}
 }},
 "lab.ddi.test": {"view": "default", "soa_default_ttl": 300, "records": {}}
}}
JSON
  : > "$dir/api.log"
  setsid python3 "$here/standins/infoblox-wapi.py" --state "$dir/state.json" --port-file "$dir/api-port" --user ao-dnsm --password-file "$dir/secrets/infoblox-password" --log "$dir/api.log" > "$dir/api.out" 2>&1 < /dev/null &
  echo $! > "$dir/pids"
  { setsid bash -c "sleep ${FAKE_TTL:-900}; kill $(cat "$dir/pids") 2>/dev/null" > /dev/null 2>&1 < /dev/null & echo $! > "$dir/guard-pid"; }
  for _ in $(seq 100); do [ -s "$dir/api-port" ] && break; sleep 0.1; done
  [ -s "$dir/api-port" ] || { echo "infoblox-estate.sh: the stand-in did not start — $(cat "$dir/api.out")" >&2; exit 1; }
  cat > "$AO_HOME/config/dnsm/dnsm.yaml" <<YAML
providers:
  grid:
    kind: infoblox
    api: 'http://127.0.0.1:$(cat "$dir/api-port")'
    view: default
    username_ref: 'file:$dir/secrets/infoblox-user'
    password_ref: 'file:$dir/secrets/infoblox-password'
zones:
  ddi.test: { provider: grid, production: false }
YAML
  echo "infoblox estate: WAPI stand-in at 127.0.0.1:$(cat "$dir/api-port")"
  ;;
stop)
  [ -s "$dir/pids" ] || exit 0
  for p in $(cat "$dir/pids"); do kill "$p" 2>/dev/null || true; done
  [ -s "$dir/guard-pid" ] && kill -- "-$(cat "$dir/guard-pid")" 2>/dev/null || true
  rm -f "$dir/pids" "$dir/guard-pid"
  ;;
*) echo "infoblox-estate.sh: start <dir> | stop <dir>" >&2; exit 2 ;;
esac
