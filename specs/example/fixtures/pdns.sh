#!/usr/bin/env bash
# A REAL POWERDNS AUTHORITATIVE SERVER FOR ONE RUN: pdns-auth 5.0 in podman,
# the sqlite3 backend, its HTTP API (api=yes) and its name server on two free
# ports of the loopback — the server dnsm's powerdns provider is tested
# against (after bind.sh).
#
#   pdns.sh start <dir> <zone>   start it, the zone created by pdnsutil; <dir> receives
#                                  api-port    the API's port (http, 127.0.0.1)
#                                  dns-port    its name server (UDP and TCP, 127.0.0.1)
#                                  api-key     the API key (mode 0600)
#                                  container   the container's name
#   pdns.sh stop <dir>           stop and remove THAT container
#   pdns.sh available            exit 0 when podman and the image are here
#   pdns.sh log <dir>            what pdns_server logged
#   pdns.sh util <dir> <args…>   pdnsutil in the container
#
# The container shares the host's network namespace and listens on 127.0.0.1
# only (webserver-allow-from 127.0.0.1). The API key is in a 0600 file
# mounted as the server's configuration (not in the container's
# environment). A run that fails before its stop step leaves nothing behind:
# a guard removes the container after PDNS_TTL seconds (default 900).
set -euo pipefail
IMAGE="${PDNS_IMAGE:-docker.io/powerdns/pdns-auth-50}"
cmd="${1:?start|stop|available|log|util}"
# podman keeps its images under the account's own home: a scenario's sandbox
# HOME (an empty case directory) would hide them, so podman runs with the
# account's home from the password database.
podman() { HOME="$(getent passwd "$(id -u)" | cut -d: -f6)" command podman "$@"; }

case "$cmd" in
available)
  command -v podman >/dev/null 2>&1 && podman image exists "$IMAGE"
  ;;
start)
  dir="${2:?a directory}"; zone="${3:?a zone}"
  mkdir -p "$dir/conf"; chmod 700 "$dir/conf"; dir="$(cd "$dir" && pwd)"
  read -r dport aport < <(python3 -c 'import random, socket
found = []
for _ in range(400):
    p = random.randint(20000, 29999)
    try:
        for t in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(socket.AF_INET, t); s.bind(("127.0.0.1", p)); s.close()
        if p not in found: found.append(p)
    except OSError:
        pass
    if len(found) == 2: break
print(*found)')
  [ -n "${aport:-}" ] || { echo "pdns.sh: no free ports" >&2; exit 1; }
  key="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
  ( umask 077; printf '%s\n' "$key" > "$dir/api-key"
    printf '%s\n' "local-address=127.0.0.1:$dport" 'webserver=yes' 'api=yes' "api-key=$key" 'webserver-address=127.0.0.1' "webserver-port=$aport" \
      'webserver-allow-from=127.0.0.1' 'default-ttl=300' 'loglevel=5' 'zone-cache-refresh-interval=0' 'security-poll-suffix=' > "$dir/conf/ao.conf" )
  name="v1190-dnsm-pdns-$$-$RANDOM"
  # root of the container is this user (rootless): it reads the 0600 configuration
  podman run -d --name "$name" --network host --user 0:0 -v "$dir/conf:/etc/powerdns/pdns.d:Z" "$IMAGE" > /dev/null
  echo "$name" > "$dir/container"
  { setsid bash -c "sleep ${PDNS_TTL:-900}; podman rm -f '$name' > /dev/null 2>&1" > /dev/null 2>&1 < /dev/null & echo $! > "$dir/guard-pid"; }
  echo "$dport" > "$dir/dns-port"; echo "$aport" > "$dir/api-port"
  up=""
  for _ in $(seq 100); do
    up="$(python3 -c 'import sys, urllib.request
try:
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%s/api/v1/servers/localhost" % sys.argv[1], headers={"X-API-Key": open(sys.argv[2]).read().strip()}), timeout=0.5); print("up")
except Exception:
    print("")' "$aport" "$dir/api-key")"
    [ "$up" = up ] && break; sleep 0.1
  done
  [ "$up" = up ] || { echo "pdns.sh: the API does not answer — $(podman logs "$name" 2>&1 | tail -3)" >&2; exit 1; }
  podman exec "$name" pdnsutil zone create "$zone" "ns.$zone" > /dev/null 2>&1 || podman exec "$name" pdnsutil create-zone "$zone" "ns.$zone" > /dev/null
  podman exec "$name" pdnsutil rrset add "$zone" "ns.$zone" A 300 127.0.0.1 > /dev/null 2>&1 || podman exec "$name" pdnsutil add-record "$zone" ns A 300 127.0.0.1 > /dev/null
  echo "pdns_server $name: authoritative for $zone at 127.0.0.1:$dport, API at http://127.0.0.1:$aport ($(podman exec "$name" pdns_server --version 2>&1 | grep -o 'PowerDNS Authoritative Server [0-9.]*' | head -1))"
  ;;
log)
  dir="${2:?a directory}"; [ -s "$dir/container" ] && podman logs "$(cat "$dir/container")" 2>&1
  ;;
util)
  dir="${2:?a directory}"; shift 2; podman exec "$(cat "$dir/container")" pdnsutil "$@"
  ;;
stop)
  dir="${2:?a directory}"
  [ -s "$dir/container" ] || exit 0
  name="$(cat "$dir/container")"
  case "$name" in v1190-dnsm-pdns-*) podman rm -f "$name" > /dev/null 2>&1 || true ;; esac
  if [ -s "$dir/guard-pid" ]; then kill -- "-$(cat "$dir/guard-pid")" 2>/dev/null || true; fi
  rm -f "$dir/container" "$dir/guard-pid" "$dir/api-key"
  ;;
*)
  echo "pdns.sh: start <dir> <zone> | stop <dir> | available | log <dir> | util <dir> <args>" >&2; exit 2
  ;;
esac
