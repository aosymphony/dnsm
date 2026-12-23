#!/usr/bin/env bash
# A REAL NAME SERVER FOR ONE RUN: BIND 9 (named) in podman, authoritative for
# one zone on a free port of the loopback, taking TSIG-signed dynamic
# updates of every record type (RFC 2136, RFC 8945) and TSIG-signed zone
# transfers for the same key — the server dnsm's rfc2136 provider is tested
# against (after cert's fixture of the same name).
#
#   bind.sh start <dir> <zone> [<signed zone>]
#                                start it; a <signed zone> (a child of <zone>)
#                                is signed by named itself (dnssec-policy
#                                default, inline signing); <dir> receives
#                                  dns-port    its listener (UDP and TCP, 127.0.0.1)
#                                  tsig-name   the key's name (ao-dnsm)
#                                  tsig-secret the key's secret, base64 (mode 0600)
#                                  container   the container's name
#   bind.sh stop <dir>           stop and remove THAT container
#   bind.sh available            exit 0 when podman and the image are here
#   bind.sh log <dir>            what named logged
#
# The container shares the host's network namespace and listens on 127.0.0.1
# only. The key may change any record below and at the zone (`update-policy
# { grant ao-dnsm zonesub ANY; }`) and transfer the zone (`allow-transfer {
# key ao-dnsm; }`); nobody else may do either. A run that fails before its
# stop step leaves nothing behind: a guard removes the container after
# BIND_TTL seconds (default 900).
set -euo pipefail
IMAGE="${BIND_IMAGE:-docker.io/internetsystemsconsortium/bind9:9.20}"
cmd="${1:?start|stop|available|log}"
# podman keeps its images under the account's own home: a scenario's sandbox
# HOME (an empty case directory) would hide them, so podman runs with the
# account's home from the password database.
podman() { HOME="$(getent passwd "$(id -u)" | cut -d: -f6)" command podman "$@"; }

case "$cmd" in
available)
  command -v podman >/dev/null 2>&1 && podman image exists "$IMAGE"
  ;;
start)
  dir="${2:?a directory}"; zone="${3:?a zone}"; signed="${4:-}"
  mkdir -p "$dir/conf" "$dir/zone"; dir="$(cd "$dir" && pwd)"
  # named takes no port 0: a free one below the kernel's ephemeral range, tried for both UDP and TCP
  port="$(python3 -c 'import random, socket
for _ in range(200):
    p = random.randint(20000, 29999)
    try:
        for t in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(socket.AF_INET, t); s.bind(("127.0.0.1", p)); s.close()
        print(p); break
    except OSError:
        pass')"
  [ -n "$port" ] || { echo "bind.sh: no free port" >&2; exit 1; }
  secret="$(head -c 32 /dev/urandom | base64)"
  cat > "$dir/conf/named.conf" <<CONF
options { directory "/var/cache/bind"; listen-on port $port { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; allow-transfer { none; }; dnssec-validation no; };
key "ao-dnsm" { algorithm hmac-sha256; secret "$secret"; };
zone "$zone" { type primary; file "/var/lib/bind/zone.db"; update-policy { grant ao-dnsm zonesub ANY; }; allow-transfer { key ao-dnsm; }; };
CONF
  if [ -n "$signed" ]; then
    echo "zone \"$signed\" { type primary; file \"/var/lib/bind/signed.db\"; dnssec-policy default; inline-signing yes; };" >> "$dir/conf/named.conf"
    printf '%s\n' '$TTL 300' "@ IN SOA ns.$zone. admin.$zone. 1 3600 600 86400 60" "@ IN NS ns.$zone." 'www IN A 192.0.2.80' > "$dir/zone/signed.db"
  fi
  printf '%s\n' '$TTL 300' "@ IN SOA ns.$zone. admin.$zone. 1 3600 600 86400 60" "@ IN NS ns.$zone." 'ns IN A 127.0.0.1' > "$dir/zone/zone.db"
  chmod -R a+rwX "$dir/conf" "$dir/zone"
  name="ao-dnsm-bind-$$-$RANDOM"
  podman run -d --name "$name" --network host -v "$dir/conf:/etc/bind:Z" -v "$dir/zone:/var/lib/bind:Z" "$IMAGE" -g -c /etc/bind/named.conf > /dev/null
  echo "$name" > "$dir/container"
  { setsid bash -c "sleep ${BIND_TTL:-900}; podman rm -f '$name' > /dev/null 2>&1" > /dev/null 2>&1 < /dev/null & echo $! > "$dir/guard-pid"; }
  ( umask 077; printf '%s\n' "$secret" > "$dir/tsig-secret" ); echo ao-dnsm > "$dir/tsig-name"; echo "$port" > "$dir/dns-port"
  up=""
  for _ in $(seq 100); do
    up="$(python3 - "$port" "$zone" <<'PY' || true
import socket, struct, sys
port, zone = int(sys.argv[1]), sys.argv[2]
q = struct.pack("!HHHHHH", 7, 0, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in zone.split(".")) + b"\0" + struct.pack("!HH", 6, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5)
try:
    s.sendto(q, ("127.0.0.1", port)); a = s.recv(512)
    print("up" if a[3] & 15 == 0 and struct.unpack("!H", a[6:8])[0] == 1 else "")
except OSError:
    print("")
PY
)"
    [ "$up" = up ] && break; sleep 0.1
  done
  [ "$up" = up ] || { echo "bind.sh: named does not answer for $zone — $(podman logs "$name" 2>&1 | tail -3)" >&2; exit 1; }
  echo "named $name: authoritative for $zone at 127.0.0.1:$port ($(podman exec "$name" named -v 2>/dev/null | cut -d' ' -f1-2))"
  ;;
log)
  dir="${2:?a directory}"; [ -s "$dir/container" ] && podman logs "$(cat "$dir/container")" 2>&1
  ;;
dsfromkey)
  # bind.sh dsfromkey <dir> <signed zone> — the DS (SHA-256) named's own tool computes from the zone's key-signing key
  dir="${2:?a directory}"; signed="${3:?a zone}"
  podman exec "$(cat "$dir/container")" sh -c "for k in /var/cache/bind/K$signed.+*.key; do grep -q 'DNSKEY 257 ' \"\$k\" && dnssec-dsfromkey -2 \"\$k\"; done"
  ;;
stop)
  dir="${2:?a directory}"
  [ -s "$dir/container" ] || exit 0
  name="$(cat "$dir/container")"
  case "$name" in ao-dnsm-bind-*) podman rm -f "$name" > /dev/null 2>&1 || true ;; esac
  if [ -s "$dir/guard-pid" ]; then kill -- "-$(cat "$dir/guard-pid")" 2>/dev/null || true; fi
  rm -f "$dir/container" "$dir/guard-pid" "$dir/tsig-secret"
  ;;
*)
  echo "bind.sh: start <dir> <zone> [<signed zone>] | stop <dir> | available | log <dir> | dsfromkey <dir> <signed zone>" >&2; exit 2
  ;;
esac
