#!/usr/bin/env bash
# THE SCENARIOS' CLOUD ESTATE: one stand-in of the four cloud DNS APIs
# (Route 53, Azure DNS + Entra ID, Google Cloud DNS + its token endpoint,
# Cloudflare), a zone at each, dnsm.yaml naming them — and a second entry
# per kind whose login is wrong.
#
#   cloud-estate.sh start <dir>  start the stand-in; <dir> receives
#                                  state.json  the zones r53.example.net, azure.example.net,
#                                              gcp.example.net, cf.example.net (none production), and
#                                              geo.example.net at Route 53 with weighted and failover
#                                              sets (not in dnsm.yaml: routing-policies adds it)
#                                  api-port    the stand-in's port (127.0.0.1)
#                                  api.log     one line per call (service, method, path)
#                                  secrets/    the logins (0600), the wrong ones as wrong-*
#                                  pids        the process
#                                and writes $AO_HOME/config/dnsm/dnsm.yaml (every
#                                secret by reference: file:<dir>/secrets/…)
#   cloud-estate.sh stop <dir>   stop exactly that process
#
# Nothing leaves the loopback: every endpoint of every entry is
# http://127.0.0.1:<port>. A guard stops the stand-in after FAKE_TTL
# seconds (default 900) when a run fails before its stop step.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:?start|stop}"; dir="${2:?a directory}"
case "$cmd" in
start)
  mkdir -p "$dir/secrets" "$AO_HOME/config/dnsm"; chmod 700 "$dir/secrets"; dir="$(cd "$dir" && pwd)"; sec="$dir/secrets"
  (
    umask 077
    echo AKIASTANDIN00000001 > "$sec/route53-access-key-id"
    echo 'standin/Route53+Secret0Key0Value0000001' > "$sec/route53-secret-access-key"
    echo 'standin/WRONG+Secret0Key0Value000000002' > "$sec/wrong-route53-secret-access-key"
    echo 0b5e1c2a-1111-4222-8333-444455556666 > "$sec/azure-client-id"
    echo 'Az8Q~standin.client.secret.value01' > "$sec/azure-client-secret"
    echo 'Az8Q~WRONG.client.secret.value0002' > "$sec/wrong-azure-client-secret"
    echo 'cf-standin-api-token-0000000000000001' > "$sec/cloudflare-api-token"
    echo 'cf-WRONG-api-token-00000000000000002' > "$sec/wrong-cloudflare-api-token"
    echo 'ya29.WRONG-standin-token-000000000002' > "$sec/wrong-google-token"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$sec/google-key.pem" 2> /dev/null
  )
  cat > "$dir/state.json" <<'JSON'
{"next": 1, "zones": {
 "geo.example.net": {"service": "route53", "records": [
  {"name": "geo.example.net.", "type": "SOA", "ttl": 900, "data": "ns-1.awsdns-01.org. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400", "id": "e0000000000000000000000000000001"},
  {"name": "geo.example.net.", "type": "MX", "ttl": 3600, "data": "10 mx.example.net.", "id": "e0000000000000000000000000000002"}], "steered": [
  {"name": "api.geo.example.net.", "type": "A", "set": "first", "rule": "<Failover>PRIMARY</Failover>", "ttl": 60, "health": "hc-api", "data": ["192.0.2.60"]},
  {"name": "api.geo.example.net.", "type": "A", "set": "second", "rule": "<Failover>SECONDARY</Failover>", "ttl": 60, "health": "", "data": ["192.0.2.61"]},
  {"name": "www.geo.example.net.", "type": "A", "set": "ber", "rule": "<Weight>10</Weight>", "ttl": 60, "health": "", "data": ["192.0.2.51"]},
  {"name": "www.geo.example.net.", "type": "A", "set": "fra", "rule": "<Weight>30</Weight>", "ttl": 60, "health": "hc-fra", "data": ["192.0.2.50"]}]},
 "r53.example.net": {"service": "route53", "records": [
  {"name": "r53.example.net.", "type": "SOA", "ttl": 900, "data": "ns-1.awsdns-01.org. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400", "id": "a0000000000000000000000000000001"},
  {"name": "r53.example.net.", "type": "NS", "ttl": 172800, "data": "ns-1.awsdns-01.org.", "id": "a0000000000000000000000000000002"},
  {"name": "www.r53.example.net.", "type": "A", "ttl": 300, "data": "192.0.2.10", "id": "a0000000000000000000000000000003"},
  {"name": "r53.example.net.", "type": "MX", "ttl": 3600, "data": "10 mx.example.net.", "id": "a0000000000000000000000000000004"},
  {"name": "r53.example.net.", "type": "TXT", "ttl": 3600, "data": "\"v=spf1 -all\"", "id": "a0000000000000000000000000000005"}]},
 "azure.example.net": {"service": "azure", "records": [
  {"name": "azure.example.net.", "type": "SOA", "ttl": 3600, "data": "ns1-01.azure-dns.com. azuredns-hostmaster.microsoft.com. 1 3600 300 2419200 300", "id": "b0000000000000000000000000000001"},
  {"name": "azure.example.net.", "type": "NS", "ttl": 172800, "data": "ns1-01.azure-dns.com.", "id": "b0000000000000000000000000000002"},
  {"name": "www.azure.example.net.", "type": "A", "ttl": 300, "data": "192.0.2.20", "id": "b0000000000000000000000000000003"},
  {"name": "_sip._tcp.azure.example.net.", "type": "SRV", "ttl": 300, "data": "10 5 5060 sip.example.net.", "id": "b0000000000000000000000000000004"}]},
 "gcp.example.net": {"service": "google", "records": [
  {"name": "gcp.example.net.", "type": "SOA", "ttl": 21600, "data": "ns-cloud-a1.googledomains.com. cloud-dns-hostmaster.google.com. 1 21600 3600 259200 300", "id": "c0000000000000000000000000000001"},
  {"name": "gcp.example.net.", "type": "NS", "ttl": 21600, "data": "ns-cloud-a1.googledomains.com.", "id": "c0000000000000000000000000000002"},
  {"name": "www.gcp.example.net.", "type": "A", "ttl": 300, "data": "192.0.2.30", "id": "c0000000000000000000000000000003"},
  {"name": "gcp.example.net.", "type": "CAA", "ttl": 3600, "data": "0 issue \"letsencrypt.org\"", "id": "c0000000000000000000000000000004"}]},
 "cf.example.net": {"service": "cloudflare", "records": [
  {"name": "cf.example.net.", "type": "NS", "ttl": 86400, "data": "ada.ns.cloudflare.com.", "id": "d0000000000000000000000000000001"},
  {"name": "www.cf.example.net.", "type": "A", "ttl": 300, "data": "192.0.2.40", "id": "d0000000000000000000000000000002"},
  {"name": "cf.example.net.", "type": "MX", "ttl": 3600, "data": "10 mx.example.net.", "id": "d0000000000000000000000000000003"},
  {"name": "cf.example.net.", "type": "TXT", "ttl": 3600, "data": "\"v=spf1 -all\"", "id": "d0000000000000000000000000000004"}]}
}}
JSON
  : > "$dir/api.log"
  setsid python3 "$here/standins/cloud-apis.py" --state "$dir/state.json" --port-file "$dir/api-port" --secrets "$sec" --log "$dir/api.log" > "$dir/api.out" 2>&1 < /dev/null &
  echo $! > "$dir/pids"
  { setsid bash -c "sleep ${FAKE_TTL:-900}; kill $(cat "$dir/pids") 2>/dev/null" > /dev/null 2>&1 < /dev/null & echo $! > "$dir/guard-pid"; }
  for _ in $(seq 100); do [ -s "$dir/api-port" ] && break; sleep 0.1; done
  [ -s "$dir/api-port" ] || { echo "cloud-estate.sh: the stand-in did not start — $(cat "$dir/api.out")" >&2; exit 1; }
  api="http://127.0.0.1:$(cat "$dir/api-port")"
  ( umask 077
    python3 -c 'import json,sys; print(json.dumps({"type": "service_account", "project_id": "ao-lab", "private_key_id": "standin-key-1", "private_key": open(sys.argv[1]).read(), "client_email": "dnsm@ao-lab.iam.gserviceaccount.com", "client_id": "1", "token_uri": sys.argv[2] + "/google/token"}))' "$sec/google-key.pem" "$api" > "$sec/google-sa.json"
    # the wrong key: another RSA key under the same account
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$sec/wrong-google-key.pem" 2> /dev/null
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["private_key"]=open(sys.argv[2]).read(); print(json.dumps(d))' "$sec/google-sa.json" "$sec/wrong-google-key.pem" > "$sec/wrong-google-sa.json" )
  r53="access_key_id_ref: 'file:$sec/route53-access-key-id', api: '$api'"
  az="tenant_id: standin.onmicrosoft.com, subscription_id: 00000000-1111-2222-3333-444444444444, resource_group: rg-dns, client_id_ref: 'file:$sec/azure-client-id', login: '$api', api: '$api'"
  cat > "$AO_HOME/config/dnsm/dnsm.yaml" <<YAML
providers:
  route53: { kind: route53, $r53, secret_access_key_ref: 'file:$sec/route53-secret-access-key' }
  azure: { kind: azure, $az, client_secret_ref: 'file:$sec/azure-client-secret' }
  google: { kind: google, project: ao-lab, credentials_ref: 'file:$sec/google-sa.json', api: '$api/dns/v1' }
  cloudflare: { kind: cloudflare, api_token_ref: 'file:$sec/cloudflare-api-token', api: '$api/client/v4' }
  bad-route53: { kind: route53, $r53, secret_access_key_ref: 'file:$sec/wrong-route53-secret-access-key', retries: 0 }
  bad-azure: { kind: azure, $az, client_secret_ref: 'file:$sec/wrong-azure-client-secret', retries: 0 }
  bad-google: { kind: google, project: ao-lab, credentials_ref: 'file:$sec/wrong-google-sa.json', api: '$api/dns/v1', retries: 0 }
  bad-google-token: { kind: google, project: ao-lab, access_token_ref: 'file:$sec/wrong-google-token', api: '$api/dns/v1', retries: 0 }
  bad-cloudflare: { kind: cloudflare, api_token_ref: 'file:$sec/wrong-cloudflare-api-token', api: '$api/client/v4', retries: 0 }
zones:
  r53.example.net: { provider: route53, production: false }
  azure.example.net: { provider: azure, production: false }
  gcp.example.net: { provider: google, production: false }
  cf.example.net: { provider: cloudflare, production: false }
YAML
  echo "cloud estate: the four APIs' stand-in at $api"
  ;;
stop)
  [ -s "$dir/pids" ] || exit 0
  for p in $(cat "$dir/pids"); do kill "$p" 2>/dev/null || true; done
  [ -s "$dir/guard-pid" ] && kill -- "-$(cat "$dir/guard-pid")" 2>/dev/null || true
  rm -f "$dir/pids" "$dir/guard-pid"
  ;;
*) echo "cloud-estate.sh: start <dir> | stop <dir>" >&2; exit 2 ;;
esac
