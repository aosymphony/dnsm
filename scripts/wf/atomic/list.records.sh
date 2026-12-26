#!/usr/bin/env bash
# list records.sh — standalone shell form of ../../../specs/run/wf/atomic/list.records.yaml.
# A zone's records at its provider: name, ttl, type, value — the types
# dnsm manages (A, AAAA, CNAME, TXT, MX, CAA, SRV, NS, PTR, HTTPS,
# SVCB, TLSA, SSHFP, NAPTR, DS, ALIAS)
# 1 step(s).
# Required (export as environment variables): ZONE
# Optional (--flag, or environment variable): --workflow, --workload,
# --type, --name, --provider, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
TYPE="${TYPE:-}"
NAME="${NAME:-}"
PROVIDER="${PROVIDER:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --type) TYPE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: records"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm list records --zone "${ZONE}" --type "${TYPE}" --name "${NAME}" --provider "${PROVIDER}" --output "${OUTPUT}"

log "list records complete."
