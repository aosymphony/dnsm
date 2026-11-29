#!/usr/bin/env bash
# export zone.sh — standalone shell form of ../../../specs/run/wf/atomic/export.zone.yaml.
# A zone's records written out: as a desired-state file (yaml) or a
# zone file (bind), from its provider or its desired-state file
# 1 step(s).
# Required (export as environment variables): ZONE
# Optional (--flag, or environment variable): --workflow, --workload,
# --from, --format, --file, --provider, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
FROM="${FROM:-provider}"
FORMAT="${FORMAT:-yaml}"
FILE="${FILE:-}"
PROVIDER="${PROVIDER:-}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --format) FORMAT="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: zone"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm export zone --zone "${ZONE}" --from "${FROM}" --format "${FORMAT}" --file "${FILE}" --provider "${PROVIDER}"

log "export zone complete."
