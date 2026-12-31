#!/usr/bin/env bash
# import zone.sh — standalone shell form of ../../../specs/run/wf/atomic/import.zone.yaml.
# The zone's desired-state file
# (`$AO_HOME/config/dnsm/zones/<zone>.yaml`) written from what its
# provider holds, or from a zone file
# 1 step(s).
# Required (export as environment variables): ZONE
# Optional (--flag, or environment variable): --workflow, --workload,
# --from, --file, --provider, --cluster, --allow-empty, --dry-run,
# --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
FROM="${FROM:-provider}"
FILE="${FILE:-}"
PROVIDER="${PROVIDER:-}"
CLUSTER="${CLUSTER:-default}"
ALLOW_EMPTY="${ALLOW_EMPTY:-false}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --cluster) CLUSTER="$2"; shift 2 ;;
    --allow-empty) ALLOW_EMPTY="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: zone"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm import zone --zone "${ZONE}" --from "${FROM}" --file "${FILE}" --provider "${PROVIDER}" --cluster "${CLUSTER}" --allow-empty "${ALLOW_EMPTY}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "import zone complete."
