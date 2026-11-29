#!/usr/bin/env bash
# show record.sh — standalone shell form of ../../../specs/run/wf/atomic/show.record.yaml.
# One name's records at the provider (every type, or one), and what
# the desired-state file says of them
# 1 step(s).
# Required (export as environment variables): ZONE, NAME
# Optional (--flag, or environment variable): --workflow, --workload,
# --type, --provider, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"
: "${NAME:?required — set the NAME environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
TYPE="${TYPE:-}"
PROVIDER="${PROVIDER:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --type) TYPE="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: record"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm show record --zone "${ZONE}" --name "${NAME}" --type "${TYPE}" --provider "${PROVIDER}" --output "${OUTPUT}"

log "show record complete."
