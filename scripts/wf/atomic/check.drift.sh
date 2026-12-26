#!/usr/bin/env bash
# check drift.sh — standalone shell form of ../../../specs/run/wf/atomic/check.drift.yaml.
# Every zone with a desired-state file planned against its provider: a
# zone whose provider differs has DRIFTED — told through the notifier
# (ntfr)
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --zone, --notify, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
ZONE="${ZONE:-}"
NOTIFY="${NOTIFY:-true}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --notify) NOTIFY="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: drift"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm check drift --zone "${ZONE}" --notify "${NOTIFY}" --output "${OUTPUT}"

log "check drift complete."
