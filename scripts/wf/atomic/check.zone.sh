#!/usr/bin/env bash
# check zone.sh — standalone shell form of ../../../specs/run/wf/atomic/check.zone.yaml.
# Every record set of the zone's desired-state file asked of every
# authoritative server — waited for up to --wait-for seconds
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --zone, --file, --wait-for, --nameservers, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
ZONE="${ZONE:-}"
FILE="${FILE:-}"
WAIT_FOR="${WAIT_FOR:-0}"
NAMESERVERS="${NAMESERVERS:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --wait-for) WAIT_FOR="$2"; shift 2 ;;
    --nameservers) NAMESERVERS="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: zone"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm check zone --zone "${ZONE}" --file "${FILE}" --wait-for "${WAIT_FOR}" --nameservers "${NAMESERVERS}" --output "${OUTPUT}"

log "check zone complete."
