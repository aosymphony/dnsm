#!/usr/bin/env bash
# apply zone.sh — standalone shell form of ../../../specs/run/wf/atomic/apply.zone.yaml.
# Make the provider hold what the zone's desired-state file says: the
# plan's changes one by one, each an audit line — a dry run unless
# --dry-run false
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --zone, --file, --provider, --dry-run, --changes-approval, --output,
# --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
ZONE="${ZONE:-}"
FILE="${FILE:-}"
PROVIDER="${PROVIDER:-}"
DRY_RUN="${DRY_RUN:-true}"
CHANGES_APPROVAL="${CHANGES_APPROVAL:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --changes-approval) CHANGES_APPROVAL="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: zone"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm apply zone --zone "${ZONE}" --file "${FILE}" --provider "${PROVIDER}" --dry-run "${DRY_RUN}" --changes-approval "${CHANGES_APPROVAL}" --output "${OUTPUT}"

log "apply zone complete."
