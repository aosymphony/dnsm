#!/usr/bin/env bash
# set weight.sh — standalone shell form of ../../../specs/run/wf/atomic/set.weight.yaml.
# The weight of one weighted record set: how many of the clients it
# answers, 0 = none — a dry run unless --dry-run false; four eyes for
# a production zone (Route 53)
# 1 step(s).
# Required (export as environment variables): ZONE, NAME, TYPE,
# SET_ID, WEIGHT
# Optional (--flag, or environment variable): --workflow, --workload,
# --provider, --dry-run, --changes-approval, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"
: "${NAME:?required — set the NAME environment variable}"
: "${TYPE:?required — set the TYPE environment variable}"
: "${SET_ID:?required — set the SET_ID environment variable}"
: "${WEIGHT:?required — set the WEIGHT environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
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

log "Step 1/1: weight"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm set weight --zone "${ZONE}" --name "${NAME}" --type "${TYPE}" --set-id "${SET_ID}" --weight "${WEIGHT}" --provider "${PROVIDER}" --dry-run "${DRY_RUN}" --changes-approval "${CHANGES_APPROVAL}" --output "${OUTPUT}"

log "set weight complete."
