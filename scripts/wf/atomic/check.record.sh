#!/usr/bin/env bash
# check record.sh — standalone shell form of ../../../specs/run/wf/atomic/check.record.yaml.
# What each authoritative server of the zone answers for one name and
# type, against what should be there — waited for up to --wait-for
# seconds
# 1 step(s).
# Required (export as environment variables): ZONE, NAME, TYPE
# Optional (--flag, or environment variable): --workflow, --workload,
# --value, --wait-for, --nameservers, --provider, --output, --time-
# limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"
: "${NAME:?required — set the NAME environment variable}"
: "${TYPE:?required — set the TYPE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
VALUE="${VALUE:-}"
WAIT_FOR="${WAIT_FOR:-0}"
NAMESERVERS="${NAMESERVERS:-}"
PROVIDER="${PROVIDER:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --value) VALUE="$2"; shift 2 ;;
    --wait-for) WAIT_FOR="$2"; shift 2 ;;
    --nameservers) NAMESERVERS="$2"; shift 2 ;;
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
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm check record --zone "${ZONE}" --name "${NAME}" --type "${TYPE}" --value "${VALUE}" --wait-for "${WAIT_FOR}" --nameservers "${NAMESERVERS}" --provider "${PROVIDER}" --output "${OUTPUT}"

log "check record complete."
