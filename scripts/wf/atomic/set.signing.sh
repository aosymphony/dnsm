#!/usr/bin/env bash
# set signing.sh — standalone shell form of ../../../specs/run/wf/atomic/set.signing.yaml.
# The signing of a zone (DNSSEC) switched on or off at its provider,
# with keys the provider makes and keeps — a dry run unless --dry-run
# false; four eyes for a production zone
# 1 step(s).
# Required (export as environment variables): ZONE, ENABLED
# Optional (--flag, or environment variable): --workflow, --workload,
# --parent-nameservers, --provider, --dry-run, --changes-approval,
# --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"
: "${ENABLED:?required — set the ENABLED environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PARENT_NAMESERVERS="${PARENT_NAMESERVERS:-}"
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
    --parent-nameservers) PARENT_NAMESERVERS="$2"; shift 2 ;;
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

log "Step 1/1: signing"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm set signing --zone "${ZONE}" --enabled "${ENABLED}" --parent-nameservers "${PARENT_NAMESERVERS}" --provider "${PROVIDER}" --dry-run "${DRY_RUN}" --changes-approval "${CHANGES_APPROVAL}" --output "${OUTPUT}"

log "set signing complete."
