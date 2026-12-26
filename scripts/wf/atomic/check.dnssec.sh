#!/usr/bin/env bash
# check dnssec.sh — standalone shell form of ../../../specs/run/wf/atomic/check.dnssec.yaml.
# The zone's DNSSEC: its keys as every authoritative server answers
# them, whether each signs, the parent's DS — and whether the chain
# holds
# 1 step(s).
# Required (export as environment variables): ZONE
# Optional (--flag, or environment variable): --workflow, --workload,
# --nameservers, --parent-nameservers, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
NAMESERVERS="${NAMESERVERS:-}"
PARENT_NAMESERVERS="${PARENT_NAMESERVERS:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --nameservers) NAMESERVERS="$2"; shift 2 ;;
    --parent-nameservers) PARENT_NAMESERVERS="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: dnssec"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm check dnssec --zone "${ZONE}" --nameservers "${NAMESERVERS}" --parent-nameservers "${PARENT_NAMESERVERS}" --output "${OUTPUT}"

log "check dnssec complete."
