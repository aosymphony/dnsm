#!/usr/bin/env bash
# list steering.sh — standalone shell form of ../../../specs/run/wf/atomic/list.steering.yaml.
# The record sets of a routing policy at a zone's provider: which of
# several answers a client gets, by weight, failover, latency or
# place, with the health check (Route 53)
# 1 step(s).
# Required (export as environment variables): ZONE
# Optional (--flag, or environment variable): --workflow, --workload,
# --name, --provider, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ZONE:?required — set the ZONE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
NAME="${NAME:-}"
PROVIDER="${PROVIDER:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: steering"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex dnsm list steering --zone "${ZONE}" --name "${NAME}" --provider "${PROVIDER}" --output "${OUTPUT}"

log "list steering complete."
