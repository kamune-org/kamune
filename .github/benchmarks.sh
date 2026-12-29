#!/usr/bin/env bash
# RFC006 release measurements. Run one package at a time without -race.
set -euo pipefail

measure() {
  local package=$1
  shift
  local pattern name result
  pattern=$(IFS='|'; echo "$*")
  if ! result=$(go test -tags kamune_v3_integration -count=1 -timeout 20m \
    -run '^$' -bench "^Benchmark(${pattern})$" \
    -benchmem -benchtime "$samples" "$package"); then
    printf '%s\n' "$result" >&2
    return 1
  fi
  printf '%s\n' "$result"
  # go test succeeds even if a selector matched no benchmarks.
  for name in "$@"; do
    if ! grep -Eq "^Benchmark${name}([/-]|[[:space:]]).* ns/op" <<< "$result"
    then
      echo "Missing measurement for $package Benchmark$name" >&2
      return 1
    fi
  done
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    printf '### %s\n\n~~~\n%s\n~~~\n\n' "$package" "$result" \
      >> "$GITHUB_STEP_SUMMARY"
  fi
}

if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  printf '## %s measurements\n\n%s · %s\n\n' "$1" "$(go version)" \
    "$GITHUB_SHA" >> "$GITHUB_STEP_SUMMARY"
fi

case ${1:-} in
  clients)
    samples=3x
    measure ./pkg/client Clients ChatCapacity
    ;;
  latency)
    samples=3x
    measure ./internal/peercred PeerProof Deployment
    measure ./internal/peer PeerAdmission RecordPadding DirectContinue \
      RelayContinue RediscoveryPoolToStable
    measure ./internal/engine WritableReopen PeerUpdate
    measure ./internal/udppath SealOpen1200 BrokerAdmission
    measure ./internal/relayhub MatchAndForward
    measure ./pkg/relayconn/relayleg Hellos Records
    measure ./pkg/relayconn/broker BrokerSetup Reassembly BrokerRecords \
      PinnedNew PinnedReconnect
    ;;
  capacity)
    # Each sample fills the relevant tables or runs a full workload.
    samples=1x
    measure ./internal/peer AdmissionHeld SharedWaitsFull
    measure ./pkg/relayconn/broker SetupCapacity RegistryCapacity \
      HistoryRetention OwnerRenewals SustainedRegistry ServiceRenewals
    ;;
  *)
    echo "Usage: bash $0 clients|latency|capacity" >&2
    exit 2
    ;;
esac
