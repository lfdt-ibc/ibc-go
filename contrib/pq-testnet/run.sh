#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
bin=${BIN:-$(cd "$(dirname "$0")" && pwd)}
run=${1:?pass a new test directory}
mkdir "$run"
echo "Writing node and relay logs in $run"
activation=${ACTIVATION:-110}
late=${LATE:-175}
sunset=${SUNSET:-225}
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
  wait || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM
node() {
  local exe=$1 id=$2 port=$3
  shift 3
  "$bin/$exe" --home "$run/$id" --chain-id "$id" \
    --rpc "tcp://127.0.0.1:$port" --p2p "tcp://127.0.0.1:$((port-1))" \
    "$@" >"$run/$id.log" 2>&1 &
  pids+=("$!")
}
node legacyd legacy-1 26657
node pqchaind hub-1 27657 --activation "$activation" --enable-client 07-tendermint-0
node pqchaind native-1 28657 --activation "$late" --sunset "$sunset" --enable-client 07-tendermint-0
"$bin/pqrelay" --home "$run" --hermes "$bin/hermes-pq" --activation "$activation" \
  --late "$late" --sunset "$sunset" --interval "${INTERVAL:-0}" 2>&1 | tee "$run/relay.log"
