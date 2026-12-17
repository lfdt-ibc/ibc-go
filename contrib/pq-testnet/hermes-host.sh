#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run on the private test VM through SSH. The signer stays on the operator host.
set -euo pipefail
umask 077
cd "$HOME/pq-cli"
addr=${1:?Hermes test account address required}
sha256sum -c SHA256SUMS
dir=$(mktemp -d "$PWD/run-XXXXXX")
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
  wait || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
node() {
  ./pqchaind --home "$dir/$1" --chain-id "$1" --activation "$4" --sunset "$5" \
    --enable-client 07-tendermint-0 --fund-address "$addr" --rpc "tcp://127.0.0.1:$2" \
    --p2p "tcp://127.0.0.1:$(($2-1))" --grpc "tcp://127.0.0.1:$3" >"$dir/$1.log" 2>&1 &
  pids+=("$!")
}
node hub-1 37657 37990 60 0
node native-1 38657 38990 70 85
./pqrelay --home "$dir" --hermes "$PWD/hermes-pq" --activation 60 --late 70 --sunset 85 \
  --hermes-handoff --rpc-offset 10000
echo HANDOFF
# Exit on disconnect, explicit completion, or a ten-minute deadline.
read -r -t 600 || true
