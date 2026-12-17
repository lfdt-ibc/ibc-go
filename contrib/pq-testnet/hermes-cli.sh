#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise Hermes's own update planner, account signing and packet commands.
set -euo pipefail
umask 077
bin=${BIN:-$(cd "$(dirname "$0")" && pwd)}
dir=${1:?pass a fresh absolute test directory}
[[ $dir == /* ]] || exit 2
mkdir -m 700 "$dir"
operator_home=$HOME
export HOME=$dir
chain() {
  cat >>"$dir/hermes.toml" <<TOML
[[chains]]
id = '$1'
type = 'CosmosSdk'
rpc_addr = 'http://127.0.0.1:$2'
grpc_addr = 'http://127.0.0.1:$3'
event_source = { mode = 'pull', interval = '1s', max_retries = 4 }
trusted_node = true
account_prefix = 'cosmos'
key_name = 'test'
key_store_folder = '$dir/keys'
store_prefix = 'ibc'
max_gas = 15000000
default_gas = 5000000
gas_price = { price = 0.001, denom = 'stake' }
max_tx_size = 1048576
max_block_time = '3s'
trusting_period = '14days'
compat_mode = '0.38'
paired_clients = { '07-tendermint-0' = $4 }
TOML
}
chain hub-1 27657 27990 70
chain native-1 28657 28990 60
relay() { "$bin/hermes" --config "$dir/hermes.toml" "$@"; }
"$bin/simd" keys add test --keyring-backend memory --dry-run --output json >"$dir/account.json"
addr=$(jq -er .address "$dir/account.json")
for id in hub-1 native-1; do
  jq -jr .mnemonic "$dir/account.json" | relay keys add --chain "$id" --mnemonic-file /dev/stdin
done
pids=()
tunnel=
cleanup() {
  if [[ -n $tunnel ]]; then
    echo done >&3
    exec 3>&-
    wait "$tunnel" || return 1
  else
    # Bash 3 with nounset treats an empty array as an unbound variable.
    for pid in ${pids[@]+"${pids[@]}"}; do kill -TERM "$pid" 2>/dev/null || true; done
    wait || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
node() {
  "$bin/pqchaind" --home "$dir/$1" --chain-id "$1" --activation "$4" --sunset "$5" \
    --enable-client 07-tendermint-0 --fund-address "$addr" --rpc "tcp://127.0.0.1:$2" \
    --p2p "tcp://127.0.0.1:$(($2-1))" --grpc "tcp://127.0.0.1:$3" >"$dir/$1.log" 2>&1 &
  pids+=("$!")
}
if [[ -n ${REMOTE:-} ]]; then
  # Only the public account address goes to the host. Keep its two new
  # chains on separate ports from the ongoing three-chain experiment.
  [[ $addr =~ ^cosmos1[a-z0-9]+$ ]] || exit 2
  mkfifo "$dir/control"
  exec 3<>"$dir/control"
  HOME=$operator_home ssh -F "${SSH_CONFIG:-$operator_home/.ssh/config}" -T -o ExitOnForwardFailure=yes \
    -L 127.0.0.1:27657:127.0.0.1:37657 -L 127.0.0.1:27990:127.0.0.1:37990 \
    -L 127.0.0.1:28657:127.0.0.1:38657 -L 127.0.0.1:28990:127.0.0.1:38990 \
    "$REMOTE" "bash pq-cli/hermes-host.sh $addr" <&3 3>&- >"$dir/host.log" 2>&1 &
  tunnel=$!
  for attempt in {1..120}; do
    if grep -qx HANDOFF "$dir/host.log"; then break; fi
    if ! kill -0 "$tunnel" 2>/dev/null; then break; fi
    sleep 1
  done
  cat "$dir/host.log"
  grep -qx HANDOFF "$dir/host.log"
else
  node hub-1 27657 27990 60 0
  node native-1 28657 28990 70 85
  "$bin/pqrelay" --home "$dir" --hermes "$bin/hermes-pq" --activation 60 --late 70 --sunset 85 --hermes-handoff
fi
# No test driver after this point. Both transfers already exist on chain.
for port in 27657 28657; do
  for attempt in {1..90}; do
    height=$(curl -fsS "http://127.0.0.1:$port/status" | jq -er .result.sync_info.latest_block_height)
    if ((height > 85)); then break; fi
    sleep 1
  done
  ((height > 85))
done
for id in hub-1 native-1; do
  relay update client --host-chain "$id" --client 07-tendermint-0
done
relay clear packets --chain hub-1 --port transfer --channel channel-0
python3 "$(dirname "$0")/check.py" --cli
trap - EXIT
cleanup
echo "PASS Hermes CLI signed native updates and relayed both packets and acknowledgements"
