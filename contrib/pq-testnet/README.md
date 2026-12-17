# IBC continuity across an ML-DSA-65 consensus upgrade

This lab runs three independent one-validator CometBFT nodes with separate
SDK SimApp databases, genesis files and signers. It relays real ICS-20 v1
transfers over two paths established while all validators use Ed25519.
Read [ADR 028](../../docs/architecture/adr-028-paired-consensus.md) for
the opt-in and trust model.

| Chain | Consensus | Host client tracking the hub |
| --- | --- | --- |
| legacy-1 | Stock CometBFT v0.40.1 and stock IBC-Go | Ed25519 throughout |
| hub-1 | Ed25519, then ML-DSA-65 with legacy certificates retained | Hosts one client for each peer |
| native-1 | Ed25519, dual signing, then ML-DSA-65 only | Switches at the hub transition |

Only client 0 on the upgraded hosts opts in. The hub's client for native-1
continues to accept projected updates after native-1 activates, then switches
on a dual-signed checkpoint. The hub's client 1 for legacy-1 stays classical.
The hub must keep signing the Ed25519 certificate as long as the stock peer
depends on it.

## Build and run

Use sibling checkouts of this branch and [Hermes #4439](https://github.com/informalsystems/hermes/pull/4439).
The IBC-Go baseline is `f4282c1723b055e05521482ddbed7173727e92eb`,
the Hermes baseline is `5e78a424904ff669a787a6c0eda53353c8096c11`, and the
CometBFT replacement is [PR 6222 at 3886e13d](https://github.com/cometbft/cometbft/commit/3886e13d0d5ab774a23a56bba5a3da3d759503a6).
Go reads the toolchain from go.mod. For Rust use rustup with the Hermes
toolchain, its native build dependencies and the locked dependency graph.

From the IBC-Go root run these commands. The test directories contain
unencrypted, disposable test keys. Use a fresh directory for each run.

```bash
lab=$(mktemp -d)
./contrib/pq-testnet/build.sh "$lab/bin"
(
  cd ../hermes
  RUSTFLAGS='-D warnings' CARGO_INCREMENTAL=0 cargo build --locked -p ibc-relayer-types --bin hermes-pq
  cp target/debug/hermes-pq "$lab/bin/"
)
"$lab/bin/run.sh" "$lab/run"
grep -E ' OPEN | PHASE | ACK | PASS ' "$lab/run/relay.log"
```

The control build extracts the original IBC-Go tree from Git and adds only
the launcher with the legacy build tag. Its Go modules and ICS-07 source
remain stock. The experimental host authorizes the specified local client
after creation. A scheduled ABCI validator update at A−2 keeps its voting
power and address, and switches signing at A. This models an application
upgrade with a fixed validator. It does not implement production staking
key registration, a distributed signer rollout or a change of chain ID.

The driver constructs the handshakes, supplies packet data and checks the
result. The fork's `hermes-pq` reads the appropriate RPC view, constructs
client updates, queries commitment and acknowledgement proofs, and encodes
Hermes receive and acknowledgement messages. The Go driver signs and
broadcasts them. Independent destination clients verify signatures and
membership. Logs record transaction hashes, proof heights and certificate
sizes without recording keys.

## What constitutes a pass

1. Both paths are open and one transfer succeeds in each direction.
2. Four more packets are committed before the first activation and delivered
   afterward. The native peer verifies A−1 and A. The legacy peer uses the
   projected Ed25519 view.
3. Four further transfers use the original paths. Two more exercise the hub's
   late migration, first projected and then using both certificates.
4. After native-1 disables legacy certificates, both paths handle another
   four transfers. All 18 transfers must have successful ICS-20 acknowledgements,
   cleared commitments and unchanged open client, connection and channel bindings.

For continued traffic, set `INTERVAL=1m` before starting the launcher. While
it runs, use `python3 contrib/pq-testnet/check.py --rounds N` to cross-check
the first 18 transfers plus N completed four-transfer rounds against the
IBC stores. The script reads loopback RPCs on ports 26657, 27657 and 28657.
After the cutoff, run `python3 contrib/pq-testnet/certificates.py` on
the node host to compare the ordinary and native RPC results at the
transition heights. Its defaults match the GCE launcher. Pass
`--activation 110 --late 175 --sunset 225` for the local defaults.
The launcher exits and stops the three nodes on the first failed step.
On a slower machine increase the heights together using `ACTIVATION`,
`LATE` and `SUNSET`. The driver fails if it misses a required window.

## Standard Hermes CLI exercise

The two-node exercise uses a separate temporary account to let the regular
Hermes binary perform its own signing, simulation, broadcast and packet
clearing. The Go driver stops after it opens the channel and sends one
packet in each direction. Hermes updates both clients across activation and
clears the outstanding packets after native-1 has stopped dual signing.
The checker reads receipt and acknowledgement keys and verifies the original
commitments are gone. This run needs jq, curl, Python 3 and free loopback
gRPC ports 27990 and 28990 in addition to the RPC and P2P ports.

```bash
make build
cp build/simd "$lab/bin/"
(
  cd ../hermes
  RUSTFLAGS='-D warnings' CARGO_INCREMENTAL=0 cargo build --locked -p ibc-relayer-cli
  cp target/debug/hermes "$lab/bin/"
)
BIN="$lab/bin" ./contrib/pq-testnet/hermes-cli.sh "$lab/cli"
```

See `docs/paired.md` in the Hermes fork. Native mode requires a trusted
source RPC. Signature verification is performed by the destination client.
Use the native Comet RPCs for paired validator queries. The SDK's generic
gRPC validator-set codec cannot encode the paired key after sunset.

## Private Compute Engine deployment

Build the four executables for Linux amd64. Use `GOOS=linux GOARCH=amd64
CGO_ENABLED=0` for build.sh and use a Linux build of hermes-pq. Copy the
four executables and run.sh into a new private VM's `~/pq` directory through
IAP, with a SHA256SUMS file produced by the build host. Use a private VM
with no external IP or service account and an explicit automatic deletion
time. No network firewall changes are needed when IAP SSH already works.
Execute start-gce.sh as the SSH user. It creates a transient systemd service
and uses heights 140, 220 and 280 and a one-minute repeat interval.

```bash
systemctl status ibc-pq-lab
tail -n 15 ~/pq/run/relay.log
sudo systemctl stop ibc-pq-lab
```

### Standard Hermes against separate nodes on the same VM

Keep the three-node test running. Place the Linux builds of `pqchaind`,
`pqrelay` and `hermes-pq` and the script `hermes-host.sh` in a private
`~/pq-cli` directory. Generate `SHA256SUMS` for these four files on the
build host and copy it with them. Configure an SSH host alias for IAP
with host key verification. Run from the operator machine with the
local Hermes CLI and simd in the bin directory.

```bash
REMOTE=my-testnet SSH_CONFIG="$HOME/.ssh/config" BIN="$lab/bin" \
  ./contrib/pq-testnet/hermes-cli.sh "$lab/remote"
```

This forwards the local CLI exercise ports to a fresh pair of nodes on
VM ports 37656–37657, 37990, 38656–38657 and 38990. The bootstrap relayer
uses `--rpc-offset 10000`. The public address of the disposable Hermes
account is funded at genesis. Its key remains local. The two nodes stop
when the SSH session ends or the ten-minute handoff timer expires.

Stopping the service leaves the VM running. Save the public logs before
deletion. Never export validator or relayer keys as test evidence. The lab
measures continuity with one validator per chain. Validator churn, network
partitions, multi-party thresholds, production gas budgets and transaction
size limits need separate testing.
