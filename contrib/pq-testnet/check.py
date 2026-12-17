#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only cross-check of IBC state, independent of the relayer logs."""
import argparse
import base64
import hashlib
import json
import urllib.request


def rpc(port, method, **params):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/", body, {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)["result"]


def read(port, key):
    result = rpc(port, "abci_query", path="/store/ibc/key", data=key.encode().hex(),
                 prove=False)["response"]
    if int(result.get("code", 0)) != 0:
        raise ValueError(f"{port} {key} failed: {result.get('log')}")
    return base64.b64decode(result.get("value") or "", validate=True)


def verify(chain, port, channel, paired, count):
    status = rpc(port, "status")
    if status["node_info"]["network"] != chain:
        raise ValueError(f"unexpected node on {port}")
    mode = read(port, f"clients/07-tendermint-{channel}/pairedConsensus")
    if mode != (bytes([1]) if paired else b""):
        raise ValueError(f"unexpected client mode on {chain} client {channel}")
    success = hashlib.sha256(b'{"result":"AQ=="}').digest()
    for seq in range(1, count + 1):
        suffix = f"/ports/transfer/channels/channel-{channel}/sequences/{seq}"
        if read(port, "commitments" + suffix):
            raise ValueError(f"uncleared commitment on {chain}{suffix}")
        if not read(port, "receipts" + suffix) or read(port, "acks" + suffix) != success:
            raise ValueError(f"missing receipt or successful acknowledgement on {chain}{suffix}")
    return dict(chain=chain, height=int(status["sync_info"]["latest_block_height"]),
                client=f"07-tendermint-{channel}", channel=f"channel-{channel}",
                paired=paired, receipts=count, successful_acks=count, cleared=count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", action="store_true", help="check the two-node Hermes CLI run")
    parser.add_argument("--rounds", type=int, default=0, help="additional completed soak rounds")
    args = parser.parse_args()
    if args.rounds < 0 or (args.cli and args.rounds):
        parser.error("expected non-negative rounds for the three-chain run only")
    n = 1 if args.cli else 5 + args.rounds
    results = [verify("hub-1", 27657, 0, True, n), verify("native-1", 28657, 0, True, n)]
    if not args.cli:
        results.extend([verify("legacy-1", 26657, 0, False, n - 1),
                        verify("hub-1", 27657, 1, False, n - 1)])
    print(json.dumps(results, indent=2))
