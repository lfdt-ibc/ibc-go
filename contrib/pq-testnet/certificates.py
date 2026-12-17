#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check both public Comet RPC views on either side of each signing change."""
import argparse
import base64
import json
import urllib.request


def query(port, method, height):
    url = f"http://127.0.0.1:{port}/{method}?height={height}"
    with urllib.request.urlopen(url, timeout=5) as response:
        return json.load(response)["result"]


def inspect(port, chain, h, activation, sunset):
    view = query(port, "commit", h)["signed_header"]
    native = query(port, "pq_commit", h)["signed_header"]
    header = native["header"]
    ordinary = view["commit"]
    full = native["commit"]
    if (view["header"] != header or header["chain_id"] != chain
            or int(header["height"]) != h or ordinary["block_id"] != full["block_id"]):
        raise ValueError(f"RPC views disagree at {chain}/{h}")
    sig, = full["signatures"]
    projected, = ordinary["signatures"]
    size = len(base64.b64decode(sig["signature"], validate=True))
    attachment = sig.get("legacy_signature") or ""
    legacy = len(base64.b64decode(attachment, validate=True))
    dual = h >= activation and (not sunset or h < sunset)
    if (size != (3309 if h >= activation else 64) or legacy != (64 if dual else 0)
            or projected["signature"] != (attachment or sig["signature"])
            or bool(native.get("hashed_params")) != (h >= activation - 1)
            or view.get("hashed_params") or projected.get("legacy_signature")):
        raise ValueError(f"wrong certificate at {chain}/{h}")
    return dict(chain=chain, height=h, block=full["block_id"]["hash"],
                native_bytes=size, ed25519_attachment_bytes=legacy,
                ordinary_bytes=len(base64.b64decode(projected["signature"], validate=True)),
                preimage=bool(native.get("hashed_params")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activation", type=int, default=140)
    parser.add_argument("--late", type=int, default=220)
    parser.add_argument("--sunset", type=int, default=280)
    args = parser.parse_args()
    reports = []
    for port, name, height, end in [(27657, "hub-1", args.activation, 0),
                                    (28657, "native-1", args.late, args.sunset)]:
        heights = [height - 2, height - 1, height]
        if end:
            heights += [end - 1, end, end + 1]
        for block in heights:
            reports.append(inspect(port, name, block, height, end))
    print(json.dumps(reports, indent=2))
