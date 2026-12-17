#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?absolute output directory required}
[[ $out == /* ]] || exit 2
mkdir -p "$out"
base=f4282c1723b055e05521482ddbed7173727e92eb
export GOTOOLCHAIN=go$(awk '/^go / {print $2}' go.mod)
export GOWORK=off
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# The control imports the original client and its original dependencies.
# Copy only the launcher into the immutable source snapshot.
git archive "$base" | tar -x -C "$tmp"
cp -R cmd/pqchaind "$tmp/cmd/"
(cd "$tmp" && go build -mod=readonly -ldflags="-s -w" -tags legacy -o "$out/legacyd" ./cmd/pqchaind)
go build -mod=readonly -ldflags="-s -w" -o "$out/pqchaind" ./cmd/pqchaind
go build -mod=readonly -ldflags="-s -w" -o "$out/pqrelay" ./cmd/pqrelay
cp contrib/pq-testnet/run.sh "$out/"
for binary in legacyd pqchaind pqrelay; do
  go version -m "$out/$binary" | grep -E '(^[^[:space:]]|cometbft/cometbft[[:space:]]|iqlusioninc/cometbft|ibc-go/v11[[:space:]])'
done
