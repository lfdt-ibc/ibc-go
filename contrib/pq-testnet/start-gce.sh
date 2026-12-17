#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run as the SSH user on a fresh private Debian test VM after uploading the bundle.
set -euo pipefail
cd "$HOME/pq"
sha256sum -c SHA256SUMS
sudo systemd-run --unit=ibc-pq-lab --uid="$(id -un)" --working-directory="$HOME/pq" \
  --property=NoNewPrivileges=yes --property=PrivateTmp=yes --property=UMask=0077 \
  --setenv=ACTIVATION=140 --setenv=LATE=220 --setenv=SUNSET=280 --setenv=INTERVAL=1m \
  "$HOME/pq/run.sh" "$HOME/pq/run"
