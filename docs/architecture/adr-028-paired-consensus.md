<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# ADR 028 — In-place ML-DSA-65 verification for ICS-07

## Changelog

- 2026-12-17 Initial proposal.

## Status

Proposed.

## Context

Existing IBC connections refer to a specific client ID. Creating another
client leaves those connections bound to the old verifier. During the
compatibility period, [CometBFT #6222](https://github.com/cometbft/cometbft/pull/6222)
projects the old Ed25519 keys into the public validator hashes and issues an
Ed25519 certificate for the same block as the native ML-DSA-65 certificate.
The Ed25519 identity alone cannot authenticate a particular ML-DSA key.

## Decision

Extend the verifier behind the existing `07-tendermint` route shared by IBC
v1 and v2. Keep the client, consensus state and packet commitment wire
formats. Pin the extended CometBFT protobuf definitions, including the
optional SignedHeader preimage. Consumers must also pin the fork because
Go module replacements are local to the main module.

1. **Authorize one client.** The host calls `EnablePairedUpdates` on that
   client's store in a coordinated application upgrade or governance handler.
   An ordinary relayer cannot enable it. Previously stored clients start
   with both flags absent and require no bulk state migration.
2. **Authenticate the transition.** For activation at A, submit A−1 with
   the native preimage. Its Ed25519 quorum authenticates the header's
   ConsensusHash and therefore the native next validator root. If a
   projection has advanced beyond A−1, submit a dual-signed checkpoint
   at or above the current tip, using an earlier trusted Ed25519 state.
   Derive the projection from that same block, verify it under the old
   trust policy and check the full native commit. Replaying a matching
   tip only adds metadata and preserves the delay timers.
3. **Enforce native verification.** Persist the authenticated preimage
   under `consensusStates/<height>/pairedParams` and set the client-wide
   `pairedConsensus` marker. From this point, any trusted height must have
   an authenticated preimage. Match the supplied trusted set to its
   **next** native root and the usual next validator commitment at H+1.
   Use CometBFT's adjacent or skipping verifier. Apply the same checks
   to both headers in misbehaviour evidence. Conflicting native roots
   can establish a fork even when projected consensus states coincide.
   Once locked, evidence must start at an authenticated native checkpoint.
   This limits evidence for the transition header itself.
4. **Maintain the invariant.** Export the metadata through client
   genesis, prune height-specific data with the consensus state and
   preserve the client-wide flags. Recovery of a native client needs
   a native substitute. Store the recovered checkpoint height under
   `pairedRecoveryHeight` as the minimum trust anchor for updates and
   evidence. This keeps a prior frozen branch from extending the chain
   through an unexpired checkpoint. The standard chain revision upgrade proof has
   no authenticated native next root, so reject it on locked clients.

## Consequences

Clients on the same counterparty can migrate independently while dual
signing is active. Before disabling Ed25519, verify each dependent path
has migrated and has a native-capable relayer. A historical dual-signed
checkpoint still needs an unexpired trust anchor and available history.
No projected header can unlock a native client. Migration inherits the
security of its original Ed25519 checkpoint. It cannot repair an already
compromised anchor.

The proof format and identifiers stay stable. Header size, verification
cost, relayer support, gas limits and the storage of additional metadata
need testing at realistic validator counts. Initial native-only client
creation and cross-revision upgrades need a separate trust-anchor design.

Host chains must coordinate the software upgrade. The verifier changes
store access and gas usage, even on paths that still use Ed25519. Keep
the client opt-in separate from software deployment and order it after
relayer readiness. A native-only source cannot restore service to
unmigrated clients without a verifiable checkpoint.

## References

- [Post-quantum readiness across IBC](https://github.com/lfdt-ibc/ibc/issues/1711)
- [CometBFT paired consensus proposal](https://github.com/cometbft/cometbft/pull/6222)
