// SPDX-License-Identifier: Apache-2.0

package tendermint

import (
	"bytes"
	"fmt"
	"time"

	errorsmod "cosmossdk.io/errors"

	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"

	"github.com/cometbft/cometbft/light"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmttypes "github.com/cometbft/cometbft/types"

	host "github.com/lfdt-ibc/ibc-go/v11/modules/core/24-host"
	"github.com/lfdt-ibc/ibc-go/v11/modules/core/exported"
)

// The mode belongs to the whole client. Looking only at the relayer's chosen
// trusted height would let an older Ed25519 anchor bypass the transition.
const (
	pairedOptInKey    = "pairedUpdatesEnabled"
	pairedModeKey     = "pairedConsensus"
	pairedRecoveryKey = "pairedRecoveryHeight"
)

// EnablePairedUpdates authorizes this client to accept a paired transition.
// The host application should call it from an upgrade or governance handler
// once a native relayer is available. Legacy updates remain valid until the
// first authenticated transition. Repeated calls cannot undo the transition.
func EnablePairedUpdates(clientStore storetypes.KVStore) {
	clientStore.Set([]byte(pairedOptInKey), []byte{1})
}

// PairedUpdatesEnabled reports the host's permission to migrate this client.
// Use IsPaired to check whether native verification is already mandatory.
func PairedUpdatesEnabled(clientStore storetypes.KVStore) bool {
	return clientStore.Has([]byte(pairedOptInKey))
}

// IsPaired reports whether this client requires native ML-DSA-65 updates.
// A verified transition header or dual-signed checkpoint activates this requirement.
func IsPaired(clientStore storetypes.KVStore) bool {
	return clientStore.Has([]byte(pairedModeKey))
}

// Keep the public ICS-07 consensus state byte-compatible for connection proofs.
// The keeper exports and restores these additional keys as client metadata.
func pairedParamsKey(height exported.Height) []byte {
	return append(host.ConsensusStateKey(height), "/pairedParams"...)
}

// GetPairedParams returns the verified CometBFT consensus hash preimage at height.
func GetPairedParams(clientStore storetypes.KVStore, height exported.Height) (*cmtproto.HashedParams, bool) {
	bz := clientStore.Get(pairedParamsKey(height))
	var params cmtproto.HashedParams
	if len(bz) == 0 || params.Unmarshal(bz) != nil {
		return nil, false
	}
	return &params, true
}

func setPairedParams(clientStore storetypes.KVStore, height exported.Height, params *cmtproto.HashedParams) {
	bz, err := params.Marshal()
	if err != nil {
		panic(err)
	}
	clientStore.Set(pairedParamsKey(height), bz)
	if !IsPaired(clientStore) {
		clientStore.Set([]byte(pairedModeKey), []byte{1})
	}
}

// trustedValidators authenticates the set at trusted height + 1. CometBFT's
// general verifier also permits the current set, but ICS-07 requires the next
// one. The Ed25519 projection alone can never authenticate the ML-DSA keys.
func trustedValidators(
	clientStore storetypes.KVStore, header *Header, consState *ConsensusState,
) (*cmttypes.ValidatorSet, *cmtproto.HashedParams, error) {
	vals, err := cmttypes.ValidatorSetFromProto(header.TrustedValidators)
	if err != nil {
		return nil, nil, errorsmod.Wrap(err, "invalid trusted validator set")
	}
	var params *cmtproto.HashedParams
	if IsPaired(clientStore) {
		// Recovery selects a new trusted branch. Leave old packet proof
		// roots intact but never allow them to authorize further updates.
		if floor := clientStore.Get([]byte(pairedRecoveryKey)); floor != nil {
			trusted := bigEndianHeightBytes(header.TrustedHeight)
			if len(floor) != len(trusted) || bytes.Compare(trusted, floor) < 0 {
				return nil, nil, errorsmod.Wrap(ErrInvalidHeaderHeight, "trusted height precedes paired recovery")
			}
		}
		var found bool
		params, found = GetPairedParams(clientStore, header.TrustedHeight)
		if !found || !vals.IsPaired() || !bytes.Equal(vals.Hash(), params.PQNextValidatorsHash) {
			return nil, nil, errorsmod.Wrap(ErrInvalidValidatorSet, "expected the trusted native next validator set")
		}
	} else if vals.IsPaired() {
		return nil, nil, errorsmod.Wrap(ErrInvalidValidatorSet, "missing trusted paired consensus commitment")
	}

	if !bytes.Equal(consState.NextValidatorsHash, vals.HashForHeight(int64(header.TrustedHeight.RevisionHeight)+1)) {
		return nil, nil, errorsmod.Wrap(ErrInvalidValidatorSet, "trusted validators do not match next validators hash")
	}
	return vals, params, nil
}

// verifyDualSignedHeader lets a legacy client catch up after missing the last
// Ed25519 block. Both certificates must sign the very same header. Its legacy
// certificate authenticates ConsensusHash under the existing trust model, and
// the preimage binds the native keys used to check the ML-DSA certificate.
// After the client locks, only the native CometBFT verifier may advance it.
func (cs *ClientState) verifyDualSignedHeader(
	trusted *cmttypes.SignedHeader, trustedVals *cmttypes.ValidatorSet,
	header *cmttypes.SignedHeader, vals *cmttypes.ValidatorSet, now time.Time,
) error {
	if !vals.LegacyCommitEnabled(header.Height) {
		return errorsmod.Wrap(ErrInvalidHeader, "cannot establish paired trust after legacy signing ends")
	}
	if err := header.ValidateValidatorSet(vals); err != nil {
		return fmt.Errorf("invalid native commitments: %w", err)
	}

	// Derive the projection from the native message. Never accept a second
	// block or a separate set of legacy keys supplied by the relayer.
	projected := &cmttypes.SignedHeader{Header: header.Header, Commit: header.Commit.LegacyCommit()}
	projectedVals := vals.Copy()
	projectedVals.Proposer = vals.Proposer.LegacyValidator(header.Height)
	for i, val := range vals.Validators {
		projectedVals.Validators[i] = val.LegacyValidator(header.Height)
	}
	err := light.Verify(trusted, trustedVals, projected, projectedVals,
		cs.TrustingPeriod, now, cs.MaxClockDrift, cs.TrustLevel.ToTendermint())
	if err != nil {
		return fmt.Errorf("invalid legacy certificate: %w", err)
	}
	// The full verifier checks both signatures on every non-absent vote,
	// including nil votes. Only a quorum for this block can authorize the switch.
	if err := vals.VerifyCommit(cs.GetChainID(), header.Commit.BlockID, header.Height, header.Commit); err != nil {
		return fmt.Errorf("invalid dual-signed commit: %w", err)
	}
	return nil
}
