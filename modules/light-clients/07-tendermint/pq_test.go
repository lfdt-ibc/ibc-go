// SPDX-License-Identifier: Apache-2.0

package tendermint_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cometbft/cometbft/crypto/tmhash"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	cmttypes "github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	client "github.com/lfdt-ibc/ibc-go/v11/modules/core/02-client"
	clienttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/02-client/types"
	channeltypesv2 "github.com/lfdt-ibc/ibc-go/v11/modules/core/04-channel/v2/types"
	commitmenttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/23-commitment/types"
	hostv2 "github.com/lfdt-ibc/ibc-go/v11/modules/core/24-host/v2"
	"github.com/lfdt-ibc/ibc-go/v11/modules/core/exported"
	ibctm "github.com/lfdt-ibc/ibc-go/v11/modules/light-clients/07-tendermint"
	ibctesting "github.com/lfdt-ibc/ibc-go/v11/testing"
	mockv2 "github.com/lfdt-ibc/ibc-go/v11/testing/mock/v2"
)

func TestPairedConsensusTransition(t *testing.T) {
	chain := ibctesting.NewCoordinator(t, 1).GetChain(ibctesting.GetChainID(1))
	ctx := chain.GetContext()
	keeper := chain.App.GetIBCKeeper().ClientKeeper
	ed := ed25519.GenPrivKey()
	paired, other := pairedKey(t, ed), pairedKey(t, ed)

	// Both clients start with exactly the same pre-upgrade 07-tendermint state.
	start := signedHeader(t, 3, 2, ed, ed, ed)
	native, legacy := newPQClient(t, chain, start), newPQClient(t, chain, start)
	store := keeper.ClientStore(ctx, native)
	require.False(t, ibctm.IsPaired(store))

	// Height 4 authenticates the upcoming native set using the last Ed25519 commit.
	bridge := signedHeader(t, 4, 3, ed, paired, ed)
	require.Error(t, keeper.UpdateClient(ctx, native, bridge))
	require.False(t, ibctm.PairedUpdatesEnabled(store))
	ibctm.EnablePairedUpdates(store)
	require.True(t, ibctm.PairedUpdatesEnabled(store))
	badBridge := signedHeader(t, 4, 3, ed, paired, ed)
	badBridge.HashedParams.PQNextValidatorsHash[0] ^= 1
	require.Error(t, badBridge.ValidateBasic())
	require.Error(t, keeper.UpdateClient(ctx, native, badBridge))
	require.False(t, ibctm.IsPaired(store))
	require.NoError(t, keeper.UpdateClient(ctx, native, bridge))
	require.True(t, ibctm.IsPaired(store))
	params, found := ibctm.GetPairedParams(store, bridge.GetHeight())
	require.True(t, found)
	require.Equal(t, bridge.HashedParams, params)

	first := signedHeader(t, 5, 4, paired, other, paired)
	require.Len(t, first.Commit.Signatures[0].Signature, mldsa65.SignatureSize)
	require.Len(t, first.Commit.Signatures[0].LegacySignature, ed25519.SignatureSize)
	projected := legacyHeader(t, first, start.ValidatorSet)
	require.NoError(t, projected.ValidateBasic())
	require.Error(t, keeper.UpdateClient(ctx, native, projected))
	projected.TrustedValidators = first.TrustedValidators
	require.Error(t, keeper.UpdateClient(ctx, native, projected))
	projected.TrustedValidators = start.ValidatorSet
	projected.TrustedHeight = clienttypes.NewHeight(1, 3)
	require.NoError(t, keeper.UpdateClient(ctx, legacy, projected))
	require.Error(t, keeper.UpdateClient(ctx, native, projected))

	// The alternate key is bound to the same Ed25519 identity and voting power.
	// Check both adjacent verification and skipping with a substituted trusted set.
	wrong := signedHeader(t, 5, 4, other, other, paired)
	require.Equal(t, first.Header.ValidatorsHash, wrong.Header.ValidatorsHash)
	require.NotEqual(t, first.HashedParams.PQValidatorsHash, wrong.HashedParams.PQValidatorsHash)
	require.Error(t, keeper.UpdateClient(ctx, native, wrong))
	require.Error(t, keeper.UpdateClient(ctx, native, signedHeader(t, 7, 4, other, other, other)))
	require.Error(t, keeper.UpdateClient(ctx, native, signedHeader(t, 7, 3, other, other, ed)))

	tampered := signedHeader(t, 5, 4, paired, paired, paired)
	tampered.Commit.Signatures[0].Signature[0] ^= 1
	require.Error(t, keeper.UpdateClient(ctx, native, tampered))
	require.Equal(t, bridge.GetHeight(), keeper.GetClientLatestHeight(ctx, native))
	require.NoError(t, keeper.UpdateClient(ctx, native, first))

	// A skip over a key rotation must use the next native set, even though the
	// current and next sets have the same projected Ed25519 validator hash.
	require.Error(t, keeper.UpdateClient(ctx, native, signedHeader(t, 8, 5, paired, paired, paired)))
	before := signedHeader(t, 8, 5, other, other, other)
	require.NoError(t, keeper.UpdateClient(ctx, native, before))
	require.NoError(t, keeper.UpdateClient(ctx, legacy, legacyHeader(t, before, start.ValidatorSet)))
	after := signedHeader(t, 9, 8, other, other, other)
	require.Empty(t, after.Commit.Signatures[0].LegacySignature)
	require.NoError(t, keeper.UpdateClient(ctx, native, after))
	require.Error(t, keeper.UpdateClient(ctx, legacy, after))
	require.Equal(t, after.GetHeight(), keeper.GetClientLatestHeight(ctx, native))
	require.Equal(t, before.GetHeight(), keeper.GetClientLatestHeight(ctx, legacy))
	require.False(t, ibctm.IsPaired(keeper.ClientStore(ctx, legacy)))

	// Expiration must remove the native parameters for the pruned height.
	state, found := keeper.GetClientState(ctx, native)
	require.True(t, found)
	expired := ctx.WithBlockTime(bridge.GetTime().Add(trustingPeriod))
	require.Equal(t, 2, ibctm.PruneAllExpiredConsensusStates(expired, store, chain.Codec, state.(*ibctm.ClientState)))
	_, found = ibctm.GetPairedParams(store, bridge.GetHeight())
	require.False(t, found)
	require.True(t, ibctm.IsPaired(store))

	// Rebuilding the host from genesis must preserve its native trust path.
	restored := ibctesting.NewCoordinator(t, 1).GetChain(ibctesting.GetChainID(1))
	rctx := restored.GetContext()
	rk := restored.App.GetIBCKeeper().ClientKeeper
	client.InitGenesis(rctx, rk, client.ExportGenesis(ctx, keeper))
	require.True(t, ibctm.IsPaired(rk.ClientStore(rctx, native)))
	require.True(t, ibctm.PairedUpdatesEnabled(rk.ClientStore(rctx, native)))
	require.False(t, ibctm.IsPaired(rk.ClientStore(rctx, legacy)))
	require.NoError(t, rk.UpdateClient(rctx, native, signedHeader(t, 10, 9, other, other, other)))
}

func TestPairedLateTransition(t *testing.T) {
	chain := ibctesting.NewCoordinator(t, 1).GetChain(ibctesting.GetChainID(1))
	ctx := chain.GetContext()
	keeper := chain.App.GetIBCKeeper().ClientKeeper
	ed := ed25519.GenPrivKey()
	paired := pairedKey(t, ed)
	start := signedHeader(t, 3, 2, ed, ed, ed)
	id := newPQClient(t, chain, start)
	store := keeper.ClientStore(ctx, id)
	require.Error(t, keeper.UpdateClient(ctx, id, signedHeader(t, 7, 3, paired, paired, ed)))
	ibctm.EnablePairedUpdates(store)
	for _, tc := range []struct {
		name   string
		tamper func(*cmtproto.CommitSig)
	}{
		{"corrupt Ed25519", func(sig *cmtproto.CommitSig) { sig.LegacySignature[0] ^= 1 }},
		{"missing Ed25519", func(sig *cmtproto.CommitSig) { sig.LegacySignature = nil }},
		{"corrupt ML-DSA", func(sig *cmtproto.CommitSig) { sig.Signature[0] ^= 1 }},
		{"missing ML-DSA", func(sig *cmtproto.CommitSig) { sig.Signature = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := signedHeader(t, 7, 3, paired, paired, ed)
			tc.tamper(&h.Commit.Signatures[0])
			require.Error(t, keeper.UpdateClient(ctx, id, h))
			require.False(t, ibctm.IsPaired(store))
			require.Equal(t, start.GetHeight(), keeper.GetClientLatestHeight(ctx, id))
		})
	}
	require.Error(t, keeper.UpdateClient(ctx, id, signedHeader(t, 9, 3, paired, paired, ed)))
	require.NoError(t, keeper.UpdateClient(ctx, id, signedHeader(t, 7, 3, paired, paired, ed)))
	require.True(t, ibctm.IsPaired(store))
	require.NoError(t, keeper.UpdateClient(ctx, id, signedHeader(t, 10, 7, paired, paired, paired)))
}

func TestPairedMisbehaviour(t *testing.T) {
	chain := ibctesting.NewCoordinator(t, 1).GetChain(ibctesting.GetChainID(1))
	ctx := chain.GetContext()
	keeper := chain.App.GetIBCKeeper().ClientKeeper
	ed := ed25519.GenPrivKey()
	paired := pairedKey(t, ed)
	start := signedHeader(t, 3, 2, ed, ed, ed)
	id := newPQClient(t, chain, start)
	bridge := signedHeader(t, 4, 3, ed, paired, ed)
	// A legacy relayer won the race to publish the transition height.
	ibctm.EnablePairedUpdates(keeper.ClientStore(ctx, id))
	require.NoError(t, keeper.UpdateClient(ctx, id, legacyHeader(t, bridge, start.ValidatorSet)))
	require.False(t, ibctm.IsPaired(keeper.ClientStore(ctx, id)))
	require.NoError(t, keeper.UpdateClient(ctx, id, bridge))
	require.True(t, ibctm.IsPaired(keeper.ClientStore(ctx, id)))

	first := signedHeader(t, 5, 4, paired, paired, paired)
	fork := signedHeader(t, 5, 4, paired, pairedKey(t, ed), paired)
	require.Equal(t, first.ConsensusState(), fork.ConsensusState())
	require.NotEqual(t, first.Header.ConsensusHash, fork.Header.ConsensusHash)
	projection := legacyHeader(t, fork, start.ValidatorSet)
	projection.TrustedHeight = clienttypes.NewHeight(1, 3)
	for _, evidence := range []*ibctm.Misbehaviour{
		ibctm.NewMisbehaviour(id, first, projection),
		ibctm.NewMisbehaviour(id, projection, first),
	} {
		require.NoError(t, evidence.ValidateBasic())
		require.Error(t, keeper.UpdateClient(ctx, id, evidence))
		require.Equal(t, exported.Active, keeper.GetClientStatus(ctx, id))
	}
	evidence := ibctm.NewMisbehaviour(id, first, fork)
	require.NoError(t, evidence.ValidateBasic())
	require.NoError(t, keeper.UpdateClient(ctx, id, evidence))
	require.Equal(t, exported.Frozen, keeper.GetClientStatus(ctx, id))

	// Recovery must preserve the mode and copy the substitute's native anchor.
	substitute := newPQClient(t, chain, start)
	require.NoError(t, keeper.UpdateClient(ctx, substitute, legacyHeader(t, bridge, start.ValidatorSet)))
	require.NoError(t, keeper.UpdateClient(ctx, substitute, legacyHeader(t, first, start.ValidatorSet)))
	require.Error(t, keeper.RecoverClient(ctx, id, substitute))
	ibctm.EnablePairedUpdates(keeper.ClientStore(ctx, substitute))
	require.Error(t, keeper.UpdateClient(ctx, substitute, bridge))
	replacement := pairedKey(t, ed)
	require.NoError(t, keeper.UpdateClient(ctx, substitute, signedHeader(t, 5, 4, replacement, replacement, ed)))
	require.NoError(t, keeper.RecoverClient(ctx, id, substitute))
	// A still-unexpired native checkpoint of the frozen subject must not
	// authorize a skip past the substitute, even with the same Ed25519 key.
	require.Error(t, keeper.UpdateClient(ctx, id, signedHeader(t, 6, 4, paired, paired, paired)))
	require.Equal(t, exported.Active, keeper.GetClientStatus(ctx, id))
	require.NoError(t, keeper.UpdateClient(ctx, id, signedHeader(t, 6, 5, replacement, replacement, replacement)))
	// Receiving conflicting headers one at a time must also freeze the client.
	require.NoError(t, keeper.UpdateClient(ctx, id, signedHeader(t, 6, 5, replacement, pairedKey(t, ed), replacement)))
	require.Equal(t, exported.Frozen, keeper.GetClientStatus(ctx, id))

	// An expired legacy subject must opt in before receiving native state.
	legacy := newPQClient(t, chain, start)
	expired := ctx.WithBlockTime(start.GetTime().Add(trustingPeriod))
	require.Equal(t, exported.Expired, keeper.GetClientStatus(expired, legacy))
	require.Error(t, keeper.RecoverClient(expired, legacy, substitute))
	ibctm.EnablePairedUpdates(keeper.ClientStore(expired, legacy))
	require.NoError(t, keeper.RecoverClient(expired, legacy, substitute))
	require.True(t, ibctm.IsPaired(keeper.ClientStore(expired, legacy)))
}

func TestPairedV2PacketProof(t *testing.T) {
	coord := ibctesting.NewCoordinator(t, 1)
	receiver := coord.GetChain(ibctesting.GetChainID(1))
	ed := ed25519.GenPrivKey()
	paired := pairedKey(t, ed)
	val := cmttypes.NewValidator(ed.PubKey(), 1)
	sender := ibctesting.NewTestChainWithValSet(t, coord, chainIDRevision1,
		cmttypes.NewValidatorSet([]*cmttypes.Validator{val}),
		map[string]cmttypes.PrivValidator{val.Address.String(): cmttypes.NewMockPVWithParams(ed, false, false)})
	coord.Chains[sender.ChainID] = sender
	path := ibctesting.NewPath(sender, receiver)
	path.SetupV2()
	packet, err := path.EndpointA.MsgSendPacket(sender.GetTimeoutTimestampSecs(), mockv2.NewMockPayload(mockv2.PortIDA, mockv2.PortIDB))
	require.NoError(t, err)

	// Keep the packet in flight while transitioning the existing client. Sign
	// the simapp's committed roots with the bridge and then the native key.
	ibc := receiver.App.GetIBCKeeper()
	id := packet.DestinationClient
	ibctm.EnablePairedUpdates(ibc.ClientKeeper.ClientStore(receiver.GetContext(), id))
	for _, key := range []crypto.PrivKey{ed, paired} {
		coord.CommitBlock(sender)
		block, err := cmttypes.HeaderFromProto(sender.LatestCommittedHeader.Header)
		require.NoError(t, err)
		header := signedHeaderForBlock(t, block, block.Height-1, key, paired, key)
		require.NoError(t, ibc.ClientKeeper.UpdateClient(receiver.GetContext(), id, header))
	}
	ctx := receiver.GetContext()
	require.True(t, ibctm.IsPaired(ibc.ClientKeeper.ClientStore(ctx, id)))
	proof, proofHeight := sender.QueryProof(hostv2.PacketCommitmentKey(packet.SourceClient, packet.Sequence))
	require.Equal(t, proofHeight, ibc.ClientKeeper.GetClientLatestHeight(ctx, id))
	signer := receiver.SenderAccount.GetAddress().String()
	wrong := packet
	wrong.TimeoutTimestamp++
	_, err = ibc.ChannelKeeperV2.RecvPacket(ctx, channeltypesv2.NewMsgRecvPacket(wrong, proof, proofHeight, signer))
	require.ErrorIs(t, err, commitmenttypes.ErrInvalidProof)
	require.False(t, ibc.ChannelKeeperV2.HasPacketReceipt(ctx, id, packet.Sequence))
	result, err := ibc.ChannelKeeperV2.RecvPacket(ctx, channeltypesv2.NewMsgRecvPacket(packet, proof, proofHeight, signer))
	require.NoError(t, err)
	require.Equal(t, channeltypesv2.SUCCESS, result.Result)
	require.True(t, ibc.ChannelKeeperV2.HasPacketReceipt(ctx, id, packet.Sequence))
	ack := channeltypesv2.Acknowledgement{AppAcknowledgements: [][]byte{mockv2.MockRecvPacketResult.Acknowledgement}}
	require.Equal(t, channeltypesv2.CommitAcknowledgement(ack), ibc.ChannelKeeperV2.GetPacketAcknowledgement(ctx, id, packet.Sequence))
}

func newPQClient(t *testing.T, chain *ibctesting.TestChain, start *ibctm.Header) string {
	t.Helper()
	state := ibctm.NewClientState(chainIDRevision1, ibctm.DefaultTrustLevel, trustingPeriod, ubdPeriod, maxClockDrift,
		clienttypes.NewHeight(1, uint64(start.Header.Height)), commitmenttypes.GetSDKSpecs(), upgradePath)
	id, err := chain.App.GetIBCKeeper().ClientKeeper.CreateClient(chain.GetContext(), exported.Tendermint,
		chain.Codec.MustMarshal(state), chain.Codec.MustMarshal(start.ConsensusState()))
	require.NoError(t, err)
	return id
}

func pairedKey(t *testing.T, legacy ed25519.PrivKey) mldsa65.PairedPrivKey {
	t.Helper()
	primary, err := mldsa65.GenPrivKey()
	require.NoError(t, err)
	key, err := mldsa65.NewPairedPrivKey(primary, legacy, 9)
	require.NoError(t, err)
	return key
}

func signedHeader(t *testing.T, h, trusted int64, current, next, trustedNext crypto.PrivKey) *ibctm.Header {
	t.Helper()
	header := cmttypes.Header{
		Version: cmtversion.Consensus{Block: version.BlockProtocol},
		ChainID: chainIDRevision1,
		Height:  h,
		Time:    time.Date(2020, 1, 1, 0, 0, int(h), 0, time.UTC),
		AppHash: tmhash.Sum([]byte{byte(h)}),
	}
	return signedHeaderForBlock(t, header, trusted, current, next, trustedNext)
}

func signedHeaderForBlock(t *testing.T, header cmttypes.Header, trusted int64, current, next, trustedNext crypto.PrivKey) *ibctm.Header {
	t.Helper()
	vals := func(key crypto.PrivKey) *cmttypes.ValidatorSet {
		return cmttypes.NewValidatorSet([]*cmttypes.Validator{cmttypes.NewValidator(key.PubKey(), 1)})
	}
	set, nextSet := vals(current), vals(next)
	params := cmttypes.DefaultConsensusParams()
	hp := params.HashedParams(set, nextSet)
	header.ValidatorsHash = set.HashForHeight(header.Height)
	header.NextValidatorsHash = nextSet.HashForHeight(header.Height + 1)
	header.ConsensusHash = params.Hash()
	header.ProposerAddress = current.PubKey().Address()
	if hp != nil {
		header.ConsensusHash = cmttypes.HashConsensusParams(hp)
	}
	signed, err := ibctesting.CommitHeader(header, set, map[string]cmttypes.PrivValidator{
		header.ProposerAddress.String(): cmttypes.NewMockPVWithParams(current, false, false),
	})
	require.NoError(t, err)
	signed.HashedParams = hp
	vs, err := set.ToProto()
	require.NoError(t, err)
	tv, err := vals(trustedNext).ToProto()
	require.NoError(t, err)
	update := &ibctm.Header{
		SignedHeader:      signed,
		ValidatorSet:      vs,
		TrustedValidators: tv,
		TrustedHeight:     clienttypes.NewHeight(1, uint64(trusted)),
	}
	require.NoError(t, update.ValidateBasic())
	return update
}

func legacyHeader(t *testing.T, native *ibctm.Header, legacy *cmtproto.ValidatorSet) *ibctm.Header {
	t.Helper()
	commit, err := cmttypes.CommitFromProto(native.Commit)
	require.NoError(t, err)
	return &ibctm.Header{
		SignedHeader:      &cmtproto.SignedHeader{Header: native.Header, Commit: commit.LegacyCommit().ToProto()},
		ValidatorSet:      legacy,
		TrustedValidators: legacy,
		TrustedHeight:     native.TrustedHeight,
	}
}
