//go:build !legacy

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	dbm "github.com/cosmos/cosmos-db"
	"github.com/stretchr/testify/require"

	"cosmossdk.io/log/v2"

	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"

	ibctm "github.com/lfdt-ibc/ibc-go/v11/modules/light-clients/07-tendermint"
	ibctesting "github.com/lfdt-ibc/ibc-go/v11/testing"
	"github.com/lfdt-ibc/ibc-go/v11/testing/simapp"
)

func TestScheduledSigning(t *testing.T) {
	o := options{home: t.TempDir(), chainID: "validator-1", activation: 5, sunset: 7}
	require.NoError(t, os.Mkdir(filepath.Join(o.home, "config"), 0o700))
	keyPath, statePath := filepath.Join(o.home, "key"), filepath.Join(o.home, "state")
	pv := privval.GenFilePV(keyPath, statePath)
	pv.Save()
	c := consensus{app: abci.NewBaseApplication(), params: types.DefaultConsensusParams()}
	require.NoError(t, c.enablePairing(o, pv, true))
	pub, err := c.signer.GetPubKey()
	require.NoError(t, err)
	require.Equal(t, pv.Key.Address, pub.Address())

	for h := int64(1); h <= o.sunset; h++ {
		res, err := c.app.FinalizeBlock(t.Context(), &abci.RequestFinalizeBlock{Height: h})
		require.NoError(t, err)
		if h == o.activation-2 {
			require.Equal(t, []abci.ValidatorUpdate{types.TM2PB.NewValidatorUpdate(pub, 1)}, res.ValidatorUpdates)
		} else {
			require.Empty(t, res.ValidatorUpdates)
		}
		vote := &cmtproto.Vote{Height: h, Type: cmtproto.PrecommitType}
		require.NoError(t, c.signer.SignVote(o.chainID, vote))
		signBytes := types.VoteSignBytes(o.chainID, vote)
		if h < o.activation {
			require.Len(t, vote.Signature, ed25519.SignatureSize)
			require.True(t, pv.Key.PubKey.VerifySignature(signBytes, vote.Signature))
		} else {
			require.Len(t, vote.Signature, mldsa65.SignatureSize)
			require.True(t, pub.VerifySignature(signBytes, vote.Signature))
		}
		if h >= o.activation && h < o.sunset {
			require.True(t, pv.Key.PubKey.VerifySignature(signBytes, vote.LegacySignature))
		} else {
			require.Empty(t, vote.LegacySignature)
		}
	}
	restarted := consensus{app: abci.NewBaseApplication(), params: types.DefaultConsensusParams()}
	require.NoError(t, restarted.enablePairing(o, privval.LoadFilePV(keyPath, statePath), false))
	require.Equal(t, c.registration, restarted.registration)
	require.Error(t, restarted.signer.SignVote(o.chainID, &cmtproto.Vote{Height: 4, Type: cmtproto.PrecommitType}))
}

func TestClientPermissionIsScoped(t *testing.T) {
	const id = "07-tendermint-0"
	coord := ibctesting.NewCustomAppCoordinator(t, 2, func() (ibctesting.TestingApp, map[string]json.RawMessage) {
		app := simapp.NewSimApp(log.NewNopLogger(), dbm.NewMemDB(), nil, false, simtestutil.EmptyAppOptions{})
		enableClient(app, id)
		require.NoError(t, app.LoadLatestVersion())
		return app, app.DefaultGenesis()
	})
	a, b := coord.GetChain(ibctesting.GetChainID(1)), coord.GetChain(ibctesting.GetChainID(2))
	first, second := ibctesting.NewPath(a, b).EndpointA, ibctesting.NewPath(a, b).EndpointA
	require.NoError(t, first.CreateClient())
	require.Equal(t, id, first.ClientID)
	require.NoError(t, second.CreateClient())
	keeper := a.App.GetIBCKeeper().ClientKeeper
	require.False(t, ibctm.PairedUpdatesEnabled(keeper.ClientStore(a.GetContext(), id)))
	for a.App.LastBlockHeight() < 5 {
		coord.CommitBlock(a)
	}
	require.True(t, ibctm.PairedUpdatesEnabled(keeper.ClientStore(a.GetContext(), id)))
	require.False(t, ibctm.IsPaired(keeper.ClientStore(a.GetContext(), id)))
	require.False(t, ibctm.PairedUpdatesEnabled(keeper.ClientStore(a.GetContext(), second.ClientID)))
}
