//go:build !legacy

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	sdk "github.com/cosmos/cosmos-sdk/types"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"

	clienttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/02-client/types"
	ibctm "github.com/lfdt-ibc/ibc-go/v11/modules/light-clients/07-tendermint"
	"github.com/lfdt-ibc/ibc-go/v11/testing/simapp"
)

func (o options) validateMode() error {
	if o.enableClient != "" {
		typ, seq, err := clienttypes.ParseClientIdentifier(o.enableClient)
		if err != nil || typ != ibctm.ModuleName || clienttypes.FormatClientIdentifier(typ, seq) != o.enableClient {
			return fmt.Errorf("invalid Tendermint client ID %q", o.enableClient)
		}
	}
	return nil
}

// Simulate a one-client application upgrade. Wait until the selected client
// exists so the host never authorizes an arbitrary client chosen by a relayer.
func enableClient(app *simapp.SimApp, id string) {
	app.SetBeginBlocker(func(ctx sdk.Context) (sdk.BeginBlock, error) {
		if ctx.BlockHeight() >= 5 {
			keeper := app.GetIBCKeeper().ClientKeeper
			store := keeper.ClientStore(ctx, id)
			if !ibctm.PairedUpdatesEnabled(store) {
				if _, found := keeper.GetClientState(ctx, id); found {
					ibctm.EnablePairedUpdates(store)
				}
			}
		}
		return app.BeginBlocker(ctx)
	})
}

func (c *consensus) enablePairing(o options, pv *privval.FilePV, fresh bool) error {
	path := filepath.Join(o.home, "config", "mldsa.key")
	var primary mldsa65.PrivKey
	var err error
	if fresh {
		primary, err = mldsa65.GenPrivKey()
		if err == nil {
			err = os.WriteFile(path, primary.Bytes(), 0o600)
		}
	} else {
		var raw []byte
		raw, err = os.ReadFile(path)
		if err == nil {
			primary, err = mldsa65.NewPrivKeyFromBytes(raw)
		}
	}
	if err != nil {
		return err
	}

	ed, ok := pv.Key.PrivKey.(ed25519.PrivKey)
	if !ok {
		return errors.New("expected an Ed25519 validator at genesis")
	}
	key, err := mldsa65.NewPairedPrivKey(primary, ed, o.sunset)
	if err != nil {
		return err
	}
	pub, ok := key.PubKey().(mldsa65.PairedPubKey)
	if !ok {
		return errors.New("expected paired validator key")
	}
	proof, err := key.ProofOfPossession(o.chainID)
	if err != nil {
		return err
	}
	if !pub.Legacy().Equals(pv.Key.PubKey) || !pub.VerifyProofOfPossession(o.chainID, proof) {
		return errors.New("invalid paired key registration")
	}

	c.params.Validator.PubKeyTypes = []string{ed25519.KeyType, mldsa65.PairedKeyType}
	c.registration.Activation = o.activation
	c.registration.PublicKey = fmt.Sprintf("%X", pub.Bytes()) // includes the sunset
	c.signer = &scheduledSigner{pv: pv, ed: ed, pair: key, activation: o.activation}
	c.app = &scheduledApp{Application: c.app, activation: o.activation, key: pub}
	return nil
}

// Keep the SDK staking identity and power fixed for this single-validator lab.
// Only the consensus key changes, two heights after the ABCI update.
type scheduledApp struct {
	abci.Application
	activation int64
	key        mldsa65.PairedPubKey
}

func (a *scheduledApp) FinalizeBlock(ctx context.Context, req *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	result, err := a.Application.FinalizeBlock(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(result.ValidatorUpdates) != 0 {
		return nil, errors.New("unexpected staking change on single-validator testnet")
	}
	if req.Height == a.activation-2 {
		result.ValidatorUpdates = []abci.ValidatorUpdate{types.TM2PB.NewValidatorUpdate(a.key, 1)}
	}
	return result, nil
}

// Both keys share one persistent FilePV high-water mark. Never reset the
// last-sign state or bypass FilePV's same-height conflict checks on activation.
type scheduledSigner struct {
	mu         sync.Mutex
	pv         *privval.FilePV
	ed         ed25519.PrivKey
	pair       mldsa65.PairedPrivKey
	activation int64
}

func (s *scheduledSigner) GetPubKey() (crypto.PubKey, error) {
	// Consensus identifies us by the stable address. Status projects to
	// Ed25519 while legacy commits are enabled.
	return s.pair.PubKey(), nil
}

func (s *scheduledSigner) selectKey(height int64) {
	if height >= s.activation {
		s.pv.Key.PrivKey = s.pair
	} else {
		s.pv.Key.PrivKey = s.ed
	}
}

func (s *scheduledSigner) SignProposal(chainID string, p *cmtproto.Proposal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selectKey(p.Height)
	return s.pv.SignProposal(chainID, p)
}

func (s *scheduledSigner) SignVote(chainID string, v *cmtproto.Vote) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selectKey(v.Height)
	return s.pv.SignVote(chainID, v)
}
