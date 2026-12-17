// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	sdk "github.com/cosmos/cosmos-sdk/types"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	rpcclient "github.com/cometbft/cometbft/rpc/client"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	clienttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/02-client/types"
	channeltypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/04-channel/types"
	commitmenttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/23-commitment/types"
	host "github.com/lfdt-ibc/ibc-go/v11/modules/core/24-host"
	ibctm "github.com/lfdt-ibc/ibc-go/v11/modules/light-clients/07-tendermint"
	ibctesting "github.com/lfdt-ibc/ibc-go/v11/testing"
)

type chain struct {
	id, addr, url, hermes      string
	rpc                        *rpchttp.HTTP
	key                        *secp256k1.PrivKey
	app                        ibctesting.TestingApp
	sequence                   uint64
	lastTx, activation, sunset int64
}

type endpoint struct {
	chain                 *chain
	peer                  *endpoint
	client, conn, channel string
	trusted               int64
	native, locked        bool
}

func newChain(app ibctesting.TestingApp, home, hermes, id string, port int, activation, sunset int64) (*chain, error) {
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	rpc, err := rpchttp.NewWithTimeout(url, "/websocket", 15)
	if err != nil {
		return nil, err
	}
	c := &chain{app: app, id: id, url: url, rpc: rpc, hermes: hermes, activation: activation, sunset: sunset}
	if _, err = c.wait(4); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(home, id, "relayer.key"))
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != secp256k1.PrivKeySize {
		return nil, fmt.Errorf("invalid relayer key for %s", id)
	}
	c.key = &secp256k1.PrivKey{Key: key}
	c.addr = sdk.AccAddress(c.key.PubKey().Address()).String()
	return c, nil
}

func (c *chain) wait(minHeight int64) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var h int64
	for {
		s, err := c.rpc.Status(ctx)
		if err == nil {
			if s.NodeInfo.Network != c.id {
				return 0, fmt.Errorf("wrong chain on %s: %q", c.url, s.NodeInfo.Network)
			}
			h = s.SyncInfo.LatestBlockHeight
			if h >= minHeight {
				return h, nil
			}
		}
		select {
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
			return 0, fmt.Errorf("%s stalled at %d waiting for %d: %w", c.id, h, minHeight, err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (c *chain) tx(msgs ...sdk.Msg) (*abci.ExecTxResult, error) {
	cfg := c.app.GetTxConfig()
	// The driver only signs with the disposable genesis account. The PRNG
	// supplies mock memo characters, never keys or signatures.
	tx, err := simtestutil.GenSignedMockTx(rand.New(rand.NewSource(int64(c.sequence))), cfg, msgs, nil, 10_000_000, c.id, []uint64{0}, []uint64{c.sequence}, c.key)
	if err != nil {
		return nil, err
	}
	bz, err := cfg.TxEncoder()(tx)
	if err != nil {
		return nil, err
	}
	res, err := c.rpc.BroadcastTxCommit(context.Background(), bz)
	if err != nil {
		return nil, fmt.Errorf("%s %T broadcast: %w", c.id, msgs[0], err)
	}
	if res.CheckTx.Code != 0 {
		return nil, fmt.Errorf("%s %T check_tx (%d): %s", c.id, msgs[0], res.CheckTx.Code, res.CheckTx.Log)
	}
	if res.TxResult.Code != 0 {
		return nil, fmt.Errorf("%s %T deliver_tx (%d): %s", c.id, msgs[0], res.TxResult.Code, res.TxResult.Log)
	}
	c.lastTx = res.Height
	c.sequence++
	log.Printf("TX %s height=%d %T hash=%X", c.id, res.Height, msgs[0], res.Hash)
	return &res.TxResult, nil
}

func (c *chain) query(key []byte, h int64, prove bool) (*abci.ResponseQuery, error) {
	res, err := c.rpc.ABCIQueryWithOptions(context.Background(), "/store/ibc/key", key, rpcclient.ABCIQueryOptions{Height: h, Prove: prove})
	if err != nil {
		return nil, err
	}
	if res.Response.Code != 0 || (h != 0 && res.Response.Height != h) {
		return nil, fmt.Errorf("%s query %q height=%d got height=%d code=%d %s", c.id, key, h, res.Response.Height, res.Response.Code, res.Response.Log)
	}
	return &res.Response, nil
}

func (c *chain) value(key []byte) ([]byte, error) {
	res, err := c.query(key, 0, false)
	if err != nil {
		return nil, err
	}
	return res.Value, nil
}

func (e *endpoint) create() error {
	src := e.peer.chain
	h, err := src.wait(4)
	if err != nil {
		return err
	}
	h--
	if src.activation > 0 && h >= src.activation-1 {
		return fmt.Errorf("%s is already at activation", src.id)
	}
	r, err := src.rpc.Commit(context.Background(), &h)
	if err != nil {
		return err
	}
	if err = r.ValidateBasic(src.id); err != nil {
		return err
	}
	header := ibctm.Header{SignedHeader: r.ToProto()}
	state := ibctm.NewClientState(src.id, ibctm.DefaultTrustLevel, ibctesting.TrustingPeriod, ibctesting.UnbondingPeriod, ibctesting.MaxClockDrift, clienttypes.NewHeight(1, uint64(h)), commitmenttypes.GetSDKSpecs(), ibctesting.UpgradePath)
	msg, err := clienttypes.NewMsgCreateClient(state, header.ConsensusState(), e.chain.addr)
	if err != nil {
		return err
	}
	res, err := e.chain.tx(msg)
	if err != nil {
		return err
	}
	e.trusted = h
	e.client, err = ibctesting.ParseClientIDFromEvents(res.Events)
	return err
}

func (e *endpoint) relay(action string, h int64, packet, ack []byte, msg sdk.Msg) error {
	req := map[string]any{"action": action, "rpc": e.peer.chain.url, "chain_id": e.peer.chain.id, "client_id": e.client, "signer": e.chain.addr, "trusted": e.trusted, "target": h, "native": e.native, "trusted_native": e.locked, "packet": hex.EncodeToString(packet), "ack": hex.EncodeToString(ack)}
	input, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.chain.hermes) //nolint:gosec // The operator selects the executable with --hermes. RPC data goes only to stdin.
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("hermes %s for %s at %d: %w", action, e.pathID(), h, err)
	}
	wire, err := hex.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return err
	}
	return e.chain.app.AppCodec().Unmarshal(wire, msg)
}

func (e *endpoint) update(h int64) error {
	if h <= e.trusted {
		return fmt.Errorf("invalid update from %d to %d", e.trusted, h)
	}
	var msg clienttypes.MsgUpdateClient
	if err := e.relay("update", h, nil, nil, &msg); err != nil {
		return err
	}
	if msg.Signer != e.chain.addr || msg.ClientId != e.client || msg.ClientMessage == nil {
		return fmt.Errorf("unexpected client update for %s", e.pathID())
	}
	var header ibctm.Header
	if err := header.Unmarshal(msg.ClientMessage.Value); err != nil {
		return err
	}
	if err := header.ValidateBasic(); err != nil {
		return fmt.Errorf("hermes header: %w", err)
	}
	src := e.peer.chain
	if header.Header.ChainID != src.id || header.Header.Height != h || header.TrustedHeight != clienttypes.NewHeight(1, uint64(e.trusted)) || len(header.Commit.Signatures) != 1 {
		return fmt.Errorf("wrong header for %s", e.pathID())
	}
	sig := header.Commit.Signatures[0]
	wantNative := e.native && src.activation > 0 && h >= src.activation-1
	wantSig, wantLegacy := ed25519.SignatureSize, 0
	if wantNative && h >= src.activation {
		wantSig = mldsa65.SignatureSize
		if src.sunset == 0 || h < src.sunset {
			wantLegacy = ed25519.SignatureSize
		}
	}
	if (header.HashedParams != nil) != wantNative || len(sig.Signature) != wantSig || len(sig.LegacySignature) != wantLegacy {
		return fmt.Errorf("unexpected certificate for %s at %d: preimage=%t signature=%d legacy=%d", src.id, h, header.HashedParams != nil, len(sig.Signature), len(sig.LegacySignature))
	}
	if _, err := e.chain.tx(&msg); err != nil {
		return err
	}
	mode, err := e.chain.value(host.FullClientKey(e.client, []byte("pairedConsensus")))
	if err != nil {
		return err
	}
	if (len(mode) > 0) != wantNative {
		return fmt.Errorf("unexpected on-chain client mode on %s", e.pathID())
	}
	log.Printf("UPDATE %s <- %s trusted=%d height=%d native=%t signature=%d legacy=%d", e.pathID(), src.id, e.trusted, h, wantNative, wantSig, wantLegacy)
	e.trusted, e.locked = h, wantNative
	return nil
}

// Header H authenticates the app state committed after block H-1. Use the
// canonical commit and never allow a proof from before the sending transaction.
func (e *endpoint) advance() (clienttypes.Height, error) {
	src := e.peer.chain
	tip, err := src.wait(max(src.lastTx+2, e.trusted+2))
	if err != nil {
		return clienttypes.Height{}, err
	}
	h := tip - 1
	if err = e.update(h); err != nil {
		return clienttypes.Height{}, err
	}
	return clienttypes.NewHeight(1, uint64(h)), nil
}

func (e *endpoint) proof(key []byte) ([]byte, clienttypes.Height, error) {
	height, err := e.advance()
	if err != nil {
		return nil, height, err
	}
	r, err := e.peer.chain.query(key, int64(height.RevisionHeight)-1, true)
	if err != nil {
		return nil, height, err
	}
	proof, err := commitmenttypes.ConvertProofs(r.ProofOps)
	if err != nil {
		return nil, height, err
	}
	bz, err := proof.Marshal()
	return bz, height, err
}

func (e *endpoint) packetMsg(packet channeltypes.Packet, ack []byte) (sdk.Msg, clienttypes.Height, error) {
	h, err := e.advance()
	if err != nil {
		return nil, h, err
	}
	raw, err := packet.Marshal()
	if err != nil {
		return nil, h, err
	}
	action := "recv"
	var msg sdk.Msg = &channeltypes.MsgRecvPacket{}
	if ack != nil {
		action = "ack"
		msg = &channeltypes.MsgAcknowledgement{}
	}
	if err = e.relay(action, int64(h.RevisionHeight), raw, ack, msg); err != nil {
		return nil, h, err
	}
	return msg, h, nil
}
