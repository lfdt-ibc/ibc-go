// SPDX-License-Identifier: Apache-2.0

//go:build !test_e2e

package transfer

import (
	"context"
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	"github.com/cosmos/interchaintest/v11/chain/cosmos"
	"github.com/cosmos/interchaintest/v11/ibc"
	test "github.com/cosmos/interchaintest/v11/testutil"
	testifysuite "github.com/stretchr/testify/suite"

	cryptocodec "github.com/cosmos/cosmos-sdk/crypto/codec"
	consensustypes "github.com/cosmos/cosmos-sdk/x/consensus/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
	stakingtypes "github.com/cosmos/cosmos-sdk/x/staking/types"

	cmtcrypto "github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cometbft/cometbft/crypto/secp256k1eth"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/privval"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/lfdt-ibc/ibc-go/e2e/testsuite"
	"github.com/lfdt-ibc/ibc-go/e2e/testsuite/query"
	"github.com/lfdt-ibc/ibc-go/e2e/testvalues"
)

const (
	validatorKeyName         = "validator"
	privValidatorKeyFilePath = "config/priv_validator_key.json"
	numValidatorsPerChain    = 4
)

func TestConsensusKeyRotationTestSuite(t *testing.T) {
	testifysuite.Run(t, new(ConsensusKeyRotationTestSuite))
}

// ConsensusKeyRotationTestSuite tests that transfers keep relaying after validators rotate their
// consensus keys with MsgRotateConsPubKey. Rotations and the consensus params they require cannot
// be undone, so every test runs on its own chains.
type ConsensusKeyRotationTestSuite struct {
	transferTester
}

// setupChains starts the chains for a single test. Tests call it after any skip so that skipped
// tests do not start networks.
func (s *ConsensusKeyRotationTestSuite) setupChains(ctx context.Context) {
	s.SetupChains(ctx, 2, nil, withNumValidatorsFn(numValidatorsPerChain))
}

func (s *ConsensusKeyRotationTestSuite) TestMsgTransfer_SingleValidatorConsensusKeyRotation() {
	ctx := s.T().Context()
	s.setupChains(ctx)
	chainA, _ := s.GetChains()
	cosmosChainA := s.toCosmosChain(chainA)

	s.assertTransfersRelayedAcrossRotation(ctx, func() {
		s.rotateConsensusKey(ctx, cosmosChainA, cosmosChainA.Validators[0], ed25519.GenPrivKey())
	})
}

func (s *ConsensusKeyRotationTestSuite) TestMsgTransfer_SingleValidatorMlDsa65ConsensusKeyRotation() {
	s.T().Skip("hermes cannot parse ml_dsa_65 in the validator pub_key_types consensus param, nor commits containing ml-dsa-65 signatures")

	ctx := s.T().Context()
	s.setupChains(ctx)
	chainA, _ := s.GetChains()
	cosmosChainA := s.toCosmosChain(chainA)

	s.assertTransfersRelayedAcrossRotation(ctx, func() {
		s.allowConsensusPubKeyType(ctx, cosmosChainA, s.CreateUserOnChainA(ctx, testvalues.StartingTokenAmount), mldsa65.KeyType)

		privKey, err := mldsa65.GenPrivKey()
		s.Require().NoError(err)
		s.rotateConsensusKey(ctx, cosmosChainA, cosmosChainA.Validators[0], privKey)
	})
}

func (s *ConsensusKeyRotationTestSuite) TestMsgTransfer_SingleValidatorSecp256k1EthConsensusKeyRotation() {
	s.T().Skip("hermes cannot parse secp256k1eth in the validator pub_key_types consensus param, nor commits containing secp256k1eth signatures")

	ctx := s.T().Context()
	s.setupChains(ctx)
	chainA, _ := s.GetChains()
	cosmosChainA := s.toCosmosChain(chainA)

	s.assertTransfersRelayedAcrossRotation(ctx, func() {
		s.allowConsensusPubKeyType(ctx, cosmosChainA, s.CreateUserOnChainA(ctx, testvalues.StartingTokenAmount), secp256k1eth.KeyType)
		s.rotateConsensusKey(ctx, cosmosChainA, cosmosChainA.Validators[0], secp256k1eth.GenPrivKey())
	})
}

func (s *ConsensusKeyRotationTestSuite) TestMsgTransfer_FullValidatorSetConsensusKeyRotation() {
	s.T().Skip("hermes cannot update a client from a trusted height whose validator set shares no validators with the target header after a full consensus key rotation")

	ctx := s.T().Context()
	s.setupChains(ctx)
	_, chainB := s.GetChains()
	cosmosChainB := s.toCosmosChain(chainB)

	s.assertTransfersRelayedAcrossRotation(ctx, func() {
		for _, validator := range cosmosChainB.Validators {
			s.rotateConsensusKey(ctx, cosmosChainB, validator, ed25519.GenPrivKey())
		}
	})
}

// assertTransfersRelayedAcrossRotation sends a transfer from chainA to chainB with the relayer stopped,
// performs the rotation, and then asserts that the relayer delivers the pending packet and a
// return transfer from chainB to chainA. The counterparty clients are therefore updated from a
// trusted validator set that predates the rotation to one that includes the rotated keys.
func (s *ConsensusKeyRotationTestSuite) assertTransfersRelayedAcrossRotation(ctx context.Context, rotate func()) {
	t := s.T()
	testName := t.Name()

	chainA, chainB := s.GetChains()

	s.CreatePaths(ibc.DefaultClientOpts(), s.TransferChannelOptions(), testName)
	relayer := s.GetRelayerForTest(testName)
	channelA := s.GetChannelBetweenChains(testName, chainA, chainB)

	chainADenom := chainA.Config().Denom
	chainBIBCToken := testsuite.GetIBCToken(chainADenom, channelA.Counterparty.PortID, channelA.Counterparty.ChannelID)

	chainAWallet := s.CreateUserOnChainA(ctx, testvalues.StartingTokenAmount)
	chainAAddress := chainAWallet.FormattedAddress()

	chainBWallet := s.CreateUserOnChainB(ctx, testvalues.StartingTokenAmount)
	chainBAddress := chainBWallet.FormattedAddress()

	t.Run("transfer from chainA to chainB before rotation", func(t *testing.T) {
		transferTxResp := s.Transfer(ctx, chainA, chainAWallet, channelA.PortID, channelA.ChannelID, testvalues.DefaultTransferAmount(chainADenom), chainAAddress, chainBAddress, s.GetTimeoutHeight(ctx, chainB), 0, "")
		s.AssertTxSuccess(transferTxResp)
	})

	t.Run("rotate consensus keys", func(t *testing.T) {
		rotate()
	})

	t.Run("start relayer", func(t *testing.T) {
		s.StartRelayer(relayer, testName)
	})

	t.Run("packet sent before rotation is relayed", func(t *testing.T) {
		s.AssertPacketRelayed(ctx, chainA, channelA.PortID, channelA.ChannelID, 1)

		actualBalance, err := query.Balance(ctx, chainB, chainBAddress, chainBIBCToken.IBCDenom())
		s.Require().NoError(err)
		s.Require().Equal(testvalues.IBCTransferAmount, actualBalance.Int64())
	})

	t.Run("transfer from chainB to chainA after rotation", func(t *testing.T) {
		transferTxResp := s.Transfer(ctx, chainB, chainBWallet, channelA.Counterparty.PortID, channelA.Counterparty.ChannelID, testvalues.DefaultTransferAmount(chainBIBCToken.IBCDenom()), chainBAddress, chainAAddress, s.GetTimeoutHeight(ctx, chainA), 0, "")
		s.AssertTxSuccess(transferTxResp)
	})

	s.Require().NoError(test.WaitForBlocks(ctx, 5, chainA, chainB), "failed to wait for blocks")

	t.Run("packet sent after rotation is relayed", func(t *testing.T) {
		s.AssertPacketRelayed(ctx, chainB, channelA.Counterparty.PortID, channelA.Counterparty.ChannelID, 1)

		actualBalance, err := s.GetChainANativeBalance(ctx, chainAWallet)
		s.Require().NoError(err)
		s.Require().Equal(testvalues.StartingTokenAmount, actualBalance)
	})
}

// rotateConsensusKey rotates the consensus key of the given validator to privKey, then restarts the
// validator node with the new key once the rotation has been applied, and asserts that the
// CometBFT validator set contains the new key.
func (s *ConsensusKeyRotationTestSuite) rotateConsensusKey(ctx context.Context, chain *cosmos.CosmosChain, validator *cosmos.ChainNode, privKey cmtcrypto.PrivKey) {
	pubKey := privKey.PubKey()

	sdkPubKey, err := cryptocodec.FromCmtPubKeyInterface(pubKey)
	s.Require().NoError(err)

	pubKeyJSON, err := testsuite.Codec().MarshalInterfaceJSON(sdkPubKey)
	s.Require().NoError(err)

	txHash, err := validator.ExecTx(ctx, validatorKeyName, "staking", "rotate-cons-pub-key", string(pubKeyJSON))
	s.Require().NoError(err)

	applyHeight := s.rotationApplyHeight(ctx, chain, txHash)

	privValidatorKey, err := cmtjson.MarshalIndent(privval.FilePVKey{
		Address: pubKey.Address(),
		PubKey:  pubKey,
		PrivKey: privKey,
	}, "", "  ")
	s.Require().NoError(err)
	s.Require().NoError(validator.WriteFile(ctx, privValidatorKey, privValidatorKeyFilePath))

	// the validator must sign the block before applyHeight with its old key,
	// and every block from applyHeight onwards with its new key.
	err = test.WaitForCondition(2*time.Minute, time.Second, func() (bool, error) {
		height, err := chain.Height(ctx)
		if err != nil {
			return false, err
		}
		return height >= applyHeight-1, nil
	})
	s.Require().NoError(err, "chain did not reach the height before the rotation is applied")

	s.Require().NoError(validator.StopContainer(ctx))
	s.Require().NoError(validator.StartContainer(ctx))

	s.Require().NoError(test.WaitForBlocks(ctx, 2, chain), "chain did not produce blocks after the validator restarted")
	s.Require().True(s.validatorSetContainsPubKey(ctx, chain, pubKey), "rotated consensus key is not in the validator set")
	s.assertCommitSignedBy(ctx, chain, pubKey, applyHeight)
}

// assertCommitSignedBy asserts that a commit for a height at or after minHeight carries a signature
// from pubKey. The other validators hold enough voting power to keep producing blocks without the
// rotated validator, so block production alone does not show that the validator signs with its new key.
func (s *ConsensusKeyRotationTestSuite) assertCommitSignedBy(ctx context.Context, chain *cosmos.CosmosChain, pubKey cmtcrypto.PubKey, minHeight int64) {
	address := pubKey.Address()
	client := chain.GetNode().Client

	err := test.WaitForCondition(2*time.Minute, time.Second, func() (bool, error) {
		latestHeight, err := chain.Height(ctx)
		if err != nil {
			return false, err
		}
		height := latestHeight - 1
		if height < minHeight {
			return false, nil
		}

		commitRes, err := client.Commit(ctx, &height)
		if err != nil {
			return false, err
		}

		for _, sig := range commitRes.Commit.Signatures {
			if sig.BlockIDFlag == cmttypes.BlockIDFlagCommit && sig.ValidatorAddress.String() == address.String() {
				return true, nil
			}
		}
		return false, nil
	})
	s.Require().NoError(err, "no commit was signed with the rotated consensus key")
}

func (s *ConsensusKeyRotationTestSuite) rotationApplyHeight(ctx context.Context, chain *cosmos.CosmosChain, txHash string) int64 {
	hash, err := hex.DecodeString(txHash)
	s.Require().NoError(err)

	txResult, err := chain.GetNode().Client.Tx(ctx, hash, false)
	s.Require().NoError(err)

	for _, event := range txResult.TxResult.Events {
		if event.Type != stakingtypes.EventTypeRotateConsPubKey {
			continue
		}
		for _, attr := range event.Attributes {
			if attr.Key == stakingtypes.AttributeKeyApplyHeight {
				applyHeight, err := strconv.ParseInt(attr.Value, 10, 64)
				s.Require().NoError(err)
				return applyHeight
			}
		}
	}

	s.FailNow("rotation apply height not found in transaction events")
	return 0
}

func (s *ConsensusKeyRotationTestSuite) validatorSetContainsPubKey(ctx context.Context, chain *cosmos.CosmosChain, pubKey cmtcrypto.PubKey) bool {
	height, err := chain.Height(ctx)
	s.Require().NoError(err)

	page := 1
	perPage := 100
	seen := 0
	for {
		validatorsRes, err := chain.GetNode().Client.Validators(ctx, &height, &page, &perPage)
		s.Require().NoError(err)

		for _, validator := range validatorsRes.Validators {
			if validator.PubKey.Equals(pubKey) {
				return true
			}
		}

		seen += len(validatorsRes.Validators)
		if seen >= validatorsRes.Total {
			return false
		}
		page++
	}
}

func (s *ConsensusKeyRotationTestSuite) toCosmosChain(chain ibc.Chain) *cosmos.CosmosChain {
	cosmosChain, ok := chain.(*cosmos.CosmosChain)
	s.Require().True(ok)
	return cosmosChain
}

// allowConsensusPubKeyType adds pubKeyType to the consensus key types validators may use on the
// given chain through a governance proposal updating the consensus params.
func (s *ConsensusKeyRotationTestSuite) allowConsensusPubKeyType(ctx context.Context, chain *cosmos.CosmosChain, proposer ibc.Wallet, pubKeyType string) {
	res, err := query.GRPCQuery[consensustypes.QueryParamsResponse](ctx, chain, &consensustypes.QueryParamsRequest{})
	s.Require().NoError(err)

	params := res.Params
	params.Validator.PubKeyTypes = append(params.Validator.PubKeyTypes, pubKeyType)

	govModuleAddress, err := query.ModuleAccountAddress(ctx, govtypes.ModuleName, chain)
	s.Require().NoError(err)

	msg := &consensustypes.MsgUpdateParams{
		Authority: govModuleAddress.String(),
		Block:     params.Block,
		Evidence:  params.Evidence,
		Validator: params.Validator,
		Abci:      params.Abci,
		Auth:      params.Authority,
	}

	s.ExecuteAndPassGovV1Proposal(ctx, msg, chain, proposer)
}

// withNumValidatorsFn sets the number of validators of every chain.
func withNumValidatorsFn(numValidators int) testsuite.ChainOptionConfiguration {
	return func(options *testsuite.ChainOptions) {
		for _, spec := range options.ChainSpecs {
			spec.NumValidators = &numValidators
		}
	}
}
