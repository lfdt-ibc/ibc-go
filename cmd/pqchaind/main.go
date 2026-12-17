// SPDX-License-Identifier: Apache-2.0

// Command pqchaind runs one private, single-validator IBC test chain.
// All keys are disposable. The relayer account is intentionally unencrypted.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	dbm "github.com/cosmos/cosmos-db"

	"cosmossdk.io/log/v2"

	"github.com/cosmos/cosmos-sdk/baseapp"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/server"
	serverconfig "github.com/cosmos/cosmos-sdk/server/config"
	servergrpc "github.com/cosmos/cosmos-sdk/server/grpc"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	slashingtypes "github.com/cosmos/cosmos-sdk/x/slashing/types"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/config"
	cmtlog "github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	"github.com/cometbft/cometbft/rpc/client/local"
	"github.com/cometbft/cometbft/types"

	"github.com/lfdt-ibc/ibc-go/v11/testing/simapp"
)

type options struct {
	home, chainID, rpc, p2p string
	grpc, fundAddress       string
	activation, sunset      int64
	enableClient            string
}

type registration struct {
	Client      string `json:"enable_client,omitempty"`
	Activation  int64  `json:"activation,omitempty"`
	PublicKey   string `json:"paired_key,omitempty"`
	FundAddress string `json:"fund_address,omitempty"`
}

type consensus struct {
	app    abci.Application
	signer types.PrivValidator
	params *types.ConsensusParams
	// The public registration fixes the upgrade schedule across restarts.
	registration registration
}

func main() {
	var o options
	flag.StringVar(&o.home, "home", "", "private node data directory")
	flag.StringVar(&o.chainID, "chain-id", "", "test chain ID ending in -1")
	flag.StringVar(&o.rpc, "rpc", "tcp://127.0.0.1:26657", "loopback Comet RPC address")
	flag.StringVar(&o.p2p, "p2p", "tcp://127.0.0.1:26656", "loopback P2P address")
	flag.StringVar(&o.grpc, "grpc", "", "optional loopback SDK gRPC address, e.g. tcp://127.0.0.1:9090")
	flag.StringVar(&o.fundAddress, "fund-address", "", "optional second cosmos1 account to fund at genesis")
	flag.Int64Var(&o.activation, "activation", 0, "first paired validator height (0 keeps Ed25519)")
	flag.Int64Var(&o.sunset, "sunset", 0, "first height without Ed25519 certificates (0 keeps them)")
	flag.StringVar(&o.enableClient, "enable-client", "", "authorize paired updates for this 07-tendermint client, starting at height 5")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, o)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (o options) validate() error {
	if o.home == "" || len(o.chainID) <= 2 || len(o.chainID) > types.MaxChainIDLen || !strings.HasSuffix(o.chainID, "-1") {
		return errors.New("specify --home and a --chain-id ending in -1")
	}
	if o.activation != 0 && o.activation < 3 {
		return errors.New("activation must be zero or at least 3")
	}
	if o.sunset != 0 && (o.activation == 0 || o.sunset <= o.activation) {
		return errors.New("sunset must be zero or later than activation")
	}
	if o.fundAddress != "" {
		addr, err := sdk.AccAddressFromBech32(o.fundAddress)
		if err != nil || len(addr) != 20 || addr.String() != o.fundAddress || simapp.BlockedAddresses()[o.fundAddress] {
			return errors.New("expected a valid cosmos account for --fund-address")
		}
	}
	addrs := []string{o.rpc, o.p2p}
	if o.grpc != "" {
		addrs = append(addrs, o.grpc)
	}
	for _, addr := range addrs {
		host, ok := strings.CutPrefix(addr, "tcp://")
		ap, err := netip.ParseAddrPort(host)
		if !ok || err != nil || !ap.Addr().IsLoopback() {
			return fmt.Errorf("expected a loopback TCP address, got %q", addr)
		}
	}
	return o.validateMode()
}

func run(ctx context.Context, o options) error {
	if err := o.validate(); err != nil {
		return err
	}
	cfg := config.DefaultConfig().SetRoot(o.home)
	cfg.Moniker = o.chainID
	cfg.RPC.ListenAddress, cfg.P2P.ListenAddress = o.rpc, o.p2p
	cfg.P2P.PexReactor = false
	cfg.Consensus.TimeoutCommit = 500 * time.Millisecond
	if err := cfg.ValidateBasic(); err != nil {
		return fmt.Errorf("CometBFT config: %w", err)
	}
	if err := os.MkdirAll(o.home, 0o700); err != nil {
		return err
	}
	files, err := os.ReadDir(o.home)
	if err != nil {
		return err
	}
	fresh := len(files) == 0
	if fresh {
		if err := os.Chmod(o.home, 0o700); err != nil {
			return err
		}
		for _, dir := range []string{filepath.Dir(cfg.GenesisFile()), cfg.DBDir()} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
		}
	} else if _, err := os.Stat(cfg.GenesisFile()); err != nil {
		return fmt.Errorf("refusing to initialize a nonempty home without genesis: %w", err)
	}

	db, err := dbm.NewDB("application", dbm.GoLevelDBBackend, cfg.DBDir())
	if err != nil {
		return fmt.Errorf("open application database: %w", err)
	}
	app := simapp.NewSimApp(log.NewNopLogger(), db, nil, false, simtestutil.NewAppOptionsWithFlagHome(o.home), baseapp.SetChainID(o.chainID))
	defer func() {
		if err := app.Close(); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "close SimApp:", err)
		}
	}()
	if o.enableClient != "" {
		enableClient(app, o.enableClient)
	}
	if err := app.LoadLatestVersion(); err != nil {
		return fmt.Errorf("load SimApp: %w", err)
	}

	var pv *privval.FilePV
	if fresh {
		pv = privval.GenFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
		pv.Save()
	} else {
		pv = privval.LoadFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
	}
	c := consensus{app: server.NewCometABCIWrapper(app), signer: pv, params: types.DefaultConsensusParams()}
	c.registration.Client = o.enableClient
	c.registration.FundAddress = o.fundAddress
	if o.activation != 0 {
		if err := c.enablePairing(o, pv, fresh); err != nil {
			return fmt.Errorf("configure paired validator: %w", err)
		}
	}
	if fresh {
		if err := c.initGenesis(o, cfg, app, pv); err != nil {
			return fmt.Errorf("initialize genesis: %w", err)
		}
	} else {
		doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
		if err != nil {
			return err
		}
		var state struct {
			Registration registration `json:"pq_testnet"`
		}
		if err := json.Unmarshal(doc.AppState, &state); err != nil {
			return err
		}
		if doc.ChainID != o.chainID || len(doc.Validators) != 1 || !pv.Key.PubKey.Equals(doc.Validators[0].PubKey) || state.Registration != c.registration {
			return errors.New("chain ID, validator, funded account or activation schedule differs from genesis")
		}
	}

	key, err := p2p.LoadOrGenNodeKey(cfg.NodeKeyFile())
	if err != nil {
		return err
	}
	logger := cmtlog.NewFilter(cmtlog.NewTMLogger(cmtlog.NewSyncWriter(os.Stderr)), cmtlog.AllowError())
	n, err := node.NewNode(cfg, c.signer, key, proxy.NewLocalClientCreator(c.app), node.DefaultGenesisDocProviderFunc(cfg),
		config.DefaultDBProvider, node.DefaultMetricsProvider(cfg.Instrumentation), logger)
	if err != nil {
		return fmt.Errorf("create CometBFT node: %w", err)
	}
	if err := n.Start(); err != nil {
		return fmt.Errorf("start CometBFT node: %w", err)
	}
	return errors.Join(serve(ctx, o, app, n), n.Stop())
}

func serve(ctx context.Context, o options, app *simapp.SimApp, n *node.Node) error {
	var grpcErr chan error
	if o.grpc != "" {
		cfg := serverconfig.DefaultConfig()
		cfg.GRPC.Address = strings.TrimPrefix(o.grpc, "tcp://")
		clientCtx := client.Context{}.WithCmdContext(ctx).WithChainID(o.chainID).
			WithCodec(app.AppCodec()).WithInterfaceRegistry(app.InterfaceRegistry()).
			WithTxConfig(app.GetTxConfig()).WithClient(local.New(n))
		app.RegisterTxService(clientCtx)
		app.RegisterTendermintService(clientCtx)
		app.RegisterNodeService(clientCtx, *cfg)
		srv, err := servergrpc.NewGRPCServer(clientCtx, app, cfg.GRPC)
		if err != nil {
			return fmt.Errorf("configure gRPC: %w", err)
		}
		var lc net.ListenConfig
		listener, err := lc.Listen(ctx, "tcp", cfg.GRPC.Address)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", o.grpc, err)
		}
		defer srv.Stop()
		grpcErr = make(chan error, 1)
		go func() { grpcErr <- srv.Serve(listener) }()
		fmt.Printf("grpc=%s\n", o.grpc)
	}
	fmt.Printf("chain=%s rpc=%s activation=%d sunset=%d\n", o.chainID, o.rpc, o.activation, o.sunset)
	select {
	case err := <-grpcErr:
		return fmt.Errorf("serve gRPC: %w", err)
	case <-n.Quit():
		return errors.New("node stopped unexpectedly")
	case <-ctx.Done():
		return nil
	}
}

func (c *consensus) initGenesis(o options, cfg *config.Config, app *simapp.SimApp, pv *privval.FilePV) error {
	relayer := secp256k1.GenPrivKey()
	account := authtypes.NewBaseAccount(relayer.PubKey().Address().Bytes(), relayer.PubKey(), 0, 0)
	balance := banktypes.Balance{
		Address: account.GetAddress().String(),
		Coins:   sdk.NewCoins(sdk.NewInt64Coin(sdk.DefaultBondDenom, 100_000_000_000_000)),
	}
	accounts := []authtypes.GenesisAccount{account}
	balances := []banktypes.Balance{balance}
	if o.fundAddress != "" {
		addr, err := sdk.AccAddressFromBech32(o.fundAddress)
		if err != nil {
			return err
		}
		accounts = append(accounts, authtypes.NewBaseAccount(addr, nil, 1, 0))
		balances = append(balances, banktypes.Balance{Address: o.fundAddress, Coins: balance.Coins})
	}
	vals := types.NewValidatorSet([]*types.Validator{types.NewValidator(pv.Key.PubKey, 1)})
	state, err := simtestutil.GenesisStateWithValSet(app.AppCodec(), app.DefaultGenesis(), vals, accounts, balances...)
	if err != nil {
		return err
	}
	// GenesisStateWithValSet pre-bonds the validator. That skips the hook
	// which normally initializes liveness tracking for its first real commit.
	addr := sdk.ConsAddress(pv.Key.Address)
	slashing := slashingtypes.DefaultGenesisState()
	slashing.SigningInfos = []slashingtypes.SigningInfo{{
		Address:              addr.String(),
		ValidatorSigningInfo: slashingtypes.NewValidatorSigningInfo(addr, 1, 0, time.Unix(0, 0).UTC(), false, 0),
	}}
	state[slashingtypes.ModuleName] = app.AppCodec().MustMarshalJSON(slashing)
	if c.registration != (registration{}) {
		state["pq_testnet"], err = json.Marshal(c.registration)
		if err != nil {
			return err
		}
	}
	appState, err := json.Marshal(state)
	if err != nil {
		return err
	}
	doc := types.GenesisDoc{
		ChainID: o.chainID, ConsensusParams: c.params, AppState: appState,
		Validators: []types.GenesisValidator{{PubKey: pv.Key.PubKey, Power: 1}},
	}
	if err := doc.ValidateAndComplete(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.home, "relayer.key"), []byte(hex.EncodeToString(relayer.Bytes())), 0o600); err != nil {
		return err
	}
	fmt.Printf("relayer=%s\n", balance.Address)
	return doc.SaveAs(cfg.GenesisFile())
}
