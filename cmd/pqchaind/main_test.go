// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	sdk "github.com/cosmos/cosmos-sdk/types"
)

func TestOptionalRelayerSettings(t *testing.T) {
	o := options{home: t.TempDir(), chainID: "test-1", rpc: "tcp://127.0.0.1:26657", p2p: "tcp://127.0.0.1:26656"}
	require.NoError(t, o.validate())
	o.grpc = "tcp://0.0.0.0:9090"
	require.Error(t, o.validate())
	o.grpc = "tcp://127.0.0.1:9090"
	o.fundAddress = sdk.AccAddress(make([]byte, 20)).String()
	require.NoError(t, o.validate())
	o.fundAddress = "cosmos1invalid"
	require.Error(t, o.validate())
}
