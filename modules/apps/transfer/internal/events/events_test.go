// SPDX-License-Identifier: Apache-2.0

package events_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"

	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/lfdt-ibc/ibc-go/v11/modules/apps/transfer/internal/events"
	"github.com/lfdt-ibc/ibc-go/v11/modules/apps/transfer/types"
	channeltypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/04-channel/types"
)

func TestEmitOnRecvPacketEventNilAck(t *testing.T) {
	ctx := sdk.NewContext(nil, tmproto.Header{}, false, nil).WithEventManager(sdk.NewEventManager())
	packetData := types.InternalTransferRepresentation{
		Sender:   "sender",
		Receiver: "receiver",
		Token: types.Token{
			Denom:  types.Denom{Base: "uatom"},
			Amount: "100",
		},
	}

	require.NotPanics(t, func() {
		events.EmitOnRecvPacketEvent(ctx, packetData, nil, errors.New("boom"))
	})

	emitted := ctx.EventManager().Events()
	require.Len(t, emitted, 2)
	require.Equal(t, types.EventTypePacket, emitted[0].Type)

	attrs := make(map[string]string, len(emitted[0].Attributes))
	for _, attr := range emitted[0].Attributes {
		attrs[attr.Key] = attr.Value
	}
	require.Equal(t, "false", attrs[types.AttributeKeyAckSuccess])
	require.Equal(t, "boom", attrs[types.AttributeKeyAckError])
}

func TestEmitOnRecvPacketEventSuccessAck(t *testing.T) {
	ctx := sdk.NewContext(nil, tmproto.Header{}, false, nil).WithEventManager(sdk.NewEventManager())
	packetData := types.InternalTransferRepresentation{
		Sender:   "sender",
		Receiver: "receiver",
		Token: types.Token{
			Denom:  types.Denom{Base: "uatom"},
			Amount: "100",
		},
	}

	ack := channeltypes.NewResultAcknowledgement([]byte{byte(1)})
	events.EmitOnRecvPacketEvent(ctx, packetData, ack, nil)

	emitted := ctx.EventManager().Events()
	require.Len(t, emitted, 2)
	attrs := make(map[string]string, len(emitted[0].Attributes))
	for _, attr := range emitted[0].Attributes {
		attrs[attr.Key] = attr.Value
	}
	require.Equal(t, "true", attrs[types.AttributeKeyAckSuccess])
	require.NotContains(t, attrs, types.AttributeKeyAckError)
}
