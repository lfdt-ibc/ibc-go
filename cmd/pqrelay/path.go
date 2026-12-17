// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"log"
	"time"

	sdk "github.com/cosmos/cosmos-sdk/types"

	transfertypes "github.com/lfdt-ibc/ibc-go/v11/modules/apps/transfer/types"
	clienttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/02-client/types"
	connectiontypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/03-connection/types"
	channeltypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/04-channel/types"
	commitmenttypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/23-commitment/types"
	host "github.com/lfdt-ibc/ibc-go/v11/modules/core/24-host"
	"github.com/lfdt-ibc/ibc-go/v11/modules/core/exported"
	ibctesting "github.com/lfdt-ibc/ibc-go/v11/testing"
)

func openConnection(a, b *endpoint) error {
	prefix := commitmenttypes.NewMerklePrefix([]byte(exported.StoreKey))
	version := ibctesting.ConnectionVersion
	res, err := a.chain.tx(connectiontypes.NewMsgConnectionOpenInit(
		a.client, b.client, prefix, nil, 0, a.chain.addr))
	if err != nil {
		return fmt.Errorf("connection open init: %w", err)
	}
	a.conn, err = ibctesting.ParseConnectionIDFromEvents(res.Events)
	if err != nil {
		return err
	}

	proof, height, err := b.proof(host.ConnectionKey(a.conn))
	if err != nil {
		return err
	}
	res, err = b.chain.tx(connectiontypes.NewMsgConnectionOpenTry(
		b.client, a.conn, a.client, prefix, []*connectiontypes.Version{version}, 0, proof, height, b.chain.addr))
	if err != nil {
		return fmt.Errorf("connection open try: %w", err)
	}
	b.conn, err = ibctesting.ParseConnectionIDFromEvents(res.Events)
	if err != nil {
		return err
	}

	proof, height, err = a.proof(host.ConnectionKey(b.conn))
	if err != nil {
		return err
	}
	if _, err = a.chain.tx(connectiontypes.NewMsgConnectionOpenAck(a.conn, b.conn, proof, height, version, a.chain.addr)); err != nil {
		return fmt.Errorf("connection open ack: %w", err)
	}
	proof, height, err = b.proof(host.ConnectionKey(a.conn))
	if err != nil {
		return err
	}
	_, err = b.chain.tx(connectiontypes.NewMsgConnectionOpenConfirm(b.conn, proof, height, b.chain.addr))
	return err
}

func open(a, b *endpoint) error {
	if err := openConnection(a, b); err != nil {
		return err
	}

	const port, version = transfertypes.PortID, transfertypes.V1
	res, err := a.chain.tx(channeltypes.NewMsgChannelOpenInit(
		port, version, channeltypes.UNORDERED, []string{a.conn}, port, a.chain.addr))
	if err != nil {
		return fmt.Errorf("channel open init: %w", err)
	}
	a.channel, err = ibctesting.ParseChannelIDFromEvents(res.Events)
	if err != nil {
		return err
	}

	proof, height, err := b.proof(host.ChannelKey(port, a.channel))
	if err != nil {
		return err
	}
	res, err = b.chain.tx(channeltypes.NewMsgChannelOpenTry(
		port, version, channeltypes.UNORDERED, []string{b.conn}, port, a.channel, version, proof, height, b.chain.addr))
	if err != nil {
		return fmt.Errorf("channel open try: %w", err)
	}
	b.channel, err = ibctesting.ParseChannelIDFromEvents(res.Events)
	if err != nil {
		return err
	}

	proof, height, err = a.proof(host.ChannelKey(port, b.channel))
	if err != nil {
		return err
	}
	if _, err = a.chain.tx(channeltypes.NewMsgChannelOpenAck(port, a.channel, b.channel, version, proof, height, a.chain.addr)); err != nil {
		return fmt.Errorf("channel open ack: %w", err)
	}
	proof, height, err = b.proof(host.ChannelKey(port, a.channel))
	if err != nil {
		return err
	}
	if _, err = b.chain.tx(channeltypes.NewMsgChannelOpenConfirm(port, b.channel, proof, height, b.chain.addr)); err != nil {
		return fmt.Errorf("channel open confirm: %w", err)
	}
	log.Printf("OPEN %s <-> %s", a.pathID(), b.pathID())
	return nil
}

func (e *endpoint) pathID() string {
	return fmt.Sprintf("%s/%s/%s/%s", e.chain.id, e.client, e.conn, e.channel)
}

// Re-read the original channel and connection so a successful transfer alone
// cannot hide a change to the clients on either side of the path.
func (e *endpoint) verifyPath() error {
	bz, err := e.chain.value(host.ConnectionKey(e.conn))
	if err != nil {
		return err
	}
	var conn connectiontypes.ConnectionEnd
	if err := conn.Unmarshal(bz); err != nil {
		return err
	}
	if conn.State != connectiontypes.OPEN || conn.ClientId != e.client ||
		conn.Counterparty.ClientId != e.peer.client || conn.Counterparty.ConnectionId != e.peer.conn {
		return fmt.Errorf("connection changed on %s", e.pathID())
	}
	bz, err = e.chain.value(host.ChannelKey(transfertypes.PortID, e.channel))
	if err != nil {
		return err
	}
	var ch channeltypes.Channel
	if err := ch.Unmarshal(bz); err != nil {
		return err
	}
	if ch.State != channeltypes.OPEN || len(ch.ConnectionHops) != 1 || ch.ConnectionHops[0] != e.conn ||
		ch.Counterparty.ChannelId != e.peer.channel || ch.Counterparty.PortId != transfertypes.PortID {
		return fmt.Errorf("channel changed on %s", e.pathID())
	}
	return nil
}

// Separate sending from delivery to exercise packets in flight at activation.
func send(src *endpoint) (channeltypes.Packet, error) {
	res, err := src.chain.tx(transfertypes.NewMsgTransfer(
		transfertypes.PortID, src.channel, sdk.NewInt64Coin(sdk.DefaultBondDenom, 1),
		src.chain.addr, src.peer.chain.addr, clienttypes.ZeroHeight(), uint64(time.Now().Add(15*time.Minute).UnixNano()), ""))
	if err != nil {
		return channeltypes.Packet{}, fmt.Errorf("send transfer on %s: %w", src.pathID(), err)
	}
	packet, err := ibctesting.ParseV1PacketFromEvents(res.Events)
	if err != nil {
		return channeltypes.Packet{}, err
	}
	if packet.SourceChannel != src.channel || packet.DestinationChannel != src.peer.channel ||
		packet.SourcePort != transfertypes.PortID || packet.DestinationPort != transfertypes.PortID {
		return channeltypes.Packet{}, fmt.Errorf("unexpected packet path on %s", src.pathID())
	}
	commitment, err := src.chain.value(host.PacketCommitmentKey(packet.SourcePort, packet.SourceChannel, packet.Sequence))
	if err != nil {
		return channeltypes.Packet{}, err
	}
	if !bytes.Equal(commitment, channeltypes.CommitPacket(packet)) {
		return channeltypes.Packet{}, fmt.Errorf("packet %d commitment mismatch on %s", packet.Sequence, src.pathID())
	}
	log.Printf("SEND %s -> %s sequence=%d", src.pathID(), src.peer.pathID(), packet.Sequence)
	return packet, nil
}

func deliver(src *endpoint, packet channeltypes.Packet) error {
	dst := src.peer
	key := host.PacketCommitmentKey(packet.SourcePort, packet.SourceChannel, packet.Sequence)
	recvMsg, recvHeight, err := dst.packetMsg(packet, nil)
	if err != nil {
		return err
	}
	res, err := dst.chain.tx(recvMsg)
	if err != nil {
		return fmt.Errorf("receive packet on %s: %w", dst.pathID(), err)
	}
	ack, err := ibctesting.ParseAckFromEvents(res.Events)
	if err != nil {
		return err
	}
	if !bytes.Equal(ack, channeltypes.NewResultAcknowledgement([]byte{1}).Acknowledgement()) {
		return fmt.Errorf("ICS-20 transfer failed on %s with acknowledgement %q", dst.pathID(), ack)
	}

	ackMsg, ackHeight, err := src.packetMsg(packet, ack)
	if err != nil {
		return err
	}
	if _, err := src.chain.tx(ackMsg); err != nil {
		return fmt.Errorf("acknowledge packet on %s: %w", src.pathID(), err)
	}
	commitment, err := src.chain.value(key)
	if err != nil {
		return err
	}
	if len(commitment) != 0 {
		return fmt.Errorf("packet %d commitment still present on %s", packet.Sequence, src.pathID())
	}
	for _, e := range []*endpoint{src, dst} {
		if err := e.verifyPath(); err != nil {
			return err
		}
	}
	log.Printf("ACK %s -> %s sequence=%d recv_proof=%s ack_proof=%s commitment=cleared", src.pathID(), dst.pathID(), packet.Sequence, recvHeight, ackHeight)
	return nil
}
