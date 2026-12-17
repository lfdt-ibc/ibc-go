// SPDX-License-Identifier: Apache-2.0

// Command pqrelay exercises two pre-existing ICS-20 paths on a private testnet.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"time"

	channeltypes "github.com/lfdt-ibc/ibc-go/v11/modules/core/04-channel/types"
	ibctesting "github.com/lfdt-ibc/ibc-go/v11/testing"
)

func main() {
	home := flag.String("home", "", "testnet directory")
	hermes := flag.String("hermes", "hermes-pq", "Hermes relay executable")
	activation := flag.Int64("activation", 110, "first hub ML-DSA block")
	late := flag.Int64("late", 175, "first native chain ML-DSA block")
	sunset := flag.Int64("sunset", 225, "first native-only block")
	interval := flag.Duration("interval", 0, "repeat transfers after the test at this interval (zero exits)")
	handoff := flag.Bool("hermes-handoff", false, "open only native-1 and hub-1 and leave one packet in each direction for the Hermes CLI")
	offset := flag.Int("rpc-offset", 0, "add this offset to all loopback RPC ports for parallel lab runs")
	flag.Parse()
	if *offset < 0 || *offset > 65535-28657 {
		log.Fatal("invalid RPC port offset")
	}
	if err := run(*home, *hermes, *activation, *late, *sunset, *interval, *handoff, *offset); err != nil {
		log.Fatal(err)
	}
}

func connect(a, b *chain) (*endpoint, error) {
	left, right := &endpoint{chain: a}, &endpoint{chain: b}
	left.peer, right.peer = right, left
	for _, e := range []*endpoint{left, right} {
		if err := e.create(); err != nil {
			return nil, err
		}
	}
	if err := open(left, right); err != nil {
		return nil, err
	}
	return left, nil
}

func exchange(endpoints ...*endpoint) error {
	for _, src := range endpoints {
		packet, err := send(src)
		if err != nil {
			return err
		}
		if err = deliver(src, packet); err != nil {
			return err
		}
	}
	return nil
}

func run(home, hermes string, activation, late, sunset int64, interval time.Duration, handoff bool, offset int) error {
	app, _ := ibctesting.SetupTestingApp()
	hub, err := newChain(app, home, hermes, "hub-1", 27657+offset, activation, 0)
	if err != nil {
		return err
	}
	native, err := newChain(app, home, hermes, "native-1", 28657+offset, late, sunset)
	if err != nil {
		return err
	}
	log.Print("PHASE Ed25519 connection and channel handshakes")
	// The first pair gets client 0 on both hosts. Only those clients opt in.
	n, err := connect(native, hub)
	if err != nil {
		return err
	}
	if handoff {
		for _, e := range []*endpoint{n, n.peer} {
			packet, err := send(e)
			if err != nil {
				return err
			}
			if packet.Sequence != 1 || e.chain.lastTx >= e.chain.activation-1 {
				return fmt.Errorf("expected the first packet before activation on %s", e.pathID())
			}
		}
		return nil
	}
	legacy, err := newChain(app, home, hermes, "legacy-1", 26657+offset, 0, 0)
	if err != nil {
		return err
	}
	l, err := connect(legacy, hub)
	if err != nil {
		return err
	}
	all := []*endpoint{l, l.peer, n, n.peer}
	if err = exchange(all...); err != nil {
		return err
	}
	pending := make([]channeltypes.Packet, len(all))
	for i, e := range all {
		pending[i], err = send(e)
		if err != nil {
			return err
		}
	}
	tip, err := hub.wait(1)
	if err != nil {
		return err
	}
	if tip >= activation-1 {
		return fmt.Errorf("initial sends completed too late at %d, raise activation height", tip)
	}
	log.Printf("PHASE in flight at hub height %d, waiting for activation at %d", tip, activation)
	if _, err = hub.wait(activation + 1); err != nil {
		return err
	}
	n.native = true
	if err = n.update(activation - 1); err != nil {
		return err
	}
	if err = n.update(activation); err != nil {
		return err
	}
	for i, e := range all {
		if err = deliver(e, pending[i]); err != nil {
			return err
		}
	}
	if err = exchange(all...); err != nil {
		return err
	}

	log.Print("PHASE late migration after relaying on the projection")
	if _, err = native.wait(late + 1); err != nil {
		return err
	}
	if err = exchange(n); err != nil {
		return err
	}
	if n.peer.trusted < late || n.peer.locked {
		return fmt.Errorf("late migration control failed at %d", n.peer.trusted)
	}
	n.peer.native = true
	if err = exchange(n.peer); err != nil {
		return err
	}
	if !n.peer.locked || n.peer.trusted >= sunset {
		return errors.New("client did not migrate during the dual-signing window")
	}
	log.Print("PHASE sunset on native-1, hub-1 keeps serving the stock client")
	if _, err = native.wait(sunset + 1); err != nil {
		return err
	}
	if err = exchange(all...); err != nil {
		return err
	}
	if n.peer.trusted < sunset || l.locked || !n.locked || !n.peer.locked {
		return errors.New("final client modes or proof heights do not match the plan")
	}
	log.Print("PASS 18 acknowledgements across activation, late migration and sunset with original paths OPEN")
	for interval > 0 {
		time.Sleep(interval)
		if err = exchange(all...); err != nil {
			return err
		}
		log.Print("SOAK 4 acknowledgements on original paths")
	}
	return nil
}
