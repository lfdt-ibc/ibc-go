//go:build legacy

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"

	"github.com/cometbft/cometbft/privval"

	"github.com/lfdt-ibc/ibc-go/v11/testing/simapp"
)

func (o options) validateMode() error {
	if o.activation != 0 || o.enableClient != "" {
		return errors.New("legacy binary only supports Ed25519")
	}
	return nil
}

func enableClient(*simapp.SimApp, string) {
	panic("legacy binary cannot enable paired updates")
}

func (*consensus) enablePairing(options, *privval.FilePV, bool) error {
	return errors.New("legacy binary only supports Ed25519")
}
