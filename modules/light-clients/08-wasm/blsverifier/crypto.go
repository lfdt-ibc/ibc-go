// SPDX-License-Identifier: Apache-2.0

package blsverifier

import (
	"errors"
	"fmt"

	lru "github.com/hashicorp/golang-lru/v2"
	blst "github.com/supranational/blst/bindings/go"
)

// maxCachedPublicKeys bounds publicKeyCache. It holds over a hundred sync committees of
// 512 keys and uses about 22 MB of memory when full.
const maxCachedPublicKeys = 1 << 16

// dst is the Ethereum consensus proof-of-possession ciphersuite domain separation tag.
var dst = []byte("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_")

// publicKeyCache maps compressed public keys to their decompressed points. It only holds
// keys that passed validation, so a hit skips decompression and the subgroup check.
// Successive light-client updates commonly reuse the same keys. The cache is safe for
// concurrent use and only affects performance, not results.
var publicKeyCache = mustNewPublicKeyCache()

func mustNewPublicKeyCache() *lru.Cache[[blst.BLST_P1_COMPRESS_BYTES]byte, blst.P1Affine] {
	cache, err := lru.New[[blst.BLST_P1_COMPRESS_BYTES]byte, blst.P1Affine](maxCachedPublicKeys)
	if err != nil {
		panic(err)
	}
	return cache
}

// aggregatePublicKeys validates the compressed public keys and returns their compressed aggregate.
func aggregatePublicKeys(publicKeys [][]byte) ([]byte, error) {
	pk, err := aggregatePublicKeyPoint(publicKeys)
	if err != nil {
		return nil, err
	}
	return pk.Compress(), nil
}

// VerifySignature verifies a compressed signature over message against the aggregate of publicKeys.
func VerifySignature(signature []byte, message [32]byte, publicKeys [][]byte) (bool, error) {
	pk, err := aggregatePublicKeyPoint(publicKeys)
	if err != nil {
		return false, fmt.Errorf("failed to aggregate public keys %w", err)
	}

	if len(signature) != blst.BLST_P2_COMPRESS_BYTES {
		return false, fmt.Errorf("could not create signature from byte slice: signature must be %d bytes", blst.BLST_P2_COMPRESS_BYTES)
	}
	sig := new(blst.P2Affine).Uncompress(signature)
	if sig == nil {
		return false, errors.New("could not create signature from byte slice: could not unmarshal bytes into signature")
	}
	// Subgroup check only: an aggregate signature may be the point at infinity.
	if !sig.SigValidate(false) {
		return false, errors.New("signature not in group")
	}

	// Signature and key are already validated above.
	return sig.Verify(false, pk, false, message[:], dst), nil
}

func aggregatePublicKeyPoint(publicKeys [][]byte) (*blst.P1Affine, error) {
	if len(publicKeys) == 0 {
		return nil, errors.New("nil or empty public keys")
	}

	agg := new(blst.P1Aggregate)
	// Reused for every key: Add consumes the point synchronously and does not retain the
	// pointer, so one scratch point avoids a heap allocation per key.
	var pk blst.P1Affine
	for _, bz := range publicKeys {
		var err error
		pk, err = publicKeyFromBytes(bz)
		if err != nil {
			return nil, err
		}
		agg.Add(&pk, false)
	}

	return agg.ToAffine(), nil
}

// publicKeyFromBytes decompresses and validates a compressed public key, using publicKeyCache
// for keys that were validated before.
func publicKeyFromBytes(bz []byte) (blst.P1Affine, error) {
	if len(bz) != blst.BLST_P1_COMPRESS_BYTES {
		return blst.P1Affine{}, fmt.Errorf("public key must be %d bytes", blst.BLST_P1_COMPRESS_BYTES)
	}
	key := [blst.BLST_P1_COMPRESS_BYTES]byte(bz)
	if pk, ok := publicKeyCache.Get(key); ok {
		return pk, nil
	}

	pk := new(blst.P1Affine).Uncompress(bz)
	if pk == nil {
		return blst.P1Affine{}, errors.New("could not unmarshal bytes into public key")
	}
	// Rejects the point at infinity and points outside the subgroup.
	if !pk.KeyValidate() {
		// Same message as prysm, although it also covers the subgroup check.
		return blst.P1Affine{}, errors.New("received an infinite public key")
	}

	publicKeyCache.Add(key, *pk)
	return *pk, nil
}
