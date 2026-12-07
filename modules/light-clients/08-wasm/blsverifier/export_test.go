// SPDX-License-Identifier: Apache-2.0

package blsverifier

// AggregatePublicKeys is a wrapper around aggregatePublicKeys to allow the function to be directly called in tests.
func AggregatePublicKeys(publicKeys [][]byte) ([]byte, error) {
	return aggregatePublicKeys(publicKeys)
}

// PublicKeyCacheLen returns the number of cached public keys.
func PublicKeyCacheLen() int {
	return publicKeyCache.Len()
}

// PurgePublicKeyCache removes all cached public keys.
func PurgePublicKeyCache() {
	publicKeyCache.Purge()
}
