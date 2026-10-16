// Copyright 2026 refaeishikho
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Test helpers ---

// generateKey returns a new P-256 key pair and its public key in the DevGuard format (hex of X and Y).
// testutils.GenerateKey cannot be used here, since testutils imports this package.
func generateKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uncompressed, err := privateKey.PublicKey.Bytes()
	require.NoError(t, err)
	return privateKey, hex.EncodeToString(uncompressed[1:])
}

// --- ParsePublicKey tests ---

func TestParsePublicKey_ReturnsTheOriginalKey(t *testing.T) {
	privateKey, publicKey := generateKey(t)

	parsed, err := ParsePublicKey(publicKey)

	require.NoError(t, err)
	assert.True(t, parsed.Equal(&privateKey.PublicKey))
}

func TestValidatePublicKey_AcceptsValidKey(t *testing.T) {
	_, publicKey := generateKey(t)
	assert.NoError(t, ValidatePublicKey(publicKey))
}

func TestSecurity_ParsePublicKey_RejectsInvalidKeys(t *testing.T) {
	_, validKey := generateKey(t)

	cases := []struct {
		name      string
		publicKey string
	}{
		{"empty", ""},
		{"not hex", strings.Repeat("z", 128)},
		{"odd length", validKey[:127]},
		{"too short", validKey[:126]},
		{"too long", validKey + "00"},
		{"with 0x04 prefix", "04" + validKey},
		{"point not on the curve", strings.Repeat("01", 64)},
		{"all zeros", strings.Repeat("00", 64)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePublicKey(tc.publicKey)
			assert.Error(t, err)
			assert.Error(t, ValidatePublicKey(tc.publicKey))
		})
	}
}

// --- FingerprintOfPublicKey tests ---

func TestFingerprintOfPublicKey(t *testing.T) {
	_, publicKey := generateKey(t)
	expected := sha256.Sum256([]byte(publicKey))

	fingerprint := FingerprintOfPublicKey(publicKey)

	assert.Equal(t, hex.EncodeToString(expected[:]), fingerprint)
	assert.Len(t, fingerprint, 64)
	assert.Equal(t, fingerprint, FingerprintOfPublicKey(publicKey), "the fingerprint must be deterministic")
}

func TestFingerprintOfPublicKey_DifferentKeysHaveDifferentFingerprints(t *testing.T) {
	_, firstKey := generateKey(t)
	_, secondKey := generateKey(t)

	assert.NotEqual(t, FingerprintOfPublicKey(firstKey), FingerprintOfPublicKey(secondKey))
}
