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

package testutils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"github.com/stretchr/testify/require"
	"github.com/yaronf/httpsign"
)

func GenerateKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uncompressed, err := privateKey.PublicKey.Bytes()
	require.NoError(t, err)
	// strip the 0x04 prefix of the uncompressed form
	return privateKey, hex.EncodeToString(uncompressed[1:])
}

func SignRequest(t *testing.T, privateKey *ecdsa.PrivateKey, publicKey string, req *http.Request) {
	t.Helper()
	signer, err := httpsign.NewP256Signer(*privateKey, nil, httpsign.Headers("@method", "content-digest"))
	require.NoError(t, err)

	digest, err := httpsign.GenerateContentDigestHeader(&req.Body, []string{httpsign.DigestSha256})
	require.NoError(t, err)
	req.Header.Set("Content-Digest", digest)

	signatureInput, signature, err := httpsign.SignRequest("sig77", *signer, req)
	require.NoError(t, err)
	req.Header.Set("Signature-Input", signatureInput)
	req.Header.Set("Signature", signature)
	req.Header.Set("X-Fingerprint", utils.FingerprintOfPublicKey(publicKey))
}
