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
