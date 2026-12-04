package artifact

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Signatures are base64 encoded ASN.1 ECDSA signatures over the SHA-256 of the blob, the format of cosign sign-blob,
// so a blob signed with cosign verifies here and the other way round.

func Sign(privateKeyPEM []byte, blob []byte) (string, error) {
	block, _ := pem.Decode(privateKeyPEM)
	if block == nil {
		return "", errors.New("could not decode the pem block of the private key")
	}
	key, err := parsePrivateKey(block)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(blob)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return "", fmt.Errorf("could not sign: %w", err)
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

func parsePrivateKey(block *pem.Block) (*ecdsa.PrivateKey, error) {
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("could not parse the private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the private key is no ECDSA key")
	}
	return key, nil
}

func Verify(publicKeyPEM []byte, blob []byte, signature string) error {
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil {
		return errors.New("could not decode the pem block of the public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("could not parse the public key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("the public key is no ECDSA key")
	}
	// cosign sign-blob ends its output with a newline
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return fmt.Errorf("could not decode the signature: %w", err)
	}
	digest := sha256.Sum256(blob)
	if !ecdsa.VerifyASN1(key, digest[:], decoded) {
		return errors.New("invalid signature")
	}
	return nil
}
