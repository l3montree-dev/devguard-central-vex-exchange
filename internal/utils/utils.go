package utils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/google/uuid"
)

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

func HashToUUID(s string) uuid.UUID {
	hash := sha256.Sum256([]byte(s))
	// Take first 16 bytes (128 bits) of SHA-256 hash
	id, err := uuid.FromBytes(hash[:16])
	if err != nil {
		panic(fmt.Sprintf("failed to create UUID from hash bytes: %v", err))
	}
	return id
}

func ValidatePublicKey(publicKey string) error {
	_, err := ParsePublicKey(publicKey)
	return err
}

func ParsePublicKey(publicKey string) (*ecdsa.PublicKey, error) {
	decoded, err := hex.DecodeString(publicKey)
	if err != nil {
		return nil, fmt.Errorf("public key must be hex-encoded: %w", err)
	}
	if len(decoded) != 64 {
		return nil, fmt.Errorf("public key must be 64 bytes (got %d)", len(decoded))
	}
	// 0x04 marks the uncompressed form; parsing also checks that the point is on the curve
	uncompressed := append([]byte{0x04}, decoded...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("public key is not a valid P-256 point: %w", err)
	}
	return key, nil
}

func FingerprintOfPublicKey(publicKey string) string {
	sum := sha256.Sum256([]byte(publicKey))
	return hex.EncodeToString(sum[:])
}
