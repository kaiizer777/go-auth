package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/kaiizer777/go-auth/autherr"
)

// randReader is the CSPRNG entropy source, package-scoped to allow mock injection during unit tests.
var randReader io.Reader = rand.Reader

// Predefined sentinel errors for token operations.
var (
	ErrInvalidTokenLength   = autherr.New(autherr.CodeInvalidToken, "invalid token length: must be 64 hex characters", nil)
	ErrInvalidTokenEncoding = autherr.New(autherr.CodeInvalidToken, "invalid token hex encoding", nil)
	ErrEntropyReadFailed    = autherr.New(autherr.CodeInternalError, "failed to generate token entropy", nil)
)

// GenerateToken generates 32 bytes of CSPRNG entropy, returning a 64-character lowercase
// hex string and the SHA-256 digest of the RAW 32 bytes.
func GenerateToken() (rawHex string, hash [32]byte, err error) {
	rawBytes := make([]byte, 32)
	defer wipeBytes(rawBytes)

	if _, err := io.ReadFull(randReader, rawBytes); err != nil {
		return "", [32]byte{}, ErrEntropyReadFailed
	}

	rawHex = hex.EncodeToString(rawBytes)
	hash = sha256.Sum256(rawBytes)
	return rawHex, hash, nil
}

// HashToken decodes a 64-character hex token and returns the SHA-256 digest of the raw 32 bytes.
func HashToken(rawHex string) ([32]byte, error) {
	if len(rawHex) != 64 {
		return [32]byte{}, ErrInvalidTokenLength
	}

	rawBytes, err := hex.DecodeString(rawHex)
	if err != nil {
		return [32]byte{}, ErrInvalidTokenEncoding
	}
	defer wipeBytes(rawBytes)

	return sha256.Sum256(rawBytes), nil
}
