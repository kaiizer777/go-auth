package totp

import "github.com/kaiizer777/go-auth/crypto"

func fastTestHashParams() crypto.HashParams {
	return crypto.HashParams{
		Memory:      19456,
		Time:        2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}
