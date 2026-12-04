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

func setBackupHashParamsForTesting(params crypto.HashParams) func() {
	backupHashParamsMu.Lock()
	old := backupHashParams
	backupHashParams = params
	backupHashParamsMu.Unlock()

	dummyBackupHashMu.Lock()
	dummyBackupHash = ""
	dummyBackupHashMu.Unlock()

	return func() {
		backupHashParamsMu.Lock()
		backupHashParams = old
		backupHashParamsMu.Unlock()

		dummyBackupHashMu.Lock()
		dummyBackupHash = ""
		dummyBackupHashMu.Unlock()
	}
}
