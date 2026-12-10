package mongostore

import (
	"errors"
	"strings"

	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/kaiizer777/go-auth/autherr"
)

// NormalizeMongoError inspects MongoDB driver errors and translates duplicate
// key violations (code 11000) to domain-specific error sentinels.
func NormalizeMongoError(err error) error {
	if err == nil {
		return nil
	}
	if !mongo.IsDuplicateKeyError(err) {
		return err
	}
	// Classify on the collection/index subject only, never the whole
	// message: the dup-key payload quotes user values, so a value such as
	// "totp_secrets.user@example.com" on an email or oauth duplicate must
	// not select another sentinel. The claim namespace stays first: it
	// must never collapse into ErrEmailAlreadyExists.
	subject := mongoDuplicateSubject(mongoDupMessage(err))
	switch {
	case strings.Contains(subject, ".claimed_emails index:"):
		return autherr.ErrEmailClaimed
	case strings.Contains(subject, "uq_users_email") || strings.Contains(subject, "email_1"):
		return autherr.ErrEmailAlreadyExists
	case strings.Contains(subject, "uq_totp_used_codes_user_code") || strings.Contains(subject, "code_hash_1") || strings.Contains(subject, "code_hash"):
		return autherr.ErrTOTPCodeReplayed
	case strings.Contains(subject, "uq_totp_secrets_user_id") || strings.Contains(subject, "totp_secrets"):
		return autherr.ErrTOTPAlreadyEnabled
	case strings.Contains(subject, "uq_oauth_accounts_provider_tenant_uid") || strings.Contains(subject, "uq_oauth_accounts_provider_uid") || strings.Contains(subject, "provider_user_id"):
		return autherr.ErrOAuthAccountAlreadyLinked
	default:
		return autherr.ErrDuplicateKey
	}
}

// mongoDupMessage returns the structured driver message when one is
// available (lowercased), so a fmt wrapper quoting a user value cannot
// leak into classification. The driver exposes no index field on its
// error types, so the index must still be parsed from this message.
func mongoDupMessage(err error) string {
	var cmdErr mongo.CommandError
	if errors.As(err, &cmdErr) && cmdErr.Message != "" {
		return strings.ToLower(cmdErr.Message)
	}
	var cmdErrP *mongo.CommandError
	if errors.As(err, &cmdErrP) && cmdErrP != nil && cmdErrP.Message != "" {
		return strings.ToLower(cmdErrP.Message)
	}
	var bulkErr mongo.BulkWriteException
	if errors.As(err, &bulkErr) {
		if msg := dupWriteMessage(bulkWriteErrors(bulkErr)); msg != "" {
			return msg
		}
	}
	var bulkErrP *mongo.BulkWriteException
	if errors.As(err, &bulkErrP) && bulkErrP != nil {
		if msg := dupWriteMessage(bulkWriteErrors(*bulkErrP)); msg != "" {
			return msg
		}
	}
	var writeErr mongo.WriteException
	if errors.As(err, &writeErr) {
		if msg := dupWriteMessage(writeErr.WriteErrors); msg != "" {
			return msg
		}
	}
	var writeErrP *mongo.WriteException
	if errors.As(err, &writeErrP) && writeErrP != nil {
		if msg := dupWriteMessage(writeErrP.WriteErrors); msg != "" {
			return msg
		}
	}
	var singleErr mongo.WriteError
	if errors.As(err, &singleErr) && singleErr.Message != "" {
		return strings.ToLower(singleErr.Message)
	}
	var singleErrP *mongo.WriteError
	if errors.As(err, &singleErrP) && singleErrP != nil && singleErrP.Message != "" {
		return strings.ToLower(singleErrP.Message)
	}
	return strings.ToLower(err.Error())
}

func bulkWriteErrors(bulkErr mongo.BulkWriteException) []mongo.WriteError {
	writeErrs := make([]mongo.WriteError, 0, len(bulkErr.WriteErrors))
	for _, we := range bulkErr.WriteErrors {
		writeErrs = append(writeErrs, we.WriteError)
	}
	return writeErrs
}

func dupWriteMessage(writeErrs []mongo.WriteError) string {
	for _, we := range writeErrs {
		if we.Code == 11000 && we.Message != "" {
			return strings.ToLower(we.Message)
		}
	}
	for _, we := range writeErrs {
		if we.Message != "" {
			return strings.ToLower(we.Message)
		}
	}
	return ""
}

// mongoDuplicateSubject extracts the collection/index portion of a
// duplicate-key message (msg already lowercased), excluding the dup-key
// payload that follows it. Returns "" when no index can be located.
func mongoDuplicateSubject(msg string) string {
	if i := strings.Index(msg, " dup key:"); i >= 0 {
		return msg[:i]
	}
	i := strings.Index(msg, " index: ")
	if i < 0 {
		return ""
	}
	rest := msg[i+len(" index: "):]
	if j := strings.Index(rest, " "); j >= 0 {
		rest = rest[:j]
	}
	if c := strings.LastIndex(msg[:i], "collection: "); c >= 0 {
		ns := strings.TrimSpace(msg[c+len("collection: ") : i])
		return ns + " index: " + rest
	}
	return rest
}
