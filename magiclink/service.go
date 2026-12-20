package magiclink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/session"
	"github.com/kaiizer777/go-auth/totp"
)

// Service defines passwordless magic link authentication operations.
type Service interface {
	Request(ctx context.Context, emailAddr, ip, userAgent string) error
	Verify(ctx context.Context, rawToken string, sessionType db.SessionType, ip, userAgent string) (*VerifyResult, error)
}

// VerifyResult holds the outcome of a magic link verification.
type VerifyResult struct {
	User            *db.UserView
	Session         *session.Session
	RawSessionToken string
	RequiresTOTP    bool
	ChallengeToken  string
}

// Dependencies groups required and optional collaborators for the magic link service.
type Dependencies struct {
	Config          *config.Config
	Store           db.MagicLinkBackingStore
	SessionSvc      session.Service
	EmailDispatcher email.Dispatcher
	TOTPSvc         totp.Service
	HookDispatcher  *hooks.Dispatcher
	AuditSvc        audit.Service
}

type service struct {
	cfg             *config.Config
	store           db.MagicLinkBackingStore
	sessionSvc      session.Service
	emailDispatcher email.Dispatcher
	totpSvc         totp.Service
	hookDispatcher  *hooks.Dispatcher
	auditSvc        audit.Service
}

// NewService constructs a magic link Service from deps.
func NewService(deps Dependencies) (Service, error) {
	if deps.Config == nil {
		return nil, autherr.New(autherr.CodeInvalidConfig, "config is required", nil)
	}
	if nilcheck.IsNil(deps.Store) {
		return nil, autherr.New(autherr.CodeInvalidConfig, "store is required", nil)
	}
	if nilcheck.IsNil(deps.SessionSvc) {
		return nil, autherr.New(autherr.CodeInternalError, "session service is required", nil)
	}
	if nilcheck.IsNil(deps.EmailDispatcher) {
		return nil, autherr.New(autherr.CodeInternalError, "email dispatcher is required", nil)
	}
	return &service{
		cfg:             deps.Config,
		store:           deps.Store,
		sessionSvc:      deps.SessionSvc,
		emailDispatcher: deps.EmailDispatcher,
		totpSvc:         deps.TOTPSvc,
		hookDispatcher:  deps.HookDispatcher,
		auditSvc:        deps.AuditSvc,
	}, nil
}

func (s *service) Request(ctx context.Context, emailAddr, ip, userAgent string) error {
	if !s.cfg.MagicLink.Enabled {
		return autherr.New(autherr.CodeMagicLinkNotEnabled, "magic link authentication is disabled", nil)
	}

	normalized := db.NormalizeEmail(emailAddr)
	if normalized == "" {
		return autherr.New(autherr.CodeInvalidEmail, "email is required", nil)
	}

	user, err := s.store.Users().GetByEmail(ctx, normalized)
	if err != nil {
		if errors.Is(err, autherr.New(autherr.CodeNotFound, "", nil)) || errors.Is(err, autherr.New(autherr.CodeUserNotFound, "", nil)) {
			// Equalize work to prevent account enumeration.
			_, _, _ = crypto.GenerateToken()
			return nil
		}
		return err
	}

	var rawHex string
	var tok *db.MagicLinkToken
	var superseded bool
	now := time.Now().UTC()
	// Rotate prior tokens under the per-user lock so concurrent requests
	// cannot leave more than one live token.
	err = s.store.Transaction(ctx, func(tx db.Store) error {
		// MongoDB may retry this callback after a transient commit
		// failure; each attempt must start from clean captures.
		superseded = false
		rawHex = ""
		tok = nil
		locked, err := tx.Users().GetByIDExclusive(ctx, user.ID)
		if err != nil {
			return err
		}
		// The unlocked read can be stale: if the address changed since,
		// this request must not rotate out a token minted for the new
		// address, nor dispatch one for the old.
		if db.NormalizeEmail(locked.Email) != normalized {
			superseded = true
			return nil
		}
		if err := tx.MagicLinkTokens().DeleteByUserID(ctx, user.ID); err != nil {
			return err
		}
		raw, hash, err := crypto.GenerateToken()
		if err != nil {
			return autherr.New(
				autherr.CodeInternalError,
				"failed to generate magic link token",
				err,
			)
		}
		rawHex = raw
		tok = &db.MagicLinkToken{
			ID:        uuid.New(),
			UserID:    user.ID,
			Email:     normalized,
			TokenHash: hash[:],
			ExpiresAt: now.Add(s.cfg.MagicLink.TokenTTL),
			CreatedAt: now,
		}
		return tx.MagicLinkTokens().Create(ctx, tok)
	})
	if err != nil {
		return err
	}
	if superseded {
		return nil
	}

	payload := email.MagicLinkEmailPayload{
		UserID:    user.ID.String(),
		To:        normalized,
		Token:     rawHex,
		ExpiresAt: tok.ExpiresAt,
	}
	if err := s.emailDispatcher.DispatchMagicLink(ctx, payload); err != nil {
		// Never let delivery state reveal whether the account exists: log only
		// a safe classification (the hook error can embed the token/URL), drop
		// the unusable token, and answer exactly like a send.
		code := autherr.CodeEmailDispatchFailed
		var appErr *autherr.Error
		if errors.As(err, &appErr) && appErr.Code() != "" {
			code = appErr.Code()
		}
		slog.ErrorContext(ctx, "magic link email dispatch failed",
			"user_id", user.ID.String(),
			"code", string(code),
			"error_type", fmt.Sprintf("%T", err))
		if delErr := s.store.MagicLinkTokens().DeleteByHash(ctx, tok.TokenHash); delErr != nil {
			slog.WarnContext(ctx, "magic link token cleanup failed", "user_id", user.ID.String(), "err", delErr)
		}
		return nil
	}

	_ = s.hookDispatcher.OnMagicLinkRequested(ctx, hooks.Event{
		UserID:    user.ID.String(),
		Provider:  "magic_link",
		IP:        ip,
		UserAgent: userAgent,
		Timestamp: now,
	})
	s.recordAudit(ctx, &user.ID, "magic_link.requested", ip, userAgent, "")
	return nil
}

func (s *service) Verify(ctx context.Context, rawToken string, sessionType db.SessionType, ip, userAgent string) (*VerifyResult, error) {
	if !s.cfg.MagicLink.Enabled {
		return nil, autherr.New(autherr.CodeMagicLinkNotEnabled, "magic link authentication is disabled", nil)
	}

	now := time.Now().UTC()
	hash, err := crypto.HashToken(rawToken)
	if err != nil {
		s.emitFailure(ctx, nil, "invalid_format", ip, userAgent, now)
		return nil, autherr.New(autherr.CodeMagicLinkTokenInvalid, "invalid magic link token", err)
	}

	tok, err := s.store.MagicLinkTokens().ConsumeByHash(ctx, hash[:], now)
	if err != nil {
		// Both stores report an expired token as not found, so any token
		// outcome collapses into one indistinguishable invalid-token answer.
		// Anything else is an outage and must surface as a 5xx, not a 400.
		if errors.Is(err, autherr.ErrNotFound) ||
			errors.Is(err, autherr.ErrUserNotFound) {
			s.emitFailure(ctx, nil, "invalid_or_replayed", ip, userAgent, now)
			return nil, autherr.New(autherr.CodeMagicLinkTokenInvalid, "invalid or already used magic link token", err)
		}
		s.emitFailure(ctx, nil, "store_error", ip, userAgent, now)
		return nil, autherr.WrapOverride(err, autherr.CodeDatabaseError, "failed to consume magic link token")
	}

	user, err := s.store.Users().GetByID(ctx, tok.UserID)
	if err != nil {
		s.emitFailure(ctx, &tok.UserID, "user_not_found", ip, userAgent, now)
		return nil, autherr.New(autherr.CodeMagicLinkTokenInvalid, "invalid magic link token", err)
	}

	// The link proves only the address it was sent to. A token minted for an
	// address the account no longer owns is spent but never authenticates.
	if db.NormalizeEmail(user.Email) != db.NormalizeEmail(tok.Email) {
		s.emitFailure(ctx, &tok.UserID, "address_changed", ip, userAgent, now)
		return nil, autherr.New(autherr.CodeMagicLinkTokenInvalid, "invalid magic link token", nil)
	}

	if !user.EmailVerified {
		verified, err := s.completeMailboxProof(ctx, user.ID, db.NormalizeEmail(tok.Email))
		if err != nil {
			if errors.Is(err, errMailboxAddressChanged) {
				s.emitFailure(ctx, &user.ID, "address_changed", ip, userAgent, now)
				return nil, autherr.New(autherr.CodeMagicLinkTokenInvalid, "invalid magic link token", nil)
			}
			s.emitFailure(ctx, &user.ID, "verification_failed", ip, userAgent, now)
			return nil, mailboxProofError(err)
		}
		user = verified
	}

	if s.totpSvc != nil {
		enabled, err := s.totpSvc.Status(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if enabled {
			challengeToken, err := s.totpSvc.CreateChallengeToken(ctx, user.ID)
			if err != nil {
				return nil, err
			}
			_ = s.hookDispatcher.OnMagicLinkVerified(ctx, hooks.Event{
				UserID:    user.ID.String(),
				Provider:  "magic_link",
				IP:        ip,
				UserAgent: userAgent,
				Timestamp: now,
			})
			s.recordAudit(ctx, &user.ID, "magic_link.verified", ip, userAgent, `{"requires_totp":true}`)
			return &VerifyResult{
				User:           user.View(),
				RequiresTOTP:   true,
				ChallengeToken: challengeToken,
			}, nil
		}
	}

	sess, rawSess, err := s.sessionSvc.CreateSession(ctx, user.ID, user.CredentialVersion, sessionType, ip, userAgent)
	if err != nil {
		return nil, err
	}

	_ = s.hookDispatcher.OnMagicLinkVerified(ctx, hooks.Event{
		UserID:    user.ID.String(),
		SessionID: sess.ID.String(),
		Provider:  "magic_link",
		IP:        ip,
		UserAgent: userAgent,
		Timestamp: now,
	})
	s.recordAudit(ctx, &user.ID, "magic_link.verified", ip, userAgent, `{"requires_totp":false}`)

	return &VerifyResult{
		User:            user.View(),
		Session:         sess,
		RawSessionToken: rawSess,
	}, nil
}

// mailboxProofError gives the claim-transition failure a stable shape. The
// token is already spent, so a domain conflict or legacy-data problem keeps its
// typed error, while an unexpected failure becomes a database error that
// preserves the cause for logs instead of leaking it to the caller.
func mailboxProofError(err error) error {
	if errors.Is(err, autherr.ErrEmailClaimed) {
		return autherr.ErrEmailClaimed
	}
	if errors.Is(err, autherr.ErrInvalidEmail) {
		return err
	}
	var appErr *autherr.Error
	if errors.As(err, &appErr) &&
		(appErr.Code() == autherr.CodeInvalidToken || appErr.Code() == autherr.CodeTokenExpired) {
		return err
	}
	return autherr.Wrap(err, autherr.CodeDatabaseError, "failed to complete mailbox proof")
}

// errMailboxAddressChanged rejects a proof whose token was minted for an
// address the account no longer owns. The caller maps it to the same
// invalid-token answer as any other spent-token outcome.
var errMailboxAddressChanged = errors.New("mailbox address changed during proof")

// completeMailboxProof runs the same account-claim transition as email
// verification: the redeemed link proves the mailbox, so the address is
// claimed, the credential version rotates (revoking earlier sessions), and
// tokens and sessions minted for the unproven account are purged.
func (s *service) completeMailboxProof(ctx context.Context, userID uuid.UUID, tokenEmail string) (*db.User, error) {
	var verified *db.User
	err := s.store.Transaction(ctx, func(tx db.Store) error {
		owner, err := tx.Users().GetByIDExclusive(ctx, userID)
		if err != nil {
			return err
		}
		// Recheck under the lock: the address read before the transaction can
		// be stale, and the link only proves the mailbox it was sent to.
		if db.NormalizeEmail(owner.Email) != tokenEmail {
			return errMailboxAddressChanged
		}
		// Another proof already completed the transition; return without
		// rotating again or deleting the sessions it just created.
		if owner.EmailVerified {
			verified = owner
			return nil
		}
		if err := tx.Users().SetEmailVerified(ctx, owner.ID, true); err != nil {
			return err
		}
		// Promotion, never takeover: the claim is this account's, and a
		// claim another account already proved fails the whole transition.
		if err := tx.ClaimedEmails().Claim(ctx, owner.Email, owner.ID, true); err != nil {
			return err
		}
		if _, err := tx.Users().IncrementCredentialVersion(ctx, owner.ID); err != nil {
			return err
		}
		if err := db.PurgeUnverifiedLinks(ctx, tx, owner.ID); err != nil {
			return err
		}
		if err := tx.MagicLinkTokens().DeleteByUserID(ctx, owner.ID); err != nil {
			return err
		}
		if _, err := tx.VerificationTokens().DeleteByUserID(ctx, owner.ID); err != nil {
			return err
		}
		if _, err := tx.Sessions().DeleteByUserID(ctx, owner.ID); err != nil {
			return err
		}
		u, err := tx.Users().GetByID(ctx, owner.ID)
		if err != nil {
			return err
		}
		verified = u
		return nil
	})
	if err != nil {
		return nil, err
	}
	return verified, nil
}

func (s *service) emitFailure(ctx context.Context, userID *uuid.UUID, reason, ip, userAgent string, now time.Time) {
	var uid string
	if userID != nil {
		uid = userID.String()
	}
	_ = s.hookDispatcher.OnMagicLinkFailed(ctx, hooks.Event{
		UserID:    uid,
		Provider:  "magic_link",
		IP:        ip,
		UserAgent: userAgent,
		Timestamp: now,
	})
	s.recordAudit(ctx, userID, "magic_link.failed", ip, userAgent, `{"reason":"`+reason+`"}`)
}

func (s *service) recordAudit(ctx context.Context, userID *uuid.UUID, eventType, ip, userAgent, meta string) {
	if s.auditSvc == nil {
		return
	}
	var uid uuid.UUID
	if userID != nil {
		uid = *userID
	}
	if err := s.auditSvc.Record(ctx, &db.AuditLog{
		UserID:    uid,
		EventType: eventType,
		IPAddress: ip,
		UserAgent: userAgent,
		Metadata:  meta,
	}); err != nil {
		slog.WarnContext(ctx, "magic_link audit record failed", "event_type", eventType, "err", err)
	}
}
