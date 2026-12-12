package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/crypto"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/email"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/session"
)

// Service defines the business operations for core user authentication.
type Service interface {
	// Signup registers a new user account and dispatches a verification email.
	Signup(ctx context.Context, req SignupRequest) (*db.UserView, error)
	// Login authenticates a user by email and password.
	Login(ctx context.Context, req LoginRequest) (*db.UserView, error)
	// Logout invalidates the session identified by the raw session token.
	Logout(ctx context.Context, sessionID string) error
	// VerifyEmail consumes a verification token and marks the user's email verified.
	VerifyEmail(ctx context.Context, req VerifyEmailRequest) (*db.UserView, error)
	// RequestPasswordReset issues a password reset token and dispatches a reset email.
	RequestPasswordReset(ctx context.Context, req PasswordResetRequest) error
	// ResendVerification re-sends a verification email to a still-unverified address.
	ResendVerification(ctx context.Context, req ResendVerificationRequest) error
	// ResetPassword consumes a reset token, updates the password hash, and revokes active sessions.
	ResetPassword(ctx context.Context, req PasswordResetConfirmRequest) (*db.UserView, error)
}

// EmailDispatcher dispatches verification and password reset emails.
// A non-nil error means the email was NOT queued for delivery. The auth
// layer reports generic success on dispatch failure, so implementations
// must log failures before returning them.
type EmailDispatcher interface {
	// DispatchVerification sends an email verification message asynchronously or synchronously.
	DispatchVerification(ctx context.Context, payload email.VerificationEmailPayload) error
	// DispatchPasswordReset sends a password reset message asynchronously or synchronously.
	DispatchPasswordReset(ctx context.Context, payload email.PasswordResetEmailPayload) error
}

type authService struct {
	cfg             config.Config
	store           db.Store
	emailDispatcher EmailDispatcher
	hookDispatcher  *hooks.Dispatcher
	dummyHash       string
	hashParams      crypto.HashParams
}

// SetHookDispatcher configures the lifecycle hook dispatcher for this service.
func (s *authService) SetHookDispatcher(d *hooks.Dispatcher) {
	s.hookDispatcher = d
}

// NewWithStore constructs a new auth Service using an abstract db.Store.
func NewWithStore(cfg config.Config, store db.Store, dispatcher EmailDispatcher) (Service, error) {
	if err := cfg.ValidateForExternalStore(); err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInvalidConfig, "invalid config")
	}
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeDatabaseError, "store is required", nil)
	}

	hashParams := crypto.HashParams{
		Memory:      cfg.Argon2.Memory,
		Time:        cfg.Argon2.Time,
		Parallelism: cfg.Argon2.Parallelism,
		SaltLength:  cfg.Argon2.SaltLength,
		KeyLength:   cfg.Argon2.KeyLength,
	}

	dummyHash, err := crypto.GenerateDummyHash(hashParams)
	if err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInternalError, "failed to generate dummy hash")
	}

	return &authService{
		cfg:             cfg,
		store:           store,
		emailDispatcher: dispatcher,
		dummyHash:       dummyHash,
		hashParams:      hashParams,
	}, nil
}

const signupEqualizeFloor = 100 * time.Millisecond

func waitRemaining(ctx context.Context, start time.Time, target time.Duration) {
	remaining := target - time.Since(start)
	if remaining <= 0 {
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// Signup registers a new user, hashes credentials with Argon2id, creates a verification
// token, and dispatches a verification email. Registering an address that already exists
// is a silent no-op: it performs the same Argon2id work and returns the same generic
// success without writing a password, bumping the credential version, purging OAuth
// links, deleting verification tokens or sessions, or re-sending verification mail.
func (s *authService) Signup(ctx context.Context, req SignupRequest) (*db.UserView, error) {
	if err := db.ValidateEmail(req.Email); err != nil {
		return nil, err
	}
	if err := crypto.ValidatePassword(req.Password, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
		return nil, err
	}

	start := time.Now()
	existing, err := s.store.Users().GetByEmail(ctx, req.Email)
	if err == nil && existing != nil {
		_, _ = crypto.HashPassword(req.Password, s.hashParams)
		waitRemaining(ctx, start, signupEqualizeFloor)
		return nil, nil
	}
	if err != nil && !errors.Is(err, autherr.ErrNotFound) {
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to query user")
	}

	passwordHash, err := crypto.HashPassword(req.Password, s.hashParams)
	if err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInternalError, "failed to hash password")
	}

	rawToken, tokenHash, err := crypto.GenerateToken()
	if err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInternalError, "failed to generate verification token")
	}

	user := db.User{
		ID:            uuid.New(),
		Email:         req.Email,
		PasswordHash:  passwordHash,
		EmailVerified: false,
	}

	now := time.Now().UTC()
	tok := db.VerificationToken{
		TokenHash: tokenHash[:],
		UserID:    user.ID,
		ExpiresAt: now.Add(s.cfg.VerificationTokenExpiry),
		CreatedAt: now,
	}

	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		if err := txStore.Users().Create(ctx, &user); err != nil {
			return err
		}
		// The claim is the only object that serialises a signup against an OAuth
		// link, and it is taken after the insert so the foreign key holds. An
		// unverified claim matches the account this row creates.
		if cerr := txStore.ClaimedEmails().Claim(ctx, user.Email, user.ID, false); cerr != nil {
			return cerr
		}
		tok.UserID = user.ID
		return txStore.VerificationTokens().Create(ctx, &tok)
	})
	if err != nil {
		// A claim held by another account is indistinguishable from a duplicate
		// signup and must stay silent. It is decided here, unconditionally: the
		// re-query below only recognises a loser that has a users row, and a claim
		// held by another account's link has none.
		if errors.Is(err, autherr.ErrEmailClaimed) {
			waitRemaining(ctx, start, signupEqualizeFloor)
			return nil, nil
		}
		// An address the claim key cannot represent is a request error, not a
		// database failure.
		if errors.Is(err, autherr.ErrInvalidEmail) {
			return nil, err
		}
		if existingUser, queryErr := s.store.Users().GetByEmail(ctx, req.Email); queryErr == nil && existingUser != nil {
			// Anti-enumeration parity: concurrent signup succeeded
			waitRemaining(ctx, start, signupEqualizeFloor)
			return nil, nil
		}
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to create user")
	}

	// Dispatch failures stay generic (dispatcher logs them); surfacing
	// would reveal that the address was just registered.
	_ = s.dispatchVerificationEmail(ctx, email.VerificationEmailPayload{
		UserID:    user.ID.String(),
		To:        user.Email,
		Token:     rawToken,
		ExpiresAt: tok.ExpiresAt,
	})

	_ = s.hookDispatcher.OnSignup(ctx, hooks.Event{UserID: user.ID.String()})
	waitRemaining(ctx, start, signupEqualizeFloor)
	return user.View(), nil
}

// Login verifies credentials using constant-time Argon2id comparison and returns the user.
func (s *authService) Login(ctx context.Context, req LoginRequest) (*db.UserView, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}

	user, err := s.store.Users().GetByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			_, _ = crypto.VerifyPassword(req.Password, s.dummyHash)
			return nil, autherr.ErrInvalidCredentials
		}
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to query user")
	}

	match, err := crypto.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !match {
		if err != nil {
			// Empty or unusable hash (OAuth-only account): burn dummy Argon2id
			// work so login timing never reveals the account has no password.
			_, _ = crypto.VerifyPassword(req.Password, s.dummyHash)
		}
		return nil, autherr.ErrInvalidCredentials
	}

	if s.cfg.RequireEmailVerification && !user.EmailVerified {
		return nil, autherr.ErrInvalidCredentials
	}

	_ = s.hookDispatcher.OnLogin(ctx, hooks.Event{UserID: user.ID.String()})
	return user.View(), nil
}

// Logout invalidates the active session by hashed token.
func (s *authService) Logout(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	idHash := session.HashID(sessionID)
	if _, err := s.store.Sessions().DeleteByIDHash(ctx, idHash); err != nil {
		return autherr.Wrap(err, autherr.CodeDatabaseError, "failed to delete session")
	}
	_ = s.hookDispatcher.OnLogout(ctx, hooks.Event{SessionID: idHash})
	return nil
}

// VerifyEmail consumes a single-use verification token and marks the account verified.
// The claim also invalidates the account's unverified OAuth links: they were
// built from a provider claim nobody proved, and the proven owner takes the
// account back.
func (s *authService) VerifyEmail(ctx context.Context, req VerifyEmailRequest) (*db.UserView, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}

	tokenHash, err := crypto.HashToken(req.Token)
	if err != nil {
		return nil, autherr.ErrInvalidToken
	}

	var isExpired bool
	var verifiedUser db.User
	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		tok, err := txStore.VerificationTokens().GetByTokenHash(ctx, tokenHash[:])
		if err != nil {
			if errors.Is(err, autherr.ErrNotFound) {
				return autherr.ErrInvalidToken
			}
			return autherr.Wrap(err, autherr.CodeDatabaseError, "failed to query verification token")
		}

		if time.Now().UTC().After(tok.ExpiresAt) {
			isExpired = true
			_, err := txStore.VerificationTokens().Delete(ctx, tokenHash[:])
			return err
		}

		owner, err := txStore.Users().GetByIDExclusive(ctx, tok.UserID)
		if err != nil {
			return err
		}
		if owner == nil {
			return autherr.ErrUserNotFound
		}

		rows, err := txStore.VerificationTokens().Delete(ctx, tokenHash[:])
		if err != nil {
			return err
		}
		if rows == 0 {
			return autherr.ErrInvalidToken
		}

		if err := txStore.Users().SetEmailVerified(ctx, tok.UserID, true); err != nil {
			return err
		}
		// Promotion, never takeover: the claim is this account's, and a claim a
		// different account already proved fails the whole verification instead of
		// being moved.
		if cerr := txStore.ClaimedEmails().Claim(ctx, owner.Email, tok.UserID, true); cerr != nil {
			return cerr
		}
		if _, err := txStore.Users().IncrementCredentialVersion(ctx, tok.UserID); err != nil {
			return err
		}
		if err := purgeUnverifiedLinks(ctx, txStore, tok.UserID); err != nil {
			return err
		}
		if err := txStore.VerificationTokens().DeleteByUserID(ctx, tok.UserID); err != nil {
			return err
		}
		if err := txStore.Sessions().DeleteByUserID(ctx, tok.UserID); err != nil {
			return err
		}
		u, uerr := txStore.Users().GetByID(ctx, tok.UserID)
		if uerr != nil {
			return uerr
		}
		verifiedUser = *u
		return nil
	})
	if err != nil {
		var appErr *autherr.Error
		if errors.As(err, &appErr) && (appErr.Code() == autherr.CodeInvalidToken || appErr.Code() == autherr.CodeTokenExpired) {
			return nil, err
		}
		if errors.Is(err, autherr.ErrEmailClaimed) {
			return nil, autherr.ErrEmailClaimed
		}
		// A stored address that stopped being claimable (a legacy row) is a data
		// problem the caller can see, not a database outage.
		if errors.Is(err, autherr.ErrInvalidEmail) {
			return nil, err
		}
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to verify email")
	}
	if isExpired {
		return nil, autherr.ErrTokenExpired
	}

	_ = s.hookDispatcher.OnEmailVerified(ctx, hooks.Event{UserID: verifiedUser.ID.String()})
	return verifiedUser.View(), nil
}

// RequestPasswordReset initiates a password reset flow, generating a single-use token.
// Non-existent emails trigger anti-enumeration parity operations and return silent success.
func (s *authService) RequestPasswordReset(ctx context.Context, req PasswordResetRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}

	user, err := s.store.Users().GetByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			// Anti-enumeration timing parity: mirror the known-email transaction
			// (lock + delete + token gen + index lookup). Residual delta from
			// token insert (FK-constrained) and email dispatch is accepted.
			sentinelID := uuid.New()
			_ = s.store.Transaction(ctx, func(txStore db.Store) error {
				_, _ = txStore.Users().GetByIDExclusive(ctx, sentinelID)
				_ = txStore.PasswordResetTokens().DeleteByUserID(ctx, sentinelID)
				_, tokenHash, _ := crypto.GenerateToken()
				_, _ = txStore.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:])
				return nil
			})
			return nil
		}
		return autherr.Wrap(err, autherr.CodeDatabaseError, "failed to query user")
	}

	var rawToken string
	var tokenExpiresAt time.Time
	// Invalidate prior unconsumed reset tokens. Serialize per-user via
	// GetByIDExclusive so concurrent requests under READ COMMITTED cannot race.
	if terr := s.store.Transaction(ctx, func(txStore db.Store) error {
		if _, err := txStore.Users().GetByIDExclusive(ctx, user.ID); err != nil {
			return err
		}
		if err := txStore.PasswordResetTokens().DeleteByUserID(ctx, user.ID); err != nil {
			return err
		}

		tok, tokenHash, gerr := crypto.GenerateToken()
		if gerr != nil {
			return autherr.Wrap(gerr, autherr.CodeInternalError, "failed to generate password reset token")
		}
		rawToken = tok

		now := time.Now().UTC()
		resetToken := db.PasswordResetToken{
			TokenHash: tokenHash[:],
			UserID:    user.ID,
			ExpiresAt: now.Add(s.cfg.PasswordResetTokenExpiry),
			CreatedAt: now,
		}
		tokenExpiresAt = resetToken.ExpiresAt

		return txStore.PasswordResetTokens().Create(ctx, &resetToken)
	}); terr != nil {
		return autherr.Wrap(terr, autherr.CodeDatabaseError, "failed to create password reset token")
	}

	// Dispatch failures stay generic (dispatcher logs them); surfacing
	// would reveal that the address is registered.
	_ = s.dispatchPasswordResetEmail(ctx, email.PasswordResetEmailPayload{
		UserID:    user.ID.String(),
		To:        user.Email,
		Token:     rawToken,
		ExpiresAt: tokenExpiresAt,
	})

	_ = s.hookDispatcher.OnPasswordResetRequested(ctx, hooks.Event{UserID: user.ID.String()})
	return nil
}

// ResendVerification re-sends the verification email to a still-unverified
// address. Unknown and already-verified addresses return silent success with
// parity work and zero writes, so the outcome is indistinguishable; a
// dispatch failure returns the same silent success (the dispatcher logs
// it). Prior unconsumed verification tokens rotate (reset-style
// DeleteByUserID + Create), so a leaked prior token dies with the resend.
func (s *authService) ResendVerification(ctx context.Context, req ResendVerificationRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}

	user, err := s.store.Users().GetByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			s.resendParityWork(ctx)
			return nil
		}
		return autherr.Wrap(err, autherr.CodeDatabaseError, "failed to query user")
	}
	if user.EmailVerified {
		s.resendParityWork(ctx)
		return nil
	}

	var rawToken string
	var tokenExpiresAt time.Time
	var alreadyVerified bool
	// Serialize per-user via GetByIDExclusive so concurrent resends under
	// READ COMMITTED cannot leave two live tokens. The locked row is
	// rechecked because VerifyEmail may have committed between the
	// non-exclusive lookup above and this lock; without the recheck a
	// resend would rotate in a fresh usable token after verification.
	if terr := s.store.Transaction(ctx, func(txStore db.Store) error {
		locked, err := txStore.Users().GetByIDExclusive(ctx, user.ID)
		if err != nil {
			return err
		}
		if locked != nil && locked.EmailVerified {
			alreadyVerified = true
			return nil
		}
		if err := txStore.VerificationTokens().DeleteByUserID(ctx, user.ID); err != nil {
			return err
		}

		tok, tokenHash, gerr := crypto.GenerateToken()
		if gerr != nil {
			return autherr.Wrap(gerr, autherr.CodeInternalError, "failed to generate verification token")
		}
		rawToken = tok

		now := time.Now().UTC()
		verificationToken := db.VerificationToken{
			TokenHash: tokenHash[:],
			UserID:    user.ID,
			ExpiresAt: now.Add(s.cfg.VerificationTokenExpiry),
			CreatedAt: now,
		}
		tokenExpiresAt = verificationToken.ExpiresAt

		return txStore.VerificationTokens().Create(ctx, &verificationToken)
	}); terr != nil {
		return autherr.Wrap(terr, autherr.CodeDatabaseError, "failed to create verification token")
	}
	if alreadyVerified {
		return nil
	}

	// Dispatch failures stay generic (dispatcher logs them); surfacing
	// would reveal a registered, unverified address.
	_ = s.dispatchVerificationEmail(ctx, email.VerificationEmailPayload{
		UserID:    user.ID.String(),
		To:        user.Email,
		Token:     rawToken,
		ExpiresAt: tokenExpiresAt,
	})

	return nil
}

// resendParityWork mirrors the known-unverified resend transaction (lock +
// delete + token gen + index lookup) so unknown and verified addresses cost
// the same shape of work and stay silent with zero writes.
func (s *authService) resendParityWork(ctx context.Context) {
	sentinelID := uuid.New()
	_ = s.store.Transaction(ctx, func(txStore db.Store) error {
		_, _ = txStore.Users().GetByIDExclusive(ctx, sentinelID)
		_ = txStore.VerificationTokens().DeleteByUserID(ctx, sentinelID)
		_, tokenHash, _ := crypto.GenerateToken()
		_, _ = txStore.VerificationTokens().GetByTokenHash(ctx, tokenHash[:])
		return nil
	})
}

// ResetPassword consumes a reset token, updates the password hash, and purges all
// active password reset tokens for the user (ASVS L1 token invalidation). A
// consumed token also proves the caller reads the mailbox, so the account is
// marked email-verified and its unverified OAuth links are deleted: an attested
// link keeps working, a link built from an unverified provider claim does not.
func (s *authService) ResetPassword(ctx context.Context, req PasswordResetConfirmRequest) (*db.UserView, error) {
	if err := crypto.ValidatePassword(req.NewPassword, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
		return nil, err
	}

	tokenHash, err := crypto.HashToken(req.Token)
	if err != nil {
		return nil, autherr.ErrInvalidToken
	}

	// Cheap existence/expiry gate before the expensive Argon2id hash: unknown
	// or expired tokens must not trigger a ~64MiB hashing operation.
	tok, err := s.store.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:])
	if err != nil {
		if errors.Is(err, autherr.ErrNotFound) {
			return nil, autherr.ErrInvalidToken
		}
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to query password reset token")
	}

	if time.Now().UTC().After(tok.ExpiresAt) {
		_, _ = s.store.PasswordResetTokens().Delete(ctx, tokenHash[:])
		return nil, autherr.ErrTokenExpired
	}

	newHash, err := crypto.HashPassword(req.NewPassword, s.hashParams)
	if err != nil {
		return nil, autherr.Wrap(err, autherr.CodeInternalError, "failed to hash password")
	}

	var resetUser db.User
	err = s.store.Transaction(ctx, func(txStore db.Store) error {
		if _, err := txStore.Users().GetByIDExclusive(ctx, tok.UserID); err != nil {
			return err
		}

		consumed, err := txStore.PasswordResetTokens().ConsumeToken(ctx, tokenHash[:], time.Now().UTC())
		if err != nil {
			return err
		}
		if !consumed {
			if countTok, _ := txStore.PasswordResetTokens().GetByTokenHash(ctx, tokenHash[:]); countTok != nil {
				_, _ = txStore.PasswordResetTokens().Delete(ctx, tokenHash[:])
				return autherr.ErrTokenExpired
			}
			return autherr.ErrInvalidToken
		}

		if err := txStore.Users().UpdatePassword(ctx, tok.UserID, newHash); err != nil {
			return err
		}
		// A consumed reset token proves the caller reads the mailbox, so the
		// address is now locally verified: claimed for link attachment, and no
		// unverified provider link may keep minting sessions on this account.
		if err := txStore.Users().SetEmailVerified(ctx, tok.UserID, true); err != nil {
			return err
		}
		if _, err := txStore.Users().IncrementCredentialVersion(ctx, tok.UserID); err != nil {
			return err
		}

		if err := purgeUnverifiedLinks(ctx, txStore, tok.UserID); err != nil {
			return err
		}

		if err := txStore.PasswordResetTokens().DeleteByUserID(ctx, tok.UserID); err != nil {
			return err
		}

		if err := txStore.Sessions().DeleteByUserID(ctx, tok.UserID); err != nil {
			return err
		}

		u, err := txStore.Users().GetByID(ctx, tok.UserID)
		if err != nil {
			return err
		}
		// The consumed token proves the mailbox, so the claim is promoted exactly
		// as mailbox verification does. An unverified claim would leave an address
		// the owner just proved open to a provider takeover.
		if cerr := txStore.ClaimedEmails().Claim(ctx, u.Email, tok.UserID, true); cerr != nil {
			return cerr
		}
		resetUser = *u
		return nil
	})
	if err != nil {
		var appErr *autherr.Error
		if errors.As(err, &appErr) && (appErr.Code() == autherr.CodeInvalidToken || appErr.Code() == autherr.CodeTokenExpired) {
			return nil, err
		}
		if errors.Is(err, autherr.ErrEmailClaimed) {
			return nil, err
		}
		// A stored address that stopped being claimable (a legacy row) is a data
		// problem the caller can see, not a database outage.
		if errors.Is(err, autherr.ErrInvalidEmail) {
			return nil, err
		}
		return nil, autherr.Wrap(err, autherr.CodeDatabaseError, "failed to reset password")
	}

	_ = s.hookDispatcher.OnPasswordReset(ctx, hooks.Event{UserID: resetUser.ID.String()})
	return resetUser.View(), nil
}

// purgeUnverifiedLinks deletes the oauth links whose provider never attested the
// address. It runs when the account's address becomes locally proven: from then
// on an unverified link is untrusted, so it is removed instead of left behind to
// be rejected on its next callback. Attested links are legitimate login methods
// and are never touched.
func purgeUnverifiedLinks(ctx context.Context, store db.Store, userID uuid.UUID) error {
	links, err := store.OAuthAccounts().GetByUserID(ctx, userID)
	if err != nil {
		return err
	}
	for _, link := range links {
		if link == nil || link.Verified {
			continue
		}
		if err := store.OAuthAccounts().Delete(ctx, link.ID); err != nil {
			return err
		}
		if err := db.ReleaseLinkClaim(ctx, store, *link); err != nil {
			return err
		}
	}
	return nil
}

func (s *authService) dispatchVerificationEmail(ctx context.Context, payload email.VerificationEmailPayload) error {
	if nilcheck.IsNil(s.emailDispatcher) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.emailDispatcher.DispatchVerification(context.WithoutCancel(ctx), payload)
}

func (s *authService) dispatchPasswordResetEmail(ctx context.Context, payload email.PasswordResetEmailPayload) error {
	if nilcheck.IsNil(s.emailDispatcher) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.emailDispatcher.DispatchPasswordReset(context.WithoutCancel(ctx), payload)
}
