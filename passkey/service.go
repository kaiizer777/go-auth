package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/hooks"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/ratelimit"
)

const (
	ceremonyRegistration = "registration"
	ceremonyLogin        = "login"
)

// Service provides WebAuthn / Passkey registration, authentication, and credential management.
type Service interface {
	BeginRegistration(ctx context.Context, userID uuid.UUID) (*protocol.CredentialCreation, error)
	FinishRegistration(ctx context.Context, userID uuid.UUID, name string, r *http.Request) (*db.WebAuthnCredential, error)
	BeginLogin(ctx context.Context, email string) (*protocol.CredentialAssertion, error)
	FinishLogin(ctx context.Context, r *http.Request) (*db.User, error)
	ListCredentials(ctx context.Context, userID uuid.UUID) ([]*db.WebAuthnCredential, error)
	DeleteCredential(ctx context.Context, userID, credID uuid.UUID, r *http.Request) error
}

type service struct {
	wa         *webauthn.WebAuthn
	store      db.PasskeyStore
	cfg        config.WebAuthnConfig
	hooks      *hooks.Dispatcher
	hookCfg    *hooks.Hooks
	audit      audit.Service
	ipResolver *ratelimit.IPResolver
}

var _ Service = (*service)(nil)

// SetIPResolver sets the IP resolver used for passkey audit events.
func (s *service) SetIPResolver(r *ratelimit.IPResolver) {
	s.ipResolver = r
}

// NewService creates a passkey Service configured with cfg and backed by a db.PasskeyStore.
func NewService(
	cfg config.WebAuthnConfig,
	store db.PasskeyStore,
	hookDispatcher *hooks.Dispatcher,
	hookCfg *hooks.Hooks,
	auditSvc audit.Service,
) (Service, error) {
	if nilcheck.IsNil(store) {
		return nil, autherr.New(autherr.CodeInvalidConfig, "store is required", nil)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	waCfg := &webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.UserVerificationRequirement(cfg.UserVerification),
		},
	}
	wa, err := webauthn.New(waCfg)
	if err != nil {
		return nil, autherr.New(autherr.CodeInternalError, "failed to initialize webauthn", err)
	}
	return &service{
		wa:      wa,
		store:   store,
		cfg:     cfg,
		hooks:   hookDispatcher,
		hookCfg: hookCfg,
		audit:   auditSvc,
	}, nil
}

// BeginRegistration starts a passkey registration ceremony for userID.
func (s *service) BeginRegistration(
	ctx context.Context,
	userID uuid.UUID,
) (*protocol.CredentialCreation, error) {
	if userID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	user, err := s.store.Users().GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	creds, err := s.store.WebAuthn().ListCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	waUser := newWebAuthnUser(user, creds)
	exclusions := make([]protocol.CredentialDescriptor, 0, len(creds))
	for _, c := range creds {
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: c.CredentialID,
		})
	}
	options, session, err := s.wa.BeginRegistration(
		waUser,
		webauthn.WithExclusions(exclusions),
	)
	if err != nil {
		return nil, autherr.New(autherr.CodeInternalError, "failed to begin passkey registration", err)
	}
	if err := s.saveChallenge(ctx, &userID, ceremonyRegistration, session); err != nil {
		return nil, err
	}
	return options, nil
}

// FinishRegistration completes a passkey registration ceremony and persists the credential.
func (s *service) FinishRegistration(
	ctx context.Context,
	userID uuid.UUID,
	name string,
	r *http.Request,
) (*db.WebAuthnCredential, error) {
	if userID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	if len(name) > 128 {
		return nil, autherr.New(autherr.CodeValidationError, "passkey name must be at most 128 characters", nil)
	}
	parsed, err := protocol.ParseCredentialCreationResponse(r)
	if err != nil {
		return nil, autherr.New(autherr.CodeValidationError, "invalid passkey registration response", err)
	}
	ch, err := s.store.WebAuthn().ConsumeChallenge(
		ctx,
		parsed.Response.CollectedClientData.Challenge,
		ceremonyRegistration,
		time.Now().UTC(),
	)
	if err != nil {
		return nil, autherr.New(autherr.CodeInvalidToken, "invalid or expired passkey challenge", err)
	}
	if ch.UserID == nil || *ch.UserID != userID {
		return nil, autherr.New(autherr.CodeInvalidToken, "passkey challenge does not match user", nil)
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(ch.SessionData, &session); err != nil {
		return nil, autherr.New(autherr.CodeInternalError, "corrupt passkey session data", err)
	}
	user, err := s.store.Users().GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	creds, err := s.store.WebAuthn().ListCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	waUser := newWebAuthnUser(user, creds)
	cred, err := s.wa.CreateCredential(waUser, session, parsed)
	if err != nil {
		return nil, autherr.New(autherr.CodeInvalidCredentials, "passkey registration verification failed", err)
	}
	now := time.Now().UTC()
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	dbCred := &db.WebAuthnCredential{
		ID:              uuid.New(),
		UserID:          userID,
		CredentialID:    cred.ID,
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          cred.Authenticator.AAGUID,
		SignCount:       cred.Authenticator.SignCount,
		CloneWarning:    cred.Authenticator.CloneWarning,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Transports:      transports,
		Name:            name,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.store.WebAuthn().CreateCredential(ctx, dbCred); err != nil {
		return nil, err
	}
	s.emitAudit(ctx, userID, "passkey.registered", r)
	if s.hookCfg != nil {
		s.emitHook(ctx, "OnPasskeyRegistered", s.hookCfg.OnPasskeyRegistered, userID, r)
	}
	return dbCred, nil
}

// BeginLogin starts a passkey login ceremony. If email is empty or not found,
// it starts a discoverable login ceremony so account existence is not leaked.
func (s *service) BeginLogin(
	ctx context.Context,
	_ string,
) (*protocol.CredentialAssertion, error) {
	options, session, err := s.wa.BeginDiscoverableLogin()
	if err != nil {
		return nil, autherr.New(autherr.CodeInternalError, "failed to begin passkey login", err)
	}
	if err := s.saveChallenge(ctx, nil, ceremonyLogin, session); err != nil {
		return nil, err
	}
	return options, nil
}

// FinishLogin completes a passkey login ceremony and returns the authenticated user.
func (s *service) FinishLogin(
	ctx context.Context,
	r *http.Request,
) (*db.User, error) {
	parsed, err := protocol.ParseCredentialRequestResponse(r)
	if err != nil {
		return nil, autherr.New(autherr.CodeValidationError, "invalid passkey login response", err)
	}
	ch, err := s.store.WebAuthn().ConsumeChallenge(
		ctx,
		parsed.Response.CollectedClientData.Challenge,
		ceremonyLogin,
		time.Now().UTC(),
	)
	if err != nil {
		return nil, autherr.New(autherr.CodeInvalidToken, "invalid or expired passkey challenge", err)
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(ch.SessionData, &session); err != nil {
		return nil, autherr.New(autherr.CodeInternalError, "corrupt passkey session data", err)
	}
	var matchedUser *db.User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		uid, parseErr := uuid.FromBytes(userHandle)
		if parseErr != nil {
			return nil, errors.New("invalid user handle")
		}
		if ch.UserID != nil && *ch.UserID != uid {
			return nil, errors.New("user handle mismatch")
		}
		u, uErr := s.store.Users().GetByID(ctx, uid)
		if uErr != nil {
			return nil, uErr
		}
		creds, cErr := s.store.WebAuthn().ListCredentialsByUserID(ctx, uid)
		if cErr != nil {
			return nil, cErr
		}
		matchedUser = u
		return newWebAuthnUser(u, creds), nil
	}
	var cred *webauthn.Credential
	if ch.UserID != nil {
		u, uErr := s.store.Users().GetByID(ctx, *ch.UserID)
		if uErr != nil {
			return nil, autherr.New(autherr.CodeInvalidCredentials, "passkey login verification failed", uErr)
		}
		creds, cErr := s.store.WebAuthn().ListCredentialsByUserID(ctx, *ch.UserID)
		if cErr != nil {
			return nil, cErr
		}
		matchedUser = u
		cred, err = s.wa.ValidateLogin(newWebAuthnUser(u, creds), session, parsed)
	} else {
		cred, err = s.wa.ValidateDiscoverableLogin(handler, session, parsed)
	}
	if err != nil || matchedUser == nil {
		return nil, autherr.New(autherr.CodeInvalidCredentials, "passkey login verification failed", err)
	}
	var existingCloneWarning bool
	var existingSignCount uint32
	if existing, getErr := s.store.WebAuthn().GetCredentialByID(ctx, cred.ID); getErr == nil {
		existingCloneWarning = existing.CloneWarning
		existingSignCount = existing.SignCount
	}
	if cred.Authenticator.CloneWarning {
		_ = s.store.WebAuthn().UpdateSignCount(ctx, cred.ID, cred.Authenticator.SignCount, true)
		s.emitAudit(ctx, matchedUser.ID, "passkey.clone_detected", r)
		if s.hookCfg != nil {
			s.emitHook(ctx, "OnPasskeyCloneDetected", s.hookCfg.OnPasskeyCloneDetected, matchedUser.ID, r)
		}
		return nil, autherr.New(autherr.CodeInvalidCredentials, "passkey clone detected", nil)
	}
	if cred.Authenticator.SignCount > existingSignCount {
		if err := s.store.WebAuthn().UpdateSignCount(ctx, cred.ID, cred.Authenticator.SignCount, existingCloneWarning); err != nil {
			return nil, err
		}
	}
	s.emitAudit(ctx, matchedUser.ID, "passkey.login", r)
	if s.hookCfg != nil {
		s.emitHook(ctx, "OnPasskeyLogin", s.hookCfg.OnPasskeyLogin, matchedUser.ID, r)
	}
	return matchedUser, nil
}

// ListCredentials returns all registered passkeys for userID.
func (s *service) ListCredentials(
	ctx context.Context,
	userID uuid.UUID,
) ([]*db.WebAuthnCredential, error) {
	if userID == uuid.Nil {
		return nil, autherr.New(autherr.CodeValidationError, "user_id is required", nil)
	}
	return s.store.WebAuthn().ListCredentialsByUserID(ctx, userID)
}

// DeleteCredential removes a passkey belonging to userID.
func (s *service) DeleteCredential(
	ctx context.Context,
	userID uuid.UUID,
	credID uuid.UUID,
	r *http.Request,
) error {
	if userID == uuid.Nil || credID == uuid.Nil {
		return autherr.New(autherr.CodeValidationError, "user_id and credential_id are required", nil)
	}
	if err := s.store.WebAuthn().DeleteCredential(ctx, userID, credID); err != nil {
		return err
	}
	s.emitAudit(ctx, userID, "passkey.deleted", r)
	if s.hookCfg != nil {
		s.emitHook(ctx, "OnPasskeyDeleted", s.hookCfg.OnPasskeyDeleted, userID, r)
	}
	return nil
}

func (s *service) saveChallenge(
	ctx context.Context,
	userID *uuid.UUID,
	ceremony string,
	session *webauthn.SessionData,
) error {
	raw, err := json.Marshal(session)
	if err != nil {
		return autherr.New(autherr.CodeInternalError, "failed to serialize passkey session", err)
	}
	now := time.Now().UTC()
	ch := &db.WebAuthnChallenge{
		ID:          uuid.New(),
		Challenge:   session.Challenge,
		UserID:      userID,
		Ceremony:    ceremony,
		SessionData: raw,
		ExpiresAt:   now.Add(s.cfg.ChallengeTTL),
		CreatedAt:   now,
	}
	return s.store.WebAuthn().CreateChallenge(ctx, ch)
}

func (s *service) emitAudit(ctx context.Context, userID uuid.UUID, eventType string, r *http.Request) {
	if nilcheck.IsNil(s.audit) {
		return
	}
	var ip, ua string
	if r != nil {
		if s.ipResolver != nil {
			ip = s.ipResolver.Resolve(r)
		} else {
			ip = r.RemoteAddr
		}
		ua = r.UserAgent()
	}
	_ = s.audit.Record(ctx, &db.AuditLog{
		UserID:    userID,
		EventType: eventType,
		IPAddress: ip,
		UserAgent: ua,
	})
}

func (s *service) emitHook(
	ctx context.Context,
	name string,
	fn hooks.Func,
	userID uuid.UUID,
	r *http.Request,
) {
	if s.hooks == nil || fn == nil {
		return
	}
	var ip, ua string
	if r != nil {
		if s.ipResolver != nil {
			ip = s.ipResolver.Resolve(r)
		} else {
			ip = r.RemoteAddr
		}
		ua = r.UserAgent()
	}
	_ = s.hooks.Dispatch(ctx, name, fn, hooks.Event{
		UserID:    userID.String(),
		Provider:  "passkey",
		IP:        ip,
		UserAgent: ua,
		Timestamp: time.Now().UTC(),
	})
}

type webauthnUser struct {
	user  *db.User
	creds []webauthn.Credential
}

func newWebAuthnUser(user *db.User, dbCreds []*db.WebAuthnCredential) *webauthnUser {
	creds := make([]webauthn.Credential, 0, len(dbCreds))
	for _, c := range dbCreds {
		transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
		for _, t := range c.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		creds = append(creds, webauthn.Credential{
			ID:              c.CredentialID,
			PublicKey:       c.PublicKey,
			AttestationType: c.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: c.BackupEligible,
				BackupState:    c.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:       c.AAGUID,
				SignCount:    c.SignCount,
				CloneWarning: c.CloneWarning,
			},
		})
	}
	return &webauthnUser{
		user:  user,
		creds: creds,
	}
}

func (u *webauthnUser) WebAuthnID() []byte {
	id := u.user.ID
	return id[:]
}

func (u *webauthnUser) WebAuthnName() string {
	return u.user.Email
}

func (u *webauthnUser) WebAuthnDisplayName() string {
	return u.user.Email
}

func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}
