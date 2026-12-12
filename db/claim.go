package db

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
)

// ReleaseLinkClaim releases the address claim of a link that is being removed,
// but only when nothing else holds the address: neither the owner's own account
// row nor another link of the same owner. The claim names one account, so a
// release is always scoped to the link's owner and can never take an address from
// another account.
//
// Callers invoke it in the same transaction as the link delete, after the row is
// gone, so a stale claim cannot outlive the row that justified it. The owner
// record is read via GetByIDExclusive first: a concurrent attachLink of the same
// owner holds that same per-user lock, so either it commits before this scan (and
// its link is seen, blocking the release) or it waits until after the release
// (and re-claims the address itself). Without the lock, a link inserted between
// the scan and the release would keep the address without its claim.
func ReleaseLinkClaim(ctx context.Context, store Store, link OAuthAccount) error {
	key := NormalizeEmail(link.Email)
	if key == "" {
		return nil
	}
	owner, err := store.Users().GetByIDExclusive(ctx, link.UserID)
	switch {
	case err == nil && owner != nil:
		if NormalizeEmail(owner.Email) == key {
			return nil
		}
	case err != nil && !errors.Is(err, autherr.ErrNotFound) && !errors.Is(err, autherr.ErrUserNotFound):
		return err
	}
	links, err := store.OAuthAccounts().GetByUserID(ctx, link.UserID)
	if err != nil {
		return err
	}
	for _, other := range links {
		if other != nil && NormalizeEmail(other.Email) == key {
			return nil
		}
	}
	return store.ClaimedEmails().Release(ctx, key, link.UserID)
}

// ClaimKey normalises email and validates the result against the same address
// rule the rest of the system enforces (ValidateEmail). It is the only way a
// claim key may be produced: the key is a primary key (SQL) or a collection _id
// (MongoDB), so the value must be an address and not an arbitrary string.
//
// An empty or whitespace-only address yields ("", nil): such an address is never
// claimable and callers keep their existing no-op behaviour. Anything ValidateEmail
// rejects yields ErrInvalidEmail.
func ClaimKey(email string) (string, error) {
	key := NormalizeEmail(email)
	if key == "" {
		return "", nil
	}
	if len(key) > claimKeyMaxLength || ValidateEmail(key) != nil {
		return "", autherr.ErrInvalidEmail
	}
	return key, nil
}

const claimKeyMaxLength = 255

// PurgeUnverifiedLinks deletes the oauth links whose provider never attested the
// user's address, releasing the claim each held. It runs when the account's
// address becomes locally proven: an unverified link is untrusted from then on.
// Attested links are legitimate login methods and are never touched.
func PurgeUnverifiedLinks(ctx context.Context, store Store, userID uuid.UUID) error {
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
		if err := ReleaseLinkClaim(ctx, store, *link); err != nil {
			return err
		}
	}
	return nil
}
