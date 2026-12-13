// Package keyring manages per-organisation data keys (ADR 0003, 0013).
//
// Each org key version records the provider and key reference that wrap it,
// so self-hosted master keys, a cloud KMS and customer-managed keys can sit
// side by side. Unwrapped DEKs are cached briefly in memory only.
package keyring

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"privo.club/privo/internal/ids"
	"privo.club/privo/internal/store"
	"privo.club/privo/internal/vault"
)

// LocalProvider is the provider name for the self-hosted master key.
const LocalProvider = "local"

// DefaultCacheTTL bounds how long an unwrapped DEK stays in memory.
const DefaultCacheTTL = 5 * time.Minute

// Store is the subset of the store the keyring needs.
type Store interface {
	CurrentOrgKey(ctx context.Context, org store.OrgID) (store.OrgKey, error)
	OrgKeyVersion(ctx context.Context, org store.OrgID, version uint32) (store.OrgKey, error)
	ListOrgKeys(ctx context.Context, org store.OrgID) ([]store.OrgKey, error)
	InsertOrgKey(ctx context.Context, org store.OrgID, k store.OrgKey) error
	UpdateOrgKeyWrappedDEK(ctx context.Context, org store.OrgID, version uint32, expectedOldWrapped, wrapped []byte, ev store.AuditEvent) error
}

// Keyring resolves and caches org data keys.
type Keyring struct {
	store     Store
	providers map[string]vault.KeyProvider
	ttl       time.Duration
	now       func() time.Time

	mu    sync.Mutex
	cache map[cacheKey]cached
}

type cacheKey struct {
	org     store.OrgID
	version uint32
}

type cached struct {
	dek     []byte
	expires time.Time
}

// New returns a keyring with the local provider registered.
func New(s Store, local vault.KeyProvider) *Keyring {
	return &Keyring{
		store:     s,
		providers: map[string]vault.KeyProvider{LocalProvider: local},
		ttl:       DefaultCacheTTL,
		now:       time.Now,
		cache:     map[cacheKey]cached{},
	}
}

// EnsureOrgKey creates the first DEK for an org if it has none.
func (k *Keyring) EnsureOrgKey(ctx context.Context, org store.OrgID) error {
	if _, err := k.store.CurrentOrgKey(ctx, org); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	dek, err := vault.NewKey()
	if err != nil {
		return err
	}
	wrapped, err := vault.WrapDEK(k.providers[LocalProvider].Current(), dek, string(org), 1)
	if err != nil {
		return err
	}
	err = k.store.InsertOrgKey(ctx, org, store.OrgKey{Version: 1, Provider: LocalProvider, KeyRef: "master", WrappedDEK: wrapped})
	if errors.Is(err, store.ErrConflict) {
		return nil // created concurrently
	}
	return err
}

// Current returns the newest DEK version for an org.
func (k *Keyring) Current(ctx context.Context, org store.OrgID) (uint32, []byte, error) {
	rec, err := k.store.CurrentOrgKey(ctx, org)
	if err != nil {
		return 0, nil, fmt.Errorf("keyring: %w", err)
	}
	dek, err := k.unwrap(org, rec)
	return rec.Version, dek, err
}

// DEK returns a specific DEK version for an org.
func (k *Keyring) DEK(ctx context.Context, org store.OrgID, version uint32) ([]byte, error) {
	if dek := k.cached(org, version); dek != nil {
		return dek, nil
	}
	rec, err := k.store.OrgKeyVersion(ctx, org, version)
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	return k.unwrap(org, rec)
}

func (k *Keyring) cached(org store.OrgID, version uint32) []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	c, ok := k.cache[cacheKey{org, version}]
	if !ok || k.now().After(c.expires) {
		delete(k.cache, cacheKey{org, version})
		return nil
	}
	return c.dek
}

func (k *Keyring) unwrap(org store.OrgID, rec store.OrgKey) ([]byte, error) {
	if dek := k.cached(org, rec.Version); dek != nil {
		return dek, nil
	}
	p, ok := k.providers[rec.Provider]
	if !ok {
		return nil, fmt.Errorf("keyring: provider %q is not configured", rec.Provider)
	}
	dek, err := vault.UnwrapDEK(p.Current(), rec.WrappedDEK, string(org), rec.Version)
	if err != nil && p.Previous() != nil {
		dek, err = vault.UnwrapDEK(p.Previous(), rec.WrappedDEK, string(org), rec.Version)
	}
	if err != nil {
		return nil, fmt.Errorf("keyring: cannot unwrap key version %d: %w", rec.Version, err)
	}
	k.mu.Lock()
	k.cache[cacheKey{org, rec.Version}] = cached{dek: dek, expires: k.now().Add(k.ttl)}
	k.mu.Unlock()
	return dek, nil
}

// RewrapResult reports what RewrapLocal did for an organisation's keys.
type RewrapResult struct {
	Rewrapped       int
	AlreadyCurrent  int
	SkippedNonLocal int
}

// RewrapLocal re-wraps every local org DEK wrapped under the previous master
// key so it is wrapped under the current master key (ADR 0003). Existing
// credentials remain decryptable without touching credential rows because the
// underlying DEK bytes and version stay identical. All local versions are
// validated and re-wrapped in memory before any row is written, and each row
// update uses compare-and-swap on the previous ciphertext. Safe to call
// repeatedly: keys already wrapped under Current() are left untouched.
func (k *Keyring) RewrapLocal(ctx context.Context, org store.OrgID, actor, actorID, client string) (RewrapResult, error) {
	p, ok := k.providers[LocalProvider]
	if !ok || p == nil || len(p.Current()) == 0 {
		return RewrapResult{}, errors.New("keyring: local key provider is not configured")
	}
	keys, err := k.store.ListOrgKeys(ctx, org)
	if err != nil {
		return RewrapResult{}, fmt.Errorf("keyring: list org keys: %w", err)
	}
	type pending struct {
		version uint32
		oldWrap []byte
		newWrap []byte
		dek     []byte
	}
	var res RewrapResult
	var plan []pending
	for _, rec := range keys {
		if rec.Provider != LocalProvider {
			res.SkippedNonLocal++
			continue
		}
		if _, err := vault.UnwrapDEK(p.Current(), rec.WrappedDEK, string(org), rec.Version); err == nil {
			res.AlreadyCurrent++
			continue
		}
		if len(p.Previous()) == 0 {
			return RewrapResult{}, fmt.Errorf("keyring: key version %d cannot be unwrapped by the current master key (set PRIVO_MASTER_KEY_PREVIOUS_FILE to the retiring key)", rec.Version)
		}
		dek, err := vault.UnwrapDEK(p.Previous(), rec.WrappedDEK, string(org), rec.Version)
		if err != nil {
			return RewrapResult{}, fmt.Errorf("keyring: cannot unwrap key version %d with current or previous master key: %w", rec.Version, err)
		}
		wrapped, err := vault.WrapDEK(p.Current(), dek, string(org), rec.Version)
		if err != nil {
			return RewrapResult{}, fmt.Errorf("keyring: wrap key version %d: %w", rec.Version, err)
		}
		plan = append(plan, pending{version: rec.Version, oldWrap: rec.WrappedDEK, newWrap: wrapped, dek: dek})
	}
	for _, item := range plan {
		ev := store.AuditEvent{
			ID:       ids.New(),
			CallID:   ids.New(),
			Time:     k.now(),
			Actor:    actor,
			ActorID:  actorID,
			Client:   client,
			Action:   fmt.Sprintf("key.rewrap:v%d", item.version),
			Decision: "allow",
			Outcome:  "ok",
		}
		if err := k.store.UpdateOrgKeyWrappedDEK(ctx, org, item.version, item.oldWrap, item.newWrap, ev); err != nil {
			return res, fmt.Errorf("keyring: update key version %d: %w", item.version, err)
		}
		k.mu.Lock()
		k.cache[cacheKey{org, item.version}] = cached{dek: item.dek, expires: k.now().Add(k.ttl)}
		k.mu.Unlock()
		res.Rewrapped++
	}
	return res, nil
}
