package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"privo.club/privo/internal/ids"
)

// Org is an organisation.
type Org struct {
	ID   OrgID
	Slug string
	Name string
}

// EnsureOrg returns the org with slug, creating it if needed.
func (s *Store) EnsureOrg(ctx context.Context, slug, name string) (Org, error) {
	var o Org
	err := s.tx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `SELECT id, slug, name FROM orgs WHERE slug = ?`, slug)
		err := row.Scan(&o.ID, &o.Slug, &o.Name)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		o = Org{ID: OrgID(ids.New()), Slug: slug, Name: name}
		_, err = tx.ExecContext(ctx, `INSERT INTO orgs (id, slug, name, created_at) VALUES (?, ?, ?, ?)`,
			o.ID, o.Slug, o.Name, ts(time.Now()))
		return err
	})
	return o, err
}

// OrgBySlug returns the org with slug, or ErrNotFound. It never creates one.
func (s *Store) OrgBySlug(ctx context.Context, slug string) (Org, error) {
	var o Org
	err := s.r.QueryRowContext(ctx, `SELECT id, slug, name FROM orgs WHERE slug = ?`, slug).Scan(&o.ID, &o.Slug, &o.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return Org{}, ErrNotFound
	}
	return o, err
}

// ListOrgs returns every organisation in creation order.
func (s *Store) ListOrgs(ctx context.Context) ([]Org, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, slug, name FROM orgs ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Org
	for rows.Next() {
		var o Org
		if err := rows.Scan(&o.ID, &o.Slug, &o.Name); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// OrgKey is one version of an org's wrapped data key (ADR 0013).
type OrgKey struct {
	Version    uint32
	Provider   string
	KeyRef     string
	WrappedDEK []byte
}

// CurrentOrgKey returns the newest key version of an org.
func (s *Store) CurrentOrgKey(ctx context.Context, org OrgID) (OrgKey, error) {
	var k OrgKey
	err := s.r.QueryRowContext(ctx, `
		SELECT version, provider, key_ref, wrapped_dek FROM org_keys
		WHERE org_id = ? ORDER BY version DESC LIMIT 1`, org).
		Scan(&k.Version, &k.Provider, &k.KeyRef, &k.WrappedDEK)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

// OrgKeyVersion returns a specific key version of an org.
func (s *Store) OrgKeyVersion(ctx context.Context, org OrgID, version uint32) (OrgKey, error) {
	k := OrgKey{Version: version}
	err := s.r.QueryRowContext(ctx, `
		SELECT provider, key_ref, wrapped_dek FROM org_keys WHERE org_id = ? AND version = ?`, org, version).
		Scan(&k.Provider, &k.KeyRef, &k.WrappedDEK)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

// InsertOrgKey stores a new key version. It fails with ErrConflict if the version exists.
func (s *Store) InsertOrgKey(ctx context.Context, org OrgID, k OrgKey) error {
	_, err := s.w.ExecContext(ctx, `
		INSERT INTO org_keys (org_id, version, provider, key_ref, wrapped_dek, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, org, k.Version, k.Provider, k.KeyRef, k.WrappedDEK, ts(time.Now()))
	return mapErr(err)
}

// ListOrgKeys returns every key version of an org, oldest first.
func (s *Store) ListOrgKeys(ctx context.Context, org OrgID) ([]OrgKey, error) {
	rows, err := s.r.QueryContext(ctx, `
		SELECT version, provider, key_ref, wrapped_dek FROM org_keys
		WHERE org_id = ? ORDER BY version ASC`, org)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []OrgKey
	for rows.Next() {
		var k OrgKey
		if err := rows.Scan(&k.Version, &k.Provider, &k.KeyRef, &k.WrappedDEK); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// UpdateOrgKeyWrappedDEK replaces the wrapped DEK for one local org key version
// during KEK rotation (ADR 0003) using compare-and-swap on expectedOldWrapped,
// and records the admin audit event in the same transaction. Non-local (KMS)
// provider rows are never modified.
func (s *Store) UpdateOrgKeyWrappedDEK(ctx context.Context, org OrgID, version uint32, expectedOldWrapped, wrapped []byte, ev AuditEvent) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE org_keys SET wrapped_dek = ?
			WHERE org_id = ? AND version = ? AND provider = 'local' AND wrapped_dek = ?`,
			wrapped, org, version, expectedOldWrapped)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			if err := tx.QueryRowContext(ctx, `
				SELECT 1 FROM org_keys WHERE org_id = ? AND version = ? AND provider = 'local'`,
				org, version).Scan(&exists); err == nil {
				return ErrConflict
			}
			return ErrNotFound
		}
		if ev.Action != "" {
			ev.Phase = "admin"
			if err := insertAudit(ctx, tx, org, []AuditEvent{ev}); err != nil {
				return err
			}
		}
		return nil
	})
}
