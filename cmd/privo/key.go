package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"privo.club/privo/internal/audit"
	"privo.club/privo/internal/config"
	"privo.club/privo/internal/keyring"
	"privo.club/privo/internal/store"
	"privo.club/privo/internal/vault"
)

type rotationSummary struct {
	Orgs             int  `json:"orgs"`
	Rewrapped        int  `json:"rewrapped"`
	AlreadyCurrent   int  `json:"already_current"`
	SkippedNonLocal  int  `json:"skipped_non_local"`
	AuditKeyEndorsed bool `json:"audit_key_endorsed"`
}

// rotateAllOrgs re-wraps every local org DEK wrapped under Previous() so it is
// wrapped under Current() and endorses the retiring audit signing key when that
// key wrapped a DEK or appears in the org's audit chain. Shared by `privo serve`
// startup and `privo key rotate` so both paths enforce identical invariants.
func rotateAllOrgs(ctx context.Context, st *store.Store, kr *keyring.Keyring, keys vault.KeyProvider, actor, actorID, client string) (rotationSummary, error) {
	orgs, err := st.ListOrgs(ctx)
	if err != nil {
		return rotationSummary{}, err
	}
	hasDistinctPrev := len(keys.Previous()) > 0 && subtle.ConstantTimeCompare(keys.Current(), keys.Previous()) != 1
	summary := rotationSummary{Orgs: len(orgs)}
	for _, org := range orgs {
		res, err := kr.RewrapLocal(ctx, org.ID, actor, actorID, client)
		if err != nil {
			return summary, err
		}
		summary.Rewrapped += res.Rewrapped
		summary.AlreadyCurrent += res.AlreadyCurrent
		summary.SkippedNonLocal += res.SkippedNonLocal
		if !hasDistinctPrev {
			continue
		}
		sealer := &audit.Sealer{Store: st, Keys: keys, Org: org.ID}
		if res.Rewrapped > 0 {
			if err := sealer.Endorse(ctx); err != nil {
				return summary, fmt.Errorf("endorse previous audit signing key: %w", err)
			}
			summary.AuditKeyEndorsed = true
			continue
		}
		// When nothing was re-wrapped (e.g., crash recovery after DEKs were
		// already rotated), endorse only if the previous key actually signed
		// blocks/prunes or endorsed an earlier key, so a swapped or mistaken
		// PRIVO_MASTER_KEY_PREVIOUS never pollutes audit_keys.
		endorsed, err := sealer.EndorseIfUsed(ctx)
		if err != nil {
			return summary, fmt.Errorf("endorse previous audit signing key: %w", err)
		}
		if endorsed {
			summary.AuditKeyEndorsed = true
		}
	}
	return summary, nil
}

// keyCmd runs `privo key rotate [--online]`: it re-wraps every local org DEK
// wrapped under PRIVO_MASTER_KEY_PREVIOUS[_FILE] so it is wrapped under
// PRIVO_MASTER_KEY[_FILE], and endorses the previous audit signing key so
// pre-rotation audit blocks keep verifying once the retiring key is removed
// (ADR 0003, ADR 0028).
//
// By default it refuses to rotate while another `privo serve` holds the writer
// lease, because a running server holding only the retiring master key will
// fail decryption once its 5-minute DEK cache expires. Pass `--online` only
// when you are restarting `privo serve` immediately afterward.
func keyCmd(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	online := false
	switch {
	case len(args) == 1 && args[0] == "rotate":
	case len(args) == 2 && args[0] == "rotate" && args[1] == "--online":
		online = true
	default:
		_, _ = fmt.Fprintln(stderr, "usage: privo key rotate [--online]")
		return 2
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: invalid configuration:\n%v\n", err)
		return 2
	}
	keys, err := vault.LoadKeyProvider(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: %v\n", err)
		return 2
	}
	hasPrev := len(keys.Previous()) > 0
	if hasPrev && subtle.ConstantTimeCompare(keys.Current(), keys.Previous()) == 1 {
		_, _ = fmt.Fprintln(stderr, "privo key rotate: PRIVO_MASTER_KEY and PRIVO_MASTER_KEY_PREVIOUS are the same key")
		return 2
	}
	dbPath := filepath.Join(cfg.DataDir, "privo.db")
	if _, err := os.Stat(dbPath); err != nil {
		_, _ = fmt.Fprintf(stderr, "privo key rotate: database not found at %s\n", dbPath)
		return 1
	}

	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DataDir)
	usedShared := false
	if errors.Is(err, store.ErrLeaseHeld) {
		if !online {
			_, _ = fmt.Fprintln(stderr, "privo key rotate: database is in use by a running privo serve; stop privo first, or restart privo with both PRIVO_MASTER_KEY_FILE and PRIVO_MASTER_KEY_PREVIOUS_FILE set (pass --online only if you will restart privo immediately)")
			return 1
		}
		st, err = store.OpenShared(ctx, cfg.DataDir)
		usedShared = err == nil
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	kr := keyring.New(st, keys)
	summary, err := rotateAllOrgs(ctx, st, kr, keys, "cli", "cli", "cli")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo key rotate: %v\n", err)
		return 1
	}
	if summary.Orgs == 0 {
		_, _ = fmt.Fprintln(stderr, "privo key rotate: database has no organisations")
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(summary)
	if usedShared {
		_, _ = fmt.Fprintln(stderr, "WARNING: rotated online while privo serve holds the writer lease; restart privo serve with PRIVO_MASTER_KEY_FILE immediately before its 5-minute DEK cache expires.")
	}
	switch {
	case summary.Rewrapped > 0 || summary.AuditKeyEndorsed:
		_, _ = fmt.Fprintln(stderr, "All org keys are wrapped under the current master key and the retiring audit key is endorsed. You may now remove PRIVO_MASTER_KEY_PREVIOUS_FILE and restart Privo.")
	case hasPrev:
		_, _ = fmt.Fprintln(stderr, "WARNING: 0 org keys re-wrapped and PRIVO_MASTER_KEY_PREVIOUS was never used to sign audit blocks — verify PRIVO_MASTER_KEY and PRIVO_MASTER_KEY_PREVIOUS are not swapped.")
	default:
		_, _ = fmt.Fprintln(stderr, "All org keys are already wrapped under the current master key.")
	}
	return 0
}
