package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"privo.club/privo/internal/audit"
	"privo.club/privo/internal/config"
	"privo.club/privo/internal/keyring"
	"privo.club/privo/internal/store"
	"privo.club/privo/internal/vault"
)

// keyCmd runs `privo key rotate`: it re-wraps every local org DEK wrapped under
// PRIVO_MASTER_KEY_PREVIOUS[_FILE] so it is wrapped under PRIVO_MASTER_KEY[_FILE],
// and endorses the previous audit signing key so pre-rotation audit blocks keep
// verifying once the retiring key is removed (ADR 0003, ADR 0028).
// It works both offline and while the server is running.
func keyCmd(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) != 1 || args[0] != "rotate" {
		_, _ = fmt.Fprintln(stderr, "usage: privo key rotate")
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
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DataDir)
	if err != nil {
		st, err = store.OpenShared(ctx, cfg.DataDir)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	org, err := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: %v\n", err)
		return 1
	}
	kr := keyring.New(st, keys)
	res, err := kr.RewrapLocal(ctx, org.ID, "cli", "cli", "cli")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo key rotate: %v\n", err)
		return 1
	}
	endorsed := false
	if len(keys.Previous()) > 0 {
		sealer := &audit.Sealer{Store: st, Keys: keys, Org: org.ID}
		if err := sealer.Endorse(ctx); err != nil {
			_, _ = fmt.Fprintf(stderr, "privo key rotate: endorse previous audit signing key: %v\n", err)
			return 1
		}
		endorsed = true
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"rewrapped":          res.Rewrapped,
		"already_current":    res.AlreadyCurrent,
		"skipped_non_local":  res.SkippedNonLocal,
		"audit_key_endorsed": endorsed,
	})
	if res.Rewrapped > 0 || endorsed {
		_, _ = fmt.Fprintln(stderr, "All org keys are wrapped under the current master key and the retiring audit key is endorsed. You may now remove PRIVO_MASTER_KEY_PREVIOUS_FILE and restart Privo.")
	} else {
		_, _ = fmt.Fprintln(stderr, "All org keys are already wrapped under the current master key.")
	}
	return 0
}
