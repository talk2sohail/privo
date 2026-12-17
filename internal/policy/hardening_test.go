package policy

import (
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"privo.club/privo/internal/store"
)

func TestInvalidDefaultFailsClosedEvenWithGrantsAndAnnotations(t *testing.T) {
	now := time.Now()
	req := Request{
		Roles:       []string{"member"},
		TokenID:     "tok-1",
		UserID:      "u-1",
		Teams:       []string{"everyone"},
		Server:      "github",
		Tool:        "get_issue",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}
	grant := store.Policy{
		ID:       "grant-1",
		Server:   "github",
		Tool:     "get_issue",
		Subject:  "user:u-1",
		Action:   store.ActionAllow,
		Priority: 100,
		GrantOf:  "apr-1",
	}

	for _, bad := range []string{"", "ALLOW", " allow", "allow ", "maybe", "none", "bypass", "allow\x00", "deny\n"} {
		dec := Evaluate([]store.Policy{grant}, req, bad, now)
		if dec.Action != store.ActionDeny {
			t.Errorf("Evaluate(bad default %q with grant + readOnlyHint) = %q (%s), want deny", bad, dec.Action, dec.Reason)
		}
	}

	// An explicit matching allow rule still takes precedence over an invalid default.
	explicitAllow := rule("r1", "github", "get_issue", "*", store.ActionAllow, 10)
	if dec := Evaluate([]store.Policy{explicitAllow}, req, "corrupted", now); dec.Action != store.ActionAllow {
		t.Fatalf("explicit matching allow rule with bad default = %q, want allow", dec.Action)
	}
}

func FuzzEvaluateInvalidDefault(f *testing.F) {
	for _, seed := range []string{"", "allow", "ask", "deny", "ALLOW", " allow", "maybe", "true", "0", "\x00"} {
		f.Add(seed)
	}
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	req := Request{
		Roles:       []string{"member"},
		UserID:      "u-1",
		Server:      "s",
		Tool:        "t",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}
	grant := store.Policy{ID: "g1", Server: "*", Tool: "*", Subject: "*", Action: store.ActionAllow, Priority: 100, GrantOf: "apr-1"}

	f.Fuzz(func(t *testing.T, def string) {
		dec := Evaluate([]store.Policy{grant}, req, def, now)
		if !ValidAction(def) && dec.Action != store.ActionDeny {
			t.Fatalf("invalid default %q produced %q (%s), want deny", def, dec.Action, dec.Reason)
		}
		if !ValidAction(dec.Action) {
			t.Fatalf("Evaluate(%q) returned invalid action %q", def, dec.Action)
		}
	})
}
