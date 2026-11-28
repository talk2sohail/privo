package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"strconv"
)

// Home is what the root page shows. Both come from configuration, never from
// the request.
type Home struct {
	// SignIn is true when the admin site is set up: the page offers Sign in.
	SignIn bool
	// MCPURL is the gateway's MCP endpoint (PRIVO_PUBLIC_URL + /mcp), shown
	// for setting up AI clients; empty when no public URL is configured.
	MCPURL string
}

// The root page is static for a given configuration: no request data is read,
// and it shows no build, tenant or secret detail. Its one inline style is
// allowed by hash, so the policy needs no 'unsafe-inline'.
// Tokens match design/tokens.css (privo.club matte dark design system).
const rootStyle = `:root{color-scheme:dark;--bg:#090a0c;--surface:#0e1014;--code-bg:#060709;--fg:#f3f4f6;--text:#949ba6;--muted:#646b77;--brand:#ff7a59;--line:rgba(255,255,255,.08);--line-2:rgba(255,255,255,.15)}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;background:radial-gradient(60% 42% at 50% 0%,rgba(255,255,255,.04),transparent 100%),var(--bg);color:var(--text);font:400 15.5px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
main{width:100%;max-width:36rem}
.mark{display:inline-flex;align-items:center;gap:10px;margin:0 0 1rem;font-weight:600;font-size:1rem;letter-spacing:-.02em;color:var(--fg)}
.mark svg{width:24px;height:24px;display:block;border-radius:6px;flex:none}
h1{margin:0 0 .85rem;font-size:clamp(1.65rem,4vw,2.2rem);font-weight:600;line-height:1.12;letter-spacing:-.035em;color:var(--fg)}
h2{margin:0 0 .5rem;font-size:1rem;font-weight:600;letter-spacing:-.015em;color:var(--fg)}
p{margin:0 0 1rem;color:var(--text)}
a{color:var(--fg);text-underline-offset:3px;text-decoration-color:var(--line-2)}
a:hover{color:#fff;text-decoration-color:var(--text)}
.button{display:inline-flex;align-items:center;justify-content:center;height:38px;padding:0 16px;border-radius:6px;border:1px solid var(--fg);background:var(--fg);color:var(--bg);font-weight:500;font-size:.875rem;text-decoration:none}
.button:hover{background:#fff;border-color:#fff;color:var(--bg)}
.button:focus-visible,a:focus-visible{outline:2px solid var(--brand);outline-offset:2px;border-radius:4px}
.card{margin:1.5rem 0;padding:1.1rem 1.25rem;border:1px solid var(--line);border-radius:8px;background:var(--surface)}
.card p:last-child{margin-bottom:0}
code{font:.9em ui-monospace,"SF Mono",Menlo,monospace;color:var(--fg);background:var(--code-bg);border:1px solid var(--line);padding:1px 6px;border-radius:4px;overflow-wrap:anywhere}
.foot{font-size:.875rem;color:var(--muted)}`

// rootHTML renders the page for h. MCPURL is escaped although it is
// configuration.
func rootHTML(h Home) string {
	var signIn string
	if h.SignIn {
		signIn = `<p><a class="button" href="/admin/">Sign in</a></p>
<p>Sign in with the GitHub account you were invited with. Invited for the first time? Open the link in your invite instead.</p>`
	} else {
		signIn = `<p>Administration is not set up on this gateway yet: sign-in needs the GitHub settings described in the deploy guide.</p>`
	}
	endpoint := "the <code>/mcp</code> path of this address"
	if h.MCPURL != "" {
		endpoint = "<code>" + html.EscapeString(h.MCPURL) + "</code>"
	}
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#090a0c">
<meta name="robots" content="noindex">
<title>Privo</title>
<style>` + rootStyle + `</style>
</head>
<body>
<main>
<p class="mark"><svg viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff7a59"/><stop offset=".55" stop-color="#ffa94d"/><stop offset="1" stop-color="#ffc145"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="url(#g)"/><path d="M24 46V18h10a9 9 0 010 18H24" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>Privo</p>
<h1>Your team's gateway to AI tools.</h1>
<p>Privo sits between your team's AI clients and the MCP servers they use, with rules, approvals and an audit trail.</p>
` + signIn + `
<section class="card">
<h2>Connect an AI client</h2>
<p>AI clients use ` + endpoint + `. After you sign in, the Start page makes your token and shows the setup for Claude Code, Cursor, VS Code, Codex and others.</p>
</section>
<p class="foot"><a href="https://privo.club">About Privo</a></p>
</main>
</body>
</html>
`
}

var rootCSP = func() string {
	sum := sha256.Sum256([]byte(rootStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

// rootHandler serves the page at exactly "/".
func rootHandler(h Home) http.Handler {
	body := []byte(rootHTML(h))
	length := strconv.Itoa(len(body))
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hdr := w.Header()
		hdr.Set("Content-Type", "text/html; charset=utf-8")
		hdr.Set("Content-Length", length)
		hdr.Set("Content-Security-Policy", rootCSP)
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("X-Robots-Tag", "noindex")
		hdr.Set("Cache-Control", "no-cache")
		_, _ = w.Write(body) // net/http drops the body for HEAD
	})
}
