// Command privo is the Privo MCP gateway.
//
// Usage:
//
//	privo serve         run the gateway (default)
//	privo version       print build information
//	privo healthcheck [--live]   exit 0 if the local server is ready (or live with --live)
//	privo token create  issue a token from the command line (needs the data directory)
//	privo token generate  print a fresh token for PRIVO_BOOTSTRAP_TOKEN (touches nothing)
//	privo backup        write a consistent snapshot of the database (the gateway may be running)
//	privo restore       put a snapshot in place (the gateway must be stopped)
//	privo config show   print every setting with its effective value and where it came from
//	privo admin setup-link  print a one-time URL that makes the first person to sign in with GitHub the owner
//	privo admin invite      print a one-time URL that adds a person with a role (ADR 0017)
//	privo audit verify      check the audit chain: links, hashes and signatures (ADR 0028)
//
// Settings come from the environment and, optionally, a configuration file
// named by --config FILE (before the command) or PRIVO_CONFIG_FILE (ADR 0015).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"privo.club/privo/internal/buildinfo"
	"privo.club/privo/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

const usage = "usage: privo [--config FILE] [serve|version|healthcheck|token create|token generate|backup|restore|config show|admin setup-link|admin invite|audit verify]"

// configCommands are the commands that read settings, and so the configuration
// file. version, help and token generate touch nothing and never read it.
var configCommands = map[string]bool{"serve": true, "healthcheck": true, "token": true, "backup": true, "restore": true, "config": true, "admin": true, "audit": true}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	path, args, err := configFlag(args)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: %v\n%s\n", err, usage)
		return 2
	}
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch {
	case cmd == "version":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(buildinfo.Get())
		return 0
	case cmd == "help" || cmd == "-h" || cmd == "--help":
		_, _ = fmt.Fprintln(stdout, usage)
		return 0
	case cmd == "token" && len(args) >= 2 && args[1] == "generate":
		return tokenGenerate(args[2:], stdout, stderr)
	case !configCommands[cmd]:
		_, _ = fmt.Fprintf(stderr, "privo: unknown command %q\n%s\n", cmd, usage)
		return 2
	}

	if path == "" {
		path = strings.TrimSpace(getenv("PRIVO_CONFIG_FILE"))
	}
	src, err := loadSource(path, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: invalid configuration:\n%v\n", err)
		return 2
	}
	getenv = src.get

	switch cmd {
	case "serve":
		return serve(stderr, getenv)
	case "healthcheck":
		return healthcheck(args[1:], stderr, getenv)
	case "token":
		if len(args) < 2 || args[1] != "create" {
			_, _ = fmt.Fprintln(stderr, "usage: privo token create --name NAME [--role owner|admin|auditor|approver|member] [--kind control|gateway] [--person NAME]\n       privo token generate")
			return 2
		}
		return tokenCreate(args[2:], stdout, stderr, getenv)
	case "backup":
		return backupCmd(args[1:], stdout, stderr, getenv)
	case "restore":
		return restoreCmd(args[1:], stdout, stderr, getenv)
	case "admin":
		return adminCmd(args[1:], stdout, stderr, getenv)
	case "audit":
		return auditCmd(args[1:], stdout, stderr, getenv)
	default: // config
		return configCmd(args[1:], stdout, stderr, src)
	}
}

func newLogger(w io.Writer, cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	var h slog.Handler = slog.NewJSONHandler(w, opts)
	if cfg.LogFormat == "text" {
		h = slog.NewTextHandler(w, opts)
	}
	return slog.New(h).With("service", "privo", "version", buildinfo.Version)
}

func healthcheckTargets(listenAddr string) ([]string, error) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, err
	}
	if port == "" {
		return nil, errors.New("missing port")
	}
	if host == "" {
		return []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)}, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsUnspecified() {
		if addr.Is4() {
			return []string{net.JoinHostPort("127.0.0.1", port)}, nil
		}
		return []string{net.JoinHostPort("::1", port)}, nil
	}
	return []string{net.JoinHostPort(host, port)}, nil
}

func healthcheck(args []string, stderr io.Writer, getenv func(string) string) int {
	path := "/readyz"
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "--live":
		path = "/livez"
	default:
		_, _ = fmt.Fprintln(stderr, "usage: privo healthcheck [--live]")
		return 2
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: invalid configuration: %v\n", err)
		return 2
	}
	targets, err := healthcheckTargets(cfg.ListenAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "privo: invalid listen address: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Bypass HTTP_PROXY and refuse redirects: healthcheck only probes the local gateway.
	// Cap per-target dial timeout at 1500ms so a stalled IPv4 loopback cannot starve
	// the IPv6 fallback when PRIVO_LISTEN is a wildcard ":port".
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	var lastErr error
	for _, target := range targets {
		probeURL := (&url.URL{Scheme: "http", Host: target, Path: path}).String()
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if reqErr != nil {
			_, _ = fmt.Fprintf(stderr, "privo: healthcheck: %v\n", reqErr)
			return 2
		}
		resp, doErr := client.Do(req) //nolint:gosec // local healthcheck probes operator-configured PRIVO_LISTEN
		if doErr != nil {
			lastErr = doErr
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_, _ = fmt.Fprintf(stderr, "privo: healthcheck: status %d\n", resp.StatusCode)
			return 1
		}
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "privo: healthcheck: %v\n", lastErr)
	return 1
}
