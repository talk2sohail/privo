package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHealthcheckTargets(t *testing.T) {
	cases := []struct {
		listen  string
		want    []string
		wantErr bool
	}{
		{":8080", []string{"127.0.0.1:8080", "[::1]:8080"}, false},
		{"0.0.0.0:8080", []string{"127.0.0.1:8080"}, false},
		{"[::]:8080", []string{"[::1]:8080"}, false},
		{"[::0]:8080", []string{"[::1]:8080"}, false},
		{"[0:0:0:0:0:0:0:0]:8080", []string{"[::1]:8080"}, false},
		{"[::1]:8080", []string{"[::1]:8080"}, false},
		{"[fe80::1%eth0]:8080", []string{"[fe80::1%eth0]:8080"}, false},
		{"127.0.0.1:8080", []string{"127.0.0.1:8080"}, false},
		{"10.0.1.5:9090", []string{"10.0.1.5:9090"}, false},
		{"localhost:8080", []string{"localhost:8080"}, false},
		{":", nil, true},
		{"127.0.0.1:", nil, true},
		{"not-a-host-port", nil, true},
	}
	for _, tc := range cases {
		got, err := healthcheckTargets(tc.listen)
		if (err != nil) != tc.wantErr {
			t.Errorf("healthcheckTargets(%q) err=%v, wantErr=%v", tc.listen, err, tc.wantErr)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("healthcheckTargets(%q) = %v, want %v", tc.listen, got, tc.want)
		}
	}
}

func TestHealthcheckProbesReadyzAndLivezAndIPv6(t *testing.T) {
	var readyStatus atomic.Int32
	readyStatus.Store(http.StatusOK)
	var lastPath atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		lastPath.Store(r.URL.Path)
		w.WriteHeader(int(readyStatus.Load()))
	})
	mux.HandleFunc("/livez", func(w http.ResponseWriter, r *http.Request) {
		lastPath.Store(r.URL.Path)
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	getenv := envMap(map[string]string{"PRIVO_LISTEN": srv.Listener.Addr().String()})

	// Default probes /readyz and returns 0 when ready.
	var out, errb bytes.Buffer
	if code := run([]string{"healthcheck"}, &out, &errb, getenv); code != 0 {
		t.Fatalf("healthcheck ready = exit %d (%s), want 0", code, errb.String())
	}
	if got := lastPath.Load(); got != "/readyz" {
		t.Fatalf("default healthcheck hit %v, want /readyz", got)
	}

	// When /readyz returns 503 (e.g. draining or DB down), default fails with exit 1.
	readyStatus.Store(http.StatusServiceUnavailable)
	errb.Reset()
	if code := run([]string{"healthcheck"}, &out, &errb, getenv); code != 1 {
		t.Fatalf("healthcheck not-ready = exit %d (%s), want 1", code, errb.String())
	}
	if !strings.Contains(errb.String(), "status 503") {
		t.Fatalf("stderr = %q, want status 503", errb.String())
	}

	// --live probes /livez and still returns 0 while not ready.
	errb.Reset()
	if code := run([]string{"healthcheck", "--live"}, &out, &errb, getenv); code != 0 {
		t.Fatalf("healthcheck --live = exit %d (%s), want 0", code, errb.String())
	}
	if got := lastPath.Load(); got != "/livez" {
		t.Fatalf("healthcheck --live hit %v, want /livez", got)
	}

	// Unknown flag returns exit 2 with usage.
	errb.Reset()
	if code := run([]string{"healthcheck", "--bogus"}, &out, &errb, getenv); code != 2 {
		t.Fatalf("healthcheck --bogus = exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "usage: privo healthcheck") {
		t.Fatalf("stderr = %q, want usage", errb.String())
	}

	// IPv6 loopback listener works when host supports ::1.
	ln6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	srv6 := &httptest.Server{Listener: ln6, Config: &http.Server{Handler: mux}}
	srv6.Start()
	defer srv6.Close()

	readyStatus.Store(http.StatusOK)
	errb.Reset()
	if code := run([]string{"healthcheck"}, &out, &errb, envMap(map[string]string{"PRIVO_LISTEN": ln6.Addr().String()})); code != 0 {
		t.Fatalf("IPv6 healthcheck = exit %d (%s), want 0", code, errb.String())
	}

	// Wildcard ":<port>" must fall back from 127.0.0.1 to [::1] when only IPv6 listens.
	_, port6, _ := net.SplitHostPort(ln6.Addr().String())
	errb.Reset()
	if code := run([]string{"healthcheck"}, &out, &errb, envMap(map[string]string{"PRIVO_LISTEN": ":" + port6})); code != 0 {
		t.Fatalf("wildcard IPv6 fallback healthcheck (:%s) = exit %d (%s), want 0", port6, code, errb.String())
	}
}

func TestHealthcheckIgnoresProxyAndRefusesRedirect(t *testing.T) {
	// Even with a broken HTTP_PROXY in the environment, healthcheck must talk
	// directly to the local gateway (Proxy: nil).
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer okSrv.Close()

	var out, errb bytes.Buffer
	if code := run([]string{"healthcheck"}, &out, &errb, envMap(map[string]string{"PRIVO_LISTEN": okSrv.Listener.Addr().String()})); code != 0 {
		t.Fatalf("healthcheck with broken HTTP_PROXY = exit %d (%s), want 0", code, errb.String())
	}

	// Redirects must not be followed to a 200 target.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			http.Redirect(w, r, okSrv.URL+"/readyz", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer redirSrv.Close()

	errb.Reset()
	if code := run([]string{"healthcheck"}, &out, &errb, envMap(map[string]string{"PRIVO_LISTEN": redirSrv.Listener.Addr().String()})); code != 1 {
		t.Fatalf("healthcheck redirect = exit %d (%s), want 1", code, errb.String())
	}
	if !strings.Contains(errb.String(), "status 302") {
		t.Fatalf("stderr = %q, want status 302", errb.String())
	}
}
