// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cache

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cgi" //nolint:gosec // G504: the fault is in Go before 1.6.3
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/core/services/outbound/outboundtest"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

// dnsAnswers is a resolver: the addresses of each name.
type dnsAnswers map[string][]string

func (a dnsAnswers) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range a[host] {
		out = append(out, netip.MustParseAddr(s))
	}
	if out == nil {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

// fakeGitProgram puts a git in the PATH that only leaves a mark, and reports whether it ran.
func fakeGitProgram(t *testing.T) (ran func() bool) {
	t.Helper()
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\n: > '"+mark+"'\n"), 0o700); err != nil { //nolint:gosec // G306: a program
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return func() bool { _, err := os.Stat(mark); return err == nil }
}

// requests is a list that servers of a test append to.
type requests struct {
	mu   sync.Mutex
	seen []string
}

func (r *requests) add(s string) { r.mu.Lock(); defer r.mu.Unlock(); r.seen = append(r.seen, s) }

func (r *requests) list() []string { r.mu.Lock(); defer r.mu.Unlock(); return slices.Clone(r.seen) }

// clearProxies removes the proxy settings of the machine the test runs on.
func clearProxies(t *testing.T) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} {
		t.Setenv(name, "")
		t.Setenv(strings.ToLower(name), "")
	}
}

// gitServer serves handler over TLS, with an authority that only GIT_SSL_CAINFO names, and returns its port.
// Its certificate is for example.com, at which nothing listens on that port.
func gitServer(t *testing.T, handler http.HandlerFunc) (port string) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSL_CAINFO", ca)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// connectProxy is a forwarding proxy that tunnels everything to the loopback port and notes what it was
// asked for.
func connectProxy(t *testing.T, port string) (address string, asked *requests) {
	t.Helper()
	asked = &requests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.add(r.Method + " " + r.Host)
		to, err := (&net.Dialer{}).DialContext(context.WithoutCancel(r.Context()), "tcp", "127.0.0.1:"+port)
		if r.Method != http.MethodConnect || err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		from, read, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = to.Close()
			return
		}
		go func() { _, _ = io.Copy(to, read); _ = to.Close() }()
		_, _ = io.Copy(from, to)
		_ = from.Close()
	}))
	t.Cleanup(srv.Close)
	return srv.URL, asked
}

// The job reports the repository, so the launcher judges its address, and that of every redirect, before it
// sends anything there and before git starts.
func TestExecGit_RefusesPlatformAddresses(t *testing.T) {
	clearProxies(t)
	ran := fakeGitProgram(t)
	hops := &requests{}
	port := gitServer(t, func(w http.ResponseWriter, r *http.Request) {
		hops.add(r.URL.Path)
		to := map[string]string{
			"/to-address/info/refs": "https://" + outboundtest.PlatformAddress + "/x/info/refs",
			"/to-name/info/refs":    "https://platform.example.com/x/info/refs",
			"/to-http/info/refs":    "http://" + outboundtest.PlatformAddress + "/x/info/refs",
			"/around/info/refs":     "/around/info/refs",
		}[r.URL.Path]
		http.Redirect(w, r, to, http.StatusFound)
	})
	proxy, asked := connectProxy(t, port)
	git := execGit{resolver: dnsAnswers{
		"example.com": {"127.0.0.1"}, "platform.example.com": {outboundtest.PlatformAddress}, "mixed.example.com": {"127.0.0.1", "fd00:ec2::254"}, "2822734096": {"127.0.0.1"},
	}}
	at := "https://example.com:" + port
	for _, tc := range []struct {
		name, repo string
		hops       int
		address    bool // refused for the address
	}{
		{"the address", "https://" + outboundtest.PlatformAddress + "/acme/roles", 0, true},
		{"a name", "https://platform.example.com/acme/roles", 0, true},
		{"one of a name's addresses", "https://mixed.example.com:" + port + "/acme/roles", 0, true},
		{"a name that is a number", "https://2822734096:" + port + "/acme/roles", 0, false},
		{"a name that is not found", "https://unknown.example.com/acme/roles", 0, false},
		{"a redirect to the address", at + "/to-address", 1, true},
		{"a redirect to a name", at + "/to-name", 1, true},
		{"a redirect to http", at + "/to-http", 1, false},
		{"a redirect without an end", at + "/around", maxGitRedirects + 1, false},
	} {
		for _, via := range []string{"", proxy} {
			if via != "" && (strings.Contains(tc.name, "name") && !strings.Contains(tc.name, "number")) {
				continue // the proxy resolves names
			}
			t.Run(tc.name+map[bool]string{true: " behind a proxy"}[via != ""], func(t *testing.T) {
				t.Setenv("HTTPS_PROXY", via)
				for call, fetch := range map[string]func() error{
					"TagCommit": func() error { _, err := git.TagCommit(t.Context(), tc.repo, "v1"); return err },
					"Archive": func() error {
						return git.Archive(t.Context(), tc.repo, strings.Repeat("a", 40), filepath.Join(t.TempDir(), "x.tar.gz"))
					},
				} {
					before := len(hops.list())
					err := fetch()
					if err == nil || tc.address && !errors.Is(err, gitremote.ErrAddressRefused) {
						t.Errorf("%s: %v, want it refused", call, err)
					}
					if n := len(hops.list()) - before; n != tc.hops {
						t.Errorf("%s: %d requests reached the first server, want %d", call, n, tc.hops)
					}
				}
			})
		}
	}
	if ran() {
		t.Error("git was started")
	}
	for _, target := range asked.list() {
		if target != "CONNECT example.com:"+port {
			t.Errorf("the proxy was asked for %q", target)
		}
	}
}

// smartGitServer serves the repository of gitFixture, with the tag v1, as /roles.git and redirects /roles there.
func smartGitServer(t *testing.T) (port, commit string) {
	t.Helper()
	repo, commit := gitFixture(t)
	if out, err := exec.CommandContext(t.Context(), "git", "-C", repo, "tag", "v1", commit).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own repository
		t.Fatalf("tagging: %v: %s", err, out)
	}
	program, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	backend := &cgi.Handler{
		Path: program, Args: []string{"http-backend"}, Root: "/roles.git", InheritEnv: []string{"PATH"},
		Env: []string{"GIT_PROJECT_ROOT=" + filepath.Join(repo, ".git"), "GIT_HTTP_EXPORT_ALL=1"},
	}
	return gitServer(t, func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/roles/"); ok {
			http.Redirect(w, r, "/roles.git/"+rest+"?"+r.URL.RawQuery, http.StatusMovedPermanently) //nolint:gosec // G710: the test's own server
			return
		}
		backend.ServeHTTP(w, r)
	}), commit
}

func wantFetched(t *testing.T, git execGit, repo, commit string) {
	t.Helper()
	if got, err := git.TagCommit(t.Context(), repo, "v1"); err != nil || got != commit {
		t.Errorf("TagCommit = %q, %v, want %s", got, err, commit)
	}
	if err := git.Archive(t.Context(), repo, commit, filepath.Join(t.TempDir(), "x.tar.gz")); err != nil {
		t.Errorf("Archive: %v", err)
	}
}

// A server on a private address still serves, git connects to an address that was judged, and a redirect such
// as the one from a repository's page to its .git is followed.
func TestExecGit_FetchesFromAPrivateServer(t *testing.T) {
	clearProxies(t)
	port, commit := smartGitServer(t)
	for name, tc := range map[string]struct {
		answer []string
		repo   string
	}{
		"by name":                        {[]string{"127.0.0.1"}, "https://example.com:" + port + "/roles.git"},
		"through a redirect":             {[]string{"127.0.0.1"}, "https://example.com:" + port + "/roles"},
		"by address":                     {nil, "https://127.0.0.1:" + port + "/roles.git"},
		"at the second of its addresses": {[]string{"::1", "127.0.0.1"}, "https://example.com:" + port + "/roles"},
	} {
		t.Run(name, func(t *testing.T) {
			wantFetched(t, execGit{resolver: dnsAnswers{"example.com": tc.answer}}, tc.repo, commit)
		})
	}
}

// Git uses the proxy the launcher chose, whatever the other settings say, and the launcher needs no answer
// for a name that the proxy resolves.
func TestExecGit_UsesTheChosenProxy(t *testing.T) {
	port, commit := smartGitServer(t)
	proxy, asked := connectProxy(t, port)
	const nowhere = "http://127.0.0.1:9"
	for name, env := range map[string]map[string]string{
		"HTTPS_PROXY":                       {"HTTPS_PROXY": proxy},
		"two spellings that disagree":       {"HTTPS_PROXY": nowhere, "https_proxy": proxy},
		"ALL_PROXY alone":                   {"ALL_PROXY": proxy},
		"an exception for another server":   {"HTTPS_PROXY": proxy, "NO_PROXY": "internal.example.com"},
		"an exception for another port":     {"HTTPS_PROXY": proxy, "NO_PROXY": "example.com:1"},
		"HTTPS_PROXY in front of ALL_PROXY": {"HTTPS_PROXY": proxy, "ALL_PROXY": nowhere},
	} {
		t.Run(name, func(t *testing.T) {
			clearProxies(t)
			for k, v := range env {
				t.Setenv(k, v)
			}
			before := len(asked.list())
			wantFetched(t, execGit{resolver: dnsAnswers{}}, "https://example.com:"+port+"/roles", commit)
			// Each call asks twice itself, and git connects at least once.
			if n := len(asked.list()) - before; n < 6 {
				t.Errorf("the proxy was asked %d times, want git's connections too", n)
			}
		})
	}
	// Go reads a port in an exception, curl does not: git goes direct because the launcher does.
	for name, exception := range map[string]string{"an exception for the server": "example.com", "an exception for its port": "example.com:" + port} {
		t.Run(name, func(t *testing.T) {
			clearProxies(t)
			t.Setenv("HTTPS_PROXY", nowhere)
			t.Setenv("ALL_PROXY", nowhere)
			t.Setenv("NO_PROXY", exception)
			wantFetched(t, execGit{resolver: dnsAnswers{"example.com": {"127.0.0.1"}}}, "https://example.com:"+port+"/roles", commit)
		})
	}
}
