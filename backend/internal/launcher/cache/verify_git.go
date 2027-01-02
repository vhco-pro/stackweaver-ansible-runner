// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cache

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/launcher/jobproc"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"github.com/michielvha/stackweaver/core/security/runenv"
	"github.com/michielvha/stackweaver/core/services/outbound"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"golang.org/x/net/http/httpproxy"
)

var gitCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// GitRunner is the git the verifiers run.
type GitRunner interface {
	// TagCommit resolves a tag of a remote repository to the commit it points at.
	TagCommit(ctx context.Context, repo, tag string) (string, error)
	// Archive writes a gzipped tar of the repository at exactly commit to dst.
	Archive(ctx context.Context, repo, commit, dst string) error
}

// execGit is the launcher's git. It runs outside any job's sandbox, so it fetches over https only
// and consults no credential helper or configuration of the host, as the sync clone does.
type execGit struct {
	// protocols are the transports git may use; none means https only. Tests add file.
	protocols []string
	// resolver looks up the server's name; nil is net.DefaultResolver.
	resolver gitremote.Resolver
}

func (g execGit) config() []string {
	protocols := g.protocols
	if len(protocols) == 0 {
		protocols = []string{"https"}
	}
	args := []string{"-c", "credential.helper=", "-c", "protocol.allow=never"}
	for _, p := range protocols {
		args = append(args, "-c", "protocol."+p+".allow=always")
	}
	return args
}

func gitEnv() []string {
	env := runenv.Inherit(os.Environ(), runenv.Allowlist{Names: []string{"GIT_SSL_CAINFO", "GIT_SSL_CAPATH"}})
	return append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
}

func (g execGit) run(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append(g.config(), args...)...) //nolint:gosec // G204: fixed git subcommands over validated arguments
	cmd.Dir = dir
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := jobproc.RunHelper(cmd); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", subcommand(args), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// subcommand is the first of args that is not an option of git itself.
func subcommand(args []string) string {
	for len(args) > 2 && args[0] == "-c" {
		args = args[2:]
	}
	return args[0]
}

// gitRoute is how one repository is reached: through proxy, or directly at one of addrs, which were judged.
// The launcher's own request and git use the same route, so git decides nothing again.
type gitRoute struct {
	repo  *url.URL
	proxy *url.URL
	addrs []netip.Addr
}

// route judges where repo is served. A job reports the repository and the launcher fetches it in its own
// network, so no platform address of a cloud provider is reached; a private one is the operator's own
// server. Behind a proxy the proxy resolves a name, and only an address in the URL is judged.
func (g execGit) route(ctx context.Context, repo string) (*gitRoute, error) {
	if !gitargs.HTTPSCloneURLRe.MatchString(repo) {
		return nil, errors.New("the repository is not at an https address git may fetch")
	}
	u, err := url.Parse(repo)
	if err != nil {
		return nil, errors.New("the repository's address cannot be read")
	}
	if _, err := gitremote.ParseAddress("https://" + u.Host); err != nil {
		return nil, fmt.Errorf("reading the repository's address: %w", err)
	}
	r := &gitRoute{repo: u}
	if r.proxy, err = gitProxy(u); err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(u.Hostname()); r.proxy != nil && err != nil {
		return r, nil
	}
	resolver := g.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if r.addrs, err = gitremote.Judge(ctx, resolver, u.Hostname(), true); err != nil {
		return nil, fmt.Errorf("checking the repository's server: %w", err)
	}
	return r, nil
}

// gitProxy is the proxy of the launcher's environment for u. ALL_PROXY stands in for HTTPS_PROXY, as it does
// for curl.
func gitProxy(u *url.URL) (*url.URL, error) {
	cfg := httpproxy.FromEnvironment()
	cfg.HTTPSProxy = cmp.Or(cfg.HTTPSProxy, os.Getenv("ALL_PROXY"), os.Getenv("all_proxy"))
	via, err := cfg.ProxyFunc()(u)
	if err != nil {
		return nil, errors.New("the proxy settings cannot be read") // the error repeats them
	}
	return via, nil
}

// options hold git to the route: the judged addresses, and no redirect to another server.
func (r *gitRoute) options() []string {
	options := []string{"-c", "http.followRedirects=false"}
	if r.proxy != nil {
		return options
	}
	to := make([]string, len(r.addrs))
	for i, addr := range r.addrs {
		to[i] = addr.String()
		if addr.Is6() {
			to[i] = "[" + to[i] + "]"
		}
	}
	return append(options, "-c", "http.curloptResolve="+r.repo.Hostname()+":"+r.port()+":"+strings.Join(to, ","))
}

func (r *gitRoute) port() string { return cmp.Or(r.repo.Port(), "443") }

// env is env with the route's proxy, or with none, in place of every proxy setting.
func (r *gitRoute) env(env []string) []string {
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return strings.HasSuffix(strings.ToLower(name), "_proxy")
	})
	if r.proxy != nil {
		env = append(env, "HTTPS_PROXY="+r.proxy.String(), "https_proxy="+r.proxy.String())
	}
	return env
}

// transport sends the launcher's own request over the route.
func (r *gitRoute) transport() *http.Transport {
	t := outbound.OperatorTransport().Clone()
	t.DisableKeepAlives = true
	t.TLSClientConfig = &tls.Config{RootCAs: gitAuthorities(), MinVersion: tls.VersionTLS12}
	t.Proxy = nil
	if r.proxy != nil {
		t.Proxy = http.ProxyURL(r.proxy)
		return t
	}
	dial := t.DialContext
	t.DialContext = func(ctx context.Context, network, _ string) (conn net.Conn, err error) {
		for _, addr := range r.addrs {
			if conn, err = dial(ctx, network, net.JoinHostPort(addr.String(), r.port())); err == nil {
				return conn, nil
			}
		}
		return nil, err
	}
	return t
}

// gitAuthorities are the system's certificate authorities with those git is told to trust.
func gitAuthorities() *x509.CertPool {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	files, _ := filepath.Glob(filepath.Join(cmp.Or(os.Getenv("GIT_SSL_CAPATH"), os.DevNull), "*"))
	for _, file := range append(files, os.Getenv("GIT_SSL_CAINFO")) {
		if pem, err := os.ReadFile(file); err == nil { //nolint:gosec // G304: a file the operator names
			roots.AppendCertsFromPEM(pem)
		}
	}
	return roots
}

// maxGitRedirects is how many redirects lead to a repository at most.
const maxGitRedirects = 5

// settle asks the server of repo what git asks first, follows its redirects and returns the route to where
// they end. Every hop is judged before anything is sent to it. Without an answer the last hop is the route:
// git then reports what is wrong.
func (g execGit) settle(ctx context.Context, repo string) (*gitRoute, error) {
	const refs = "/info/refs"
	for range maxGitRedirects + 1 {
		r, err := g.route(ctx, repo)
		if err != nil {
			return nil, err
		}
		ask := r.repo.JoinPath(refs)
		ask.RawQuery = "service=git-upload-pack"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ask.String(), nil)
		if err != nil {
			return nil, errors.New("the repository's address cannot be read")
		}
		transport := r.transport()
		resp, err := transport.RoundTrip(req)
		if err != nil {
			return r, nil //nolint:nilerr // see above
		}
		_ = resp.Body.Close()
		transport.CloseIdleConnections()
		if resp.StatusCode < 300 || resp.StatusCode > 399 {
			return r, nil
		}
		to, err := resp.Location()
		if err != nil {
			return r, nil //nolint:nilerr // not a redirect
		}
		path, ok := strings.CutSuffix(to.EscapedPath(), refs)
		if !ok {
			return r, nil // git does not follow it either
		}
		repo = to.Scheme + "://" + to.Host + path
	}
	return nil, errors.New("the repository redirects too often")
}

// reach settles the route to repo before git starts, and returns the repository's URL, and the options and the
// environment of the git that fetches it.
func (g execGit) reach(ctx context.Context, repo string) (to string, options, env []string, err error) {
	if !strings.HasPrefix(repo, "https://") {
		return repo, nil, gitEnv(), nil // config refuses every other transport
	}
	r, err := g.settle(ctx, repo)
	if err != nil {
		return "", nil, nil, err
	}
	return r.repo.String(), r.options(), r.env(gitEnv()), nil
}

func (g execGit) TagCommit(ctx context.Context, repo, tag string) (string, error) {
	repo, options, env, err := g.reach(ctx, repo)
	if err != nil {
		return "", err
	}
	out, err := g.run(ctx, "", env, append(options, "ls-remote", "--tags", "--", repo, "refs/tags/"+tag, "refs/tags/"+tag+"^{}")...)
	if err != nil {
		return "", err
	}
	commit := ""
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		// An annotated tag's peeled line names the commit itself.
		if strings.HasSuffix(fields[1], "^{}") || commit == "" {
			commit = fields[0]
		}
	}
	if !gitCommit.MatchString(commit) {
		return "", fmt.Errorf("the repository has no tag %s", tag)
	}
	return commit, nil
}

func (g execGit) Archive(ctx context.Context, repo, commit, dst string) error {
	repo, options, env, err := g.reach(ctx, repo)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(dst), "clone-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	if _, err := g.run(ctx, work, gitEnv(), "init", "-q"); err != nil {
		return err
	}
	if _, err := g.run(ctx, work, env, append(options, "fetch", "-q", "--depth=1", "--", repo, commit)...); err != nil {
		return err
	}
	got, err := g.run(ctx, work, gitEnv(), "rev-parse", "FETCH_HEAD")
	if err != nil {
		return err
	}
	if strings.TrimSpace(got) != commit {
		return fmt.Errorf("%w: the repository served %s for %s", ErrPoisoned, strings.TrimSpace(got), commit)
	}
	_, err = g.run(ctx, work, gitEnv(), "archive", "--format=tar.gz", "--prefix=source/", "-o", dst, commit)
	return err
}

// GitVerifier promotes a git-sourced collection or role at exactly the commit the job reported
// (D7): ansible-galaxy verifies nothing for git sources, so the entry is keyed by the commit, and
// the populator fetches that commit and no other.
type GitVerifier struct {
	Git GitRunner
}

// Verify implements Verifier. e.Name is the repository URL and e.Version the full commit SHA.
func (v *GitVerifier) Verify(ctx context.Context, e runnercontract.CacheEntry, dir string) (*Artifact, error) {
	if !gitCommit.MatchString(e.Version) {
		return nil, fmt.Errorf("a git source is promoted only at an exact commit, not %q", e.Version)
	}
	// The job reports the repository, so only an https URL of the form the sync clone accepts is
	// fetched. A source the populator does not fetch still installs; it is just not cached.
	if !gitargs.HTTPSCloneURLRe.MatchString(e.Name) {
		return nil, fmt.Errorf("a git source is promoted only from an https repository, not %q", e.Name)
	}
	git := v.Git
	if git == nil {
		git = execGit{}
	}
	dst := filepath.Join(dir, "source.tar.gz")
	if err := git.Archive(ctx, e.Name, e.Version, dst); err != nil {
		return nil, err
	}
	sum, size, err := fileDigest(dst)
	if err != nil {
		return nil, err
	}
	return &Artifact{Path: dst, SHA256: sum, Size: size, SourceURL: e.Name + "@" + e.Version, Verification: Verified}, nil
}

func fileDigest(path string) (string, int64, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the verifier's scratch directory
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the verifier's scratch directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		return nil, errors.Join(err)
	}
	return b, nil
}
