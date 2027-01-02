// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// DefaultGalaxyServer is the public Galaxy, used when the mirror block names none.
const DefaultGalaxyServer = "https://galaxy.ansible.com/api/"

var galaxyName = regexp.MustCompile(`^[a-z0-9_]+\.[a-z0-9_]+$`)

// GalaxyServer is a server the verifiers ask: one of the mirror block's list, or the public one.
type GalaxyServer struct {
	URL   string
	Token string //nolint:gosec // G117: the server's API token
}

// authorizedClient adds the token only when a request reaches the Galaxy server's origin.
// Applying it in the transport also checks each redirect before it is sent.
func (s GalaxyServer) authorizedClient(client *http.Client, origin *url.URL) *http.Client {
	if s.Token == "" {
		return client
	}
	copy := *client
	next := client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	copy.Transport = galaxyTransport{next: next, origin: origin, token: s.Token}
	return &copy
}

type galaxyTransport struct {
	next   http.RoundTripper
	origin *url.URL
	token  string
}

func (t galaxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == t.origin.Scheme && strings.EqualFold(req.URL.Hostname(), t.origin.Hostname()) &&
		galaxyPort(req.URL) == galaxyPort(t.origin) {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Token "+t.token)
	}
	return t.next.RoundTrip(req)
}

func galaxyPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch u.Scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

// serverOf is the one of servers that e comes from, at the addresses to ask in order. Another server can
// serve something else under the same name and version, so an entry of a server the deployment does not
// name is not verified. A server named by its root is asked below /api/ too, where ansible-galaxy finds
// its API.
func serverOf(servers []GalaxyServer, e runnercontract.CacheEntry) ([]GalaxyServer, error) {
	if len(servers) == 0 {
		servers = []GalaxyServer{{URL: DefaultGalaxyServer}}
	}
	for _, s := range servers {
		if e.Server == "" || runnercontract.GalaxyServerID(s.URL) != e.Server {
			continue
		}
		s.URL = strings.TrimRight(s.URL, "/") + "/"
		at := []GalaxyServer{s}
		if !strings.Contains(s.URL, "/api/") {
			s.URL += "api/"
			at = append(at, s)
		}
		return at, nil
	}
	return nil, fmt.Errorf("the deployment does not configure the Galaxy server of %s %s", e.Name, e.Version)
}

// verifyAt runs verify at each address of the server e comes from until one answers for e. An archive
// that differs from what its server publishes ends it.
func verifyAt(servers []GalaxyServer, e runnercontract.CacheEntry, verify func(GalaxyServer, *url.URL) (*Artifact, error)) (*Artifact, error) {
	at, err := serverOf(servers, e)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, s := range at {
		base, err := url.Parse(s.URL)
		if err != nil {
			return nil, fmt.Errorf("parsing the address of the Galaxy server: %w", err)
		}
		a, err := verify(s, base)
		if err == nil || errors.Is(err, ErrPoisoned) {
			return a, err
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// CollectionVerifier promotes a Galaxy collection tarball only after it hashes to the
// artifact.sha256 the server's v3 collection version document publishes (D7, AC35).
type CollectionVerifier struct {
	Servers []GalaxyServer
	HTTP    *http.Client
}

// Verify implements Verifier. e.Name is the collection's namespace.name and e.Version its version.
func (v *CollectionVerifier) Verify(ctx context.Context, e runnercontract.CacheEntry, dir string) (*Artifact, error) {
	if !galaxyName.MatchString(e.Name) || !e.ValidVersion() {
		return nil, fmt.Errorf("%q %q is not a collection name and version", e.Name, e.Version)
	}
	client := v.HTTP
	if client == nil {
		client = httpClient()
	}
	return verifyAt(v.Servers, e, func(s GalaxyServer, base *url.URL) (*Artifact, error) {
		return v.verify(ctx, client, s, base, e, dir)
	})
}

func (v *CollectionVerifier) verify(ctx context.Context, client *http.Client, s GalaxyServer, base *url.URL, e runnercontract.CacheEntry, dir string) (*Artifact, error) {
	ns, name, _ := strings.Cut(e.Name, ".")
	doc, err := base.Parse("v3/collections/" + ns + "/" + name + "/versions/" + url.PathEscape(e.Version) + "/")
	if err != nil {
		return nil, err
	}
	server := s.authorizedClient(client, base)
	raw, err := fetchBytes(ctx, server, doc.String())
	if err != nil {
		return nil, err
	}
	var meta struct {
		DownloadURL string `json:"download_url"`
		Artifact    struct {
			Filename string `json:"filename"`
			SHA256   string `json:"sha256"`
		} `json:"artifact"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil || meta.DownloadURL == "" || !validDigest(strings.ToLower(meta.Artifact.SHA256)) {
		return nil, fmt.Errorf("the server's document for %s %s carries no download_url and artifact.sha256", e.Name, e.Version)
	}
	dl, err := doc.Parse(meta.DownloadURL)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "collection.tar.gz")
	got, size, err := fetchTo(ctx, server, dl.String(), path)
	if err != nil {
		return nil, err
	}
	if want := strings.ToLower(meta.Artifact.SHA256); got != want {
		return nil, fmt.Errorf("%w: %s %s hashes to %s, the server's artifact.sha256 is %s", ErrPoisoned, e.Name, e.Version, got, want)
	}
	return &Artifact{Path: path, SHA256: got, Size: size, SourceURL: dl.String(), Verification: Verified}, nil
}

// RoleVerifier promotes a Galaxy role archive keyed by its tag's commit (D7): it reads the role's
// GitHub repository from the server, resolves the tag to its commit with git, fetches the archive of
// that commit, and records both, so a later tag move is never mistaken for the promoted entry.
type RoleVerifier struct {
	Servers []GalaxyServer
	HTTP    *http.Client
	// Git resolves a tag to its commit; nil means git ls-remote.
	Git GitRunner
	// ArchiveURL builds an archive URL of a commit; nil means GitHub's.
	ArchiveURL func(user, repo, commit string) string
}

// Verify implements Verifier. e.Name is the role's namespace.name and e.Version its tag.
func (v *RoleVerifier) Verify(ctx context.Context, e runnercontract.CacheEntry, dir string) (*Artifact, error) {
	if !galaxyName.MatchString(e.Name) || !e.ValidVersion() {
		return nil, fmt.Errorf("%q %q is not a role name and tag", e.Name, e.Version)
	}
	client := v.HTTP
	if client == nil {
		client = httpClient()
	}
	git := v.Git
	if git == nil {
		git = execGit{}
	}
	archive := v.ArchiveURL
	if archive == nil {
		archive = func(user, repo, commit string) string {
			return "https://github.com/" + url.PathEscape(user) + "/" + url.PathEscape(repo) + "/archive/" + commit + ".tar.gz"
		}
	}
	return verifyAt(v.Servers, e, func(s GalaxyServer, base *url.URL) (*Artifact, error) {
		return v.verify(ctx, client, git, archive, s, base, e, dir)
	})
}

func (v *RoleVerifier) verify(ctx context.Context, client *http.Client, git GitRunner, archive func(user, repo, commit string) string, s GalaxyServer, base *url.URL, e runnercontract.CacheEntry, dir string) (*Artifact, error) {
	ns, name, _ := strings.Cut(e.Name, ".")
	q, err := base.Parse("v1/roles/?owner__username=" + url.QueryEscape(ns) + "&name=" + url.QueryEscape(name))
	if err != nil {
		return nil, err
	}
	raw, err := fetchBytes(ctx, s.authorizedClient(client, base), q.String())
	if err != nil {
		return nil, err
	}
	var found struct {
		Results []struct {
			GitHubUser string `json:"github_user"`
			GitHubRepo string `json:"github_repo"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &found); err != nil || len(found.Results) == 0 {
		return nil, fmt.Errorf("the server knows no role %s", e.Name)
	}
	r := found.Results[0]
	repo := "https://github.com/" + r.GitHubUser + "/" + r.GitHubRepo
	commit, err := git.TagCommit(ctx, repo, e.Version)
	if err != nil {
		return nil, fmt.Errorf("resolving the tag %s of %s: %w", e.Version, repo, err)
	}
	path := filepath.Join(dir, "role.tar.gz")
	src := archive(r.GitHubUser, r.GitHubRepo, commit)
	got, size, err := fetchTo(ctx, client, src, path)
	if err != nil {
		return nil, err
	}
	return &Artifact{Path: path, SHA256: got, Size: size, SourceURL: src, Verification: Verified, Version: e.Version + "@" + commit}, nil
}
