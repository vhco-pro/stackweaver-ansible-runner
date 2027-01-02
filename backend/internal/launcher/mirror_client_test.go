// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/outbound"
	"github.com/michielvha/stackweaver/core/services/outbound/outboundtest"
)

// The launcher verifies cache entries through the deployment's job proxy, unless it has one of its own.
func TestMirrorHTTPClient_UsesTheJobProxy(t *testing.T) {
	proxy := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, name) }))
		t.Cleanup(srv.Close)
		return srv
	}
	deployment, own := proxy("deployment"), proxy("own")
	for _, tc := range []struct{ name, env, want string }{
		{"the deployment's", "", "deployment"},
		{"the launcher's own", own.URL, "own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{"HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
				t.Setenv(name, "")
			}
			t.Setenv("HTTP_PROXY", tc.env)
			client := mirrorHTTPClient(&runnercontract.Mirror{HTTPProxy: deployment.URL})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://mirror.invalid/", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if body, _ := io.ReadAll(resp.Body); string(body) != tc.want {
				t.Errorf("the request went through %q, want %q", body, tc.want)
			}
		})
	}
}

// A platform address is refused also where a job proxy would take the request.
func TestMirrorHTTPClient_RefusesPlatformAddressesBeforeTheProxy(t *testing.T) {
	client := mirrorHTTPClient(&runnercontract.Mirror{HTTPProxy: "http://proxy.invalid:3128"})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+outboundtest.PlatformAddress+"/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, outbound.ErrBlockedAddress) {
		t.Errorf("a platform address behind the job proxy: %v, want ErrBlockedAddress", err)
	}
}
