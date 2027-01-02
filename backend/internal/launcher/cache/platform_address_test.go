// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cache

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/services/outbound"
	"github.com/michielvha/stackweaver/core/services/outbound/outboundtest"
)

// The client of a verifier without one of its own, also for pip's trusted host and a Galaxy token.
func TestVerifiersRefusePlatformAddresses(t *testing.T) {
	origin, err := url.Parse("https://pypi.example.com/simple/")
	if err != nil {
		t.Fatal(err)
	}
	destinations := outboundtest.Destinations(t)
	for name, client := range map[string]*http.Client{
		"default":                 httpClient(),
		"pip with a trusted host": (&PipVerifier{TrustHost: "pypi.example.com"}).client(origin),
		"Galaxy with a token":     GalaxyServer{Token: "t"}.authorizedClient(httpClient(), origin),
	} {
		bounded := *client
		bounded.Timeout = 2 * time.Second
		for to, target := range destinations {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := bounded.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, outbound.ErrBlockedAddress) {
				t.Errorf("%s, %s: %v, want ErrBlockedAddress", name, to, err)
			}
		}
	}
}
