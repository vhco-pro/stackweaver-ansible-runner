// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/outbound"
	"github.com/michielvha/stackweaver/core/services/outbound/outboundtest"
)

// A mirror and a Galaxy server can have a private address, never a platform one, whatever their name
// resolves to or redirects to.
func TestMirrorFetchesRefusePlatformAddresses(t *testing.T) {
	destinations := outboundtest.Destinations(t)
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	for name, mirror := range map[string]*runnercontract.Mirror{"no mirror": {}, "a mirror with its own CA": {CACertificates: root}} {
		client := mirrorHTTPClient(mirror)
		client.Timeout = 2 * time.Second
		for to, url := range destinations {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, outbound.ErrBlockedAddress) {
				t.Errorf("%s with %s: %v, want ErrBlockedAddress", to, name, err)
			}
		}
	}
}
