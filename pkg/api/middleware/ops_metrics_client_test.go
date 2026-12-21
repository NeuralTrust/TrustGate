// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package middleware

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

// prodClientIP models a deployment behind Google front ends and an internal
// load balancer, which are trusted, plus a part of Cloudflare's edge ranges.
func prodClientIP() config.ClientIPConfig {
	return config.ClientIPConfig{
		Mode: "gcp",
		TrustedProxyCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.129.0.0/23"),
			netip.MustParsePrefix("130.211.0.0/22"),
			netip.MustParsePrefix("35.191.0.0/16"),
		},
		CloudflareCIDRs: []netip.Prefix{
			netip.MustParsePrefix("162.158.0.0/15"),
			netip.MustParsePrefix("2400:cb00::/32"),
		},
	}
}

func TestResolveSpanClientAddress(t *testing.T) {
	t.Parallel()

	gcp := prodClientIP()
	trusted := requestmeta.NewIPResolver(gcp.Mode, gcp.TrustedProxyCIDRs)

	for _, tc := range []struct {
		name         string
		resolve      func(string, string) string
		cloudflare   []netip.Prefix
		peer         string
		forwardedFor string
		cfConnecting string
		want         string
	}{
		{
			name:         "forged headers behind a Google front end record the address Google appended",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "127.0.0.1, 198.51.100.7, 34.120.1.1",
			cfConnecting: "127.0.0.1",
			want:         "198.51.100.7",
		},
		{
			name:         "a forged Cloudflare-range entry left of Google's is not the edge",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "162.158.1.2, 198.51.100.7, 34.120.1.1",
			cfConnecting: "203.0.113.9",
			want:         "198.51.100.7",
		},
		{
			name:         "a peer that is not a trusted proxy is the caller",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "198.51.100.7:52000",
			forwardedFor: "203.0.113.9",
			cfConnecting: "203.0.113.10",
			want:         "198.51.100.7",
		},
		{
			name:       "an empty X-Forwarded-For falls back to the peer",
			resolve:    trusted,
			cloudflare: gcp.CloudflareCIDRs,
			peer:       "35.191.0.5:41000",
			want:       "35.191.0.5",
		},
		{
			name:         "IPv6 client behind a Google front end",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "::1, 2001:db8::7, 34.120.1.1",
			cfConnecting: "::1",
			want:         "2001:db8::7",
		},
		{
			name:         "IPv6 peer that is not trusted",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "[2001:db8::9]:443",
			forwardedFor: "198.51.100.7",
			want:         "2001:db8::9",
		},
		{
			name:         "a Cloudflare edge's CF-Connecting-IP is the caller",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "203.0.113.9, 162.158.1.2, 34.120.1.1",
			cfConnecting: "198.51.100.20",
			want:         "198.51.100.20",
		},
		{
			name:         "a Cloudflare IPv6 edge with an IPv6 caller",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "2001:db8::20, 2400:cb00:2049::1, 34.120.1.1",
			cfConnecting: "2001:db8::20",
			want:         "2001:db8::20",
		},
		{
			name:         "a Cloudflare edge with a malformed CF-Connecting-IP keeps the edge",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "203.0.113.9, 162.158.1.2, 34.120.1.1",
			cfConnecting: "not-an-ip",
			want:         "162.158.1.2",
		},
		{
			name:         "a Cloudflare edge with a zoned CF-Connecting-IP keeps the edge",
			resolve:      trusted,
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "203.0.113.9, 162.158.1.2, 34.120.1.1",
			cfConnecting: "fe80::1%eth0",
			want:         "162.158.1.2",
		},
		{
			name:         "without Cloudflare ranges CF-Connecting-IP is never read",
			resolve:      trusted,
			peer:         "35.191.0.5:41000",
			forwardedFor: "203.0.113.9, 162.158.1.2, 34.120.1.1",
			cfConnecting: "198.51.100.20",
			want:         "162.158.1.2",
		},
		{
			name:         "peer mode ignores both headers",
			resolve:      requestmeta.NewIPResolver("peer", nil),
			cloudflare:   gcp.CloudflareCIDRs,
			peer:         "35.191.0.5:41000",
			forwardedFor: "198.51.100.7, 34.120.1.1",
			cfConnecting: "127.0.0.1",
			want:         "35.191.0.5",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := resolveSpanClientAddress(tc.resolve, tc.cloudflare, tc.peer, tc.forwardedFor, tc.cfConnecting)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestOpsMetricsMiddlewareSpanIgnoresForgedClientHeaders(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		opts []OpsMetricsOption
	}{
		{name: "gcp mode", opts: []OpsMetricsOption{WithSpanClientIP(prodClientIP())}},
		{name: "default", opts: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler := func(c *fiber.Ctx) error {
				c.Set("X-Test", "kept")
				return c.Status(fiber.StatusCreated).SendString("registered")
			}
			plain := fiber.New()
			plain.Post("/*", handler)

			recorder := &recordingOps{enabled: true}
			app := fiber.New()
			app.Use(NewOpsMetricsMiddleware(recorder, o11y.PlaneMCP, tc.opts...).Middleware())
			app.Post("/*", handler)

			newRequest := func() *http.Request {
				req := httptest.NewRequest(http.MethodPost, "/oauth/register", nil)
				req.Header.Set("CF-Connecting-IP", "127.0.0.1")
				req.Header.Set(fiber.HeaderXForwardedFor, "192.0.2.1")
				return req
			}

			want, err := plain.Test(newRequest())
			require.NoError(t, err)
			wantBody, err := io.ReadAll(want.Body)
			require.NoError(t, err)
			require.NoError(t, want.Body.Close())

			got, err := app.Test(newRequest())
			require.NoError(t, err)
			gotBody, err := io.ReadAll(got.Body)
			require.NoError(t, err)
			require.NoError(t, got.Body.Close())

			require.Equal(t, want.StatusCode, got.StatusCode)
			require.Equal(t, string(wantBody), string(gotBody))
			require.Equal(t, want.Header.Get("X-Test"), got.Header.Get("X-Test"))

			require.Len(t, recorder.finished, 1)
			span := recorder.finished[0]
			require.NotEqual(t, "127.0.0.1", span.ClientIP)
			require.NotEqual(t, "192.0.2.1", span.ClientIP)
			require.NotEmpty(t, span.PeerAddress)
			require.Equal(t, span.PeerAddress, span.ClientIP)
		})
	}
}

func serveFrom(t *testing.T, mw *OpsMetricsMiddleware, peer *net.TCPAddr, headers map[string]string) {
	t.Helper()
	app := fiber.New()
	app.Use(mw.Middleware())
	app.Get("/*", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	var req fasthttp.Request
	req.Header.SetMethod(fiber.MethodGet)
	req.SetRequestURI("/v1/models")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	var ctx fasthttp.RequestCtx
	ctx.Init(&req, peer, nil)
	app.Handler()(&ctx)
	require.Equal(t, fiber.StatusOK, ctx.Response.StatusCode())
}

func TestOpsMetricsMiddlewareSpanUsesTheTrustedClientAddress(t *testing.T) {
	t.Parallel()

	googleFrontEnd := &net.TCPAddr{IP: net.ParseIP("35.191.0.5"), Port: 41000}
	for _, tc := range []struct {
		name       string
		headers    map[string]string
		wantClient string
	}{
		{
			name:       "entry the trusted proxy appended",
			headers:    map[string]string{fiber.HeaderXForwardedFor: "192.0.2.1, 198.51.100.7, 34.120.1.1"},
			wantClient: "198.51.100.7",
		},
		{
			name: "CF-Connecting-IP behind a Cloudflare edge",
			headers: map[string]string{
				fiber.HeaderXForwardedFor: "192.0.2.1, 162.158.1.2, 34.120.1.1",
				"CF-Connecting-IP":        "203.0.113.9",
			},
			wantClient: "203.0.113.9",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			recorder := &recordingOps{enabled: true}
			mw := NewOpsMetricsMiddleware(recorder, o11y.PlaneProxy, WithSpanClientIP(prodClientIP()))

			serveFrom(t, mw, googleFrontEnd, tc.headers)

			require.Len(t, recorder.finished, 1)
			require.Equal(t, tc.wantClient, recorder.finished[0].ClientIP)
			require.Equal(t, "35.191.0.5", recorder.finished[0].PeerAddress)
		})
	}
}

func TestWithSpanClientIPKeepsItsOwnCloudflareRanges(t *testing.T) {
	t.Parallel()

	cfg := prodClientIP()
	recorder := &recordingOps{enabled: true}
	mw := NewOpsMetricsMiddleware(recorder, o11y.PlaneProxy, nil, WithSpanClientIP(cfg))
	cfg.CloudflareCIDRs[0] = netip.MustParsePrefix("192.0.2.0/24")

	serveFrom(t, mw, &net.TCPAddr{IP: net.ParseIP("35.191.0.5"), Port: 41000}, map[string]string{
		fiber.HeaderXForwardedFor: "192.0.2.1, 162.158.1.2, 34.120.1.1",
		"CF-Connecting-IP":        "203.0.113.9",
	})

	require.Len(t, recorder.finished, 1)
	require.Equal(t, "203.0.113.9", recorder.finished[0].ClientIP)
}

func TestSpanPeerAddress(t *testing.T) {
	t.Parallel()

	for peer, want := range map[string]string{
		"10.0.0.1:443":         "10.0.0.1",
		"10.0.0.1":             "10.0.0.1",
		"[::ffff:10.0.0.1]:80": "10.0.0.1",
		"[2001:db8::1]:443":    "2001:db8::1",
		"pipe":                 "",
	} {
		require.Equal(t, want, spanPeerAddress(peer), peer)
	}
}
