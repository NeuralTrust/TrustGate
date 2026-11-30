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

package grpc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func legacyTokenWarnings(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		record := map[string]any{}
		if json.Unmarshal([]byte(line), &record) == nil && record["event"] != nil {
			out = append(out, record)
		}
	}
	return out
}

func rotatingInterceptor(t *testing.T, handler slog.Handler) *AuthInterceptor {
	t.Helper()
	cfg := newSignedTestConfig(t)
	cfg.JWTSecret, cfg.JWTSecretPrevious = "new-secret", testSecret
	interceptor, err := NewAuthInterceptor(&config.Config{ConfigSync: cfg}, slog.New(handler), nil)
	if err != nil {
		t.Fatalf("NewAuthInterceptor: %v", err)
	}
	return interceptor
}

// acceptUnary runs one RPC through the interceptor and returns the identity
// the handler received.
func acceptUnary(t *testing.T, interceptor *AuthInterceptor, bearer string) configsyncrevocation.Identity {
	t.Helper()
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(authMetadataKey, bearerPrefix+bearer))
	var seen configsyncrevocation.Identity
	_, err := interceptor.UnaryServerInterceptor()(ctx, nil, &grpc.UnaryServerInfo{}, func(ctx context.Context, _ any) (any, error) {
		seen, _ = IdentityFromContext(ctx)
		return nil, nil
	})
	if err != nil {
		t.Fatalf("interceptor rejected the token: %v", err)
	}
	return seen
}

func TestLegacyTokenLog_WarnsAndStillAccepts(t *testing.T) {
	cases := []struct {
		name   string
		secret string
		claims jwt.MapClaims
		events []string
	}{
		{"current key instance token", "new-secret", instanceClaims("gw-1", "jti-1", 100), nil},
		{"previous key", testSecret, instanceClaims("gw-1", "jti-1", 100), []string{eventTokenPreviousKey}},
		{"no instance_id", "new-secret", validClaims(), []string{eventTokenWithoutInstanceID}},
		{"previous key and no instance_id", testSecret, validClaims(), []string{eventTokenPreviousKey, eventTokenWithoutInstanceID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			interceptor := rotatingInterceptor(t, slog.NewJSONHandler(buf, nil))
			bearer := mint(t, tc.secret, jwt.SigningMethodHS256, tc.claims)
			want, err := interceptor.authenticator.verify(bearer)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if got := acceptUnary(t, interceptor, bearer); got != want {
				t.Fatalf("identity = %+v, want %+v", got, want)
			}
			records := legacyTokenWarnings(t, buf)
			if len(records) != len(tc.events) {
				t.Fatalf("warnings = %v, want events %v", records, tc.events)
			}
			for i, r := range records {
				if r["event"] != tc.events[i] || r["component"] != legacyTokenComponent || r["scope"] != want.Scope {
					t.Fatalf("warning = %v, want %s for scope %s", r, tc.events[i], want.Scope)
				}
				if want.InstanceScoped && (r["instance_id"] != want.Scope || r["jti_ref"] != logref.Opaque(want.JTI)) {
					t.Fatalf("warning = %v, want instance_id and an opaque jti_ref", r)
				}
			}
			for _, part := range append(strings.Split(bearer, "."), testSecret, "new-secret", "jti-1") {
				if strings.Contains(buf.String(), part) {
					t.Fatalf("logs contain token material %q", part)
				}
			}
		})
	}
}

// panicOnWarn is a logger handler that fails on every warning.
type panicOnWarn struct{}

func (panicOnWarn) Enabled(context.Context, slog.Level) bool { return true }
func (h panicOnWarn) WithAttrs([]slog.Attr) slog.Handler     { return h }
func (h panicOnWarn) WithGroup(string) slog.Handler          { return h }
func (panicOnWarn) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		panic("logger failure")
	}
	return nil
}

func TestLegacyTokenLog_LoggerPanicNeverFailsTheCall(t *testing.T) {
	interceptor := rotatingInterceptor(t, panicOnWarn{})
	bearer := mint(t, testSecret, jwt.SigningMethodHS256, validClaims())
	want, err := interceptor.authenticator.verify(bearer)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got := acceptUnary(t, interceptor, bearer); got != want {
		t.Fatalf("identity = %+v, want %+v", got, want)
	}
}

func TestLegacyTokenLog_NormalTokensCostNothing(t *testing.T) {
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	log.mu.Lock() // observe would deadlock if it took the lock
	defer log.mu.Unlock()
	for _, id := range []configsyncrevocation.Identity{
		{Scope: "gw-1", JTI: "jti-1", IssuedAt: 100, Signed: true, InstanceScoped: true},
		{}, // the shared token
	} {
		if allocs := testing.AllocsPerRun(100, func() { log.observe(context.Background(), id) }); allocs != 0 {
			t.Fatalf("observe(%+v) allocated %v times, want 0", id, allocs)
		}
	}
}

func TestLegacyTokenLog_IsBounded(t *testing.T) {
	buf := &bytes.Buffer{}
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(buf, nil)))
	now := time.Unix(1_800_000_000, 0)
	log.now = func() time.Time { return now }
	previousKey := func(scope string) configsyncrevocation.Identity {
		return configsyncrevocation.Identity{Scope: scope, Signed: true, PreviousKey: true, InstanceScoped: true}
	}
	huge, extra := strings.Repeat("s", 1<<16), 37
	for i := 0; i < legacyTokenLogMaxLines+extra; i++ {
		log.observe(context.Background(), previousKey(huge+strconv.Itoa(i)))
	}
	log.observe(context.Background(), previousKey(huge+"0"))

	records := legacyTokenWarnings(t, buf)
	if len(records) != legacyTokenLogMaxLines || len(log.seen) != legacyTokenLogMaxLines {
		t.Fatalf("warnings = %d, remembered = %d, want %d of each", len(records), len(log.seen), legacyTokenLogMaxLines)
	}
	if scope, _ := records[0]["scope"].(string); len(scope) > legacyTokenLogMaxScope || records[0]["scope_truncated"] != true {
		t.Fatalf("scope = %d bytes, truncated = %v, want at most %d bytes, flagged", len(scope), records[0]["scope_truncated"], legacyTokenLogMaxScope)
	}
	if buf.Len() > legacyTokenLogMaxLines*1024 {
		t.Fatalf("log output = %d bytes, want each line bounded", buf.Len())
	}

	now = now.Add(legacyTokenLogInterval)
	log.observe(context.Background(), previousKey("gw-next"))
	records = legacyTokenWarnings(t, buf)
	summary, last := records[len(records)-2], records[len(records)-1]
	if summary["event"] != eventTokenWarningsSuppressed || summary["suppressed"] != float64(extra) || last["scope"] != "gw-next" {
		t.Fatalf("records = %v, %v, want a count of %d suppressed, then the new warning", summary, last, extra)
	}
}
