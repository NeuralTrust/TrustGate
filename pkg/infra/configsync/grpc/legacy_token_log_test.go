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
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *logCapture) records(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(c.String()), "\n") {
		if line == "" {
			continue
		}
		record := map[string]any{}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		if _, ok := record["event"]; ok {
			out = append(out, record)
		}
	}
	return out
}

func (c *logCapture) events(t *testing.T) []string {
	t.Helper()
	var events []string
	for _, record := range c.records(t) {
		events = append(events, record["event"].(string))
	}
	return events
}

func rotatingInterceptor(t *testing.T) (*AuthInterceptor, *logCapture) {
	t.Helper()
	capture := &logCapture{}
	logger := slog.New(slog.NewJSONHandler(capture, nil))
	cfg := newSignedTestConfig(t)
	cfg.JWTSecret = "new-secret"
	cfg.JWTSecretPrevious = testSecret
	interceptor, err := NewAuthInterceptor(&config.Config{ConfigSync: cfg}, logger, nil)
	if err != nil {
		t.Fatalf("NewAuthInterceptor: %v", err)
	}
	return interceptor, capture
}

func acceptUnary(t *testing.T, interceptor *AuthInterceptor, bearer string) bool {
	t.Helper()
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(authMetadataKey, bearerPrefix+bearer))
	called := false
	handler := func(context.Context, any) (any, error) {
		called = true
		return "ok", nil
	}
	if _, err := interceptor.UnaryServerInterceptor()(ctx, nil, &grpc.UnaryServerInfo{}, handler); err != nil {
		t.Fatalf("interceptor rejected the token: %v", err)
	}
	return called
}

func TestLegacyTokenLog_CurrentInstanceTokenLogsNothing(t *testing.T) {
	interceptor, capture := rotatingInterceptor(t)
	bearer := mint(t, "new-secret", jwt.SigningMethodHS256, instanceClaims("gw-1", "jti-1", 100))

	if !acceptUnary(t, interceptor, bearer) {
		t.Fatal("handler not called")
	}
	if events := capture.events(t); len(events) != 0 {
		t.Fatalf("events = %v, want none", events)
	}
}

func TestLegacyTokenLog_PreviousKeyIsLoggedAndAccepted(t *testing.T) {
	interceptor, capture := rotatingInterceptor(t)
	claims := instanceClaims("gw-1", "jti-1", 100)
	claims["sub"] = "data-plane-7"
	bearer := mint(t, testSecret, jwt.SigningMethodHS256, claims)

	if !acceptUnary(t, interceptor, bearer) {
		t.Fatal("handler not called: a previous-key token must still be accepted")
	}
	records := capture.records(t)
	if len(records) != 1 {
		t.Fatalf("records = %v, want one warning", records)
	}
	record := records[0]
	want := map[string]any{
		"level":         "WARN",
		"event":         eventTokenPreviousKey,
		"component":     legacyTokenComponent,
		"scope":         "gw-1",
		"instance_id":   "gw-1",
		"principal_ref": logref.Opaque("data-plane-7"),
	}
	for key, value := range want {
		if record[key] != value {
			t.Fatalf("%s = %v, want %v (record %v)", key, record[key], value, record)
		}
	}
	if record["jti_ref"] == "" || record["jti_ref"] == "jti-1" {
		t.Fatalf("jti_ref = %v, want an opaque reference", record["jti_ref"])
	}
	if _, ok := record["scope_truncated"]; ok {
		t.Fatalf("record = %v, want a short scope left whole", record)
	}
	if strings.Contains(capture.String(), "data-plane-7") {
		t.Fatalf("logs contain the raw subject: %s", capture.String())
	}
	assertNoTokenMaterial(t, capture.String(), bearer)
}

func TestLegacyTokenLog_TokenWithoutInstanceIDIsLoggedAndAccepted(t *testing.T) {
	interceptor, capture := rotatingInterceptor(t)
	bearer := mint(t, "new-secret", jwt.SigningMethodHS256, validClaims())

	if !acceptUnary(t, interceptor, bearer) {
		t.Fatal("handler not called: a token without instance_id must still be accepted")
	}
	records := capture.records(t)
	if len(records) != 1 {
		t.Fatalf("records = %v, want one warning", records)
	}
	if records[0]["event"] != eventTokenWithoutInstanceID || records[0]["scope"] != "org_1" {
		t.Fatalf("record = %v, want %s for scope org_1", records[0], eventTokenWithoutInstanceID)
	}
	if _, ok := records[0]["instance_id"]; ok {
		t.Fatalf("record = %v, want no instance_id", records[0])
	}
	assertNoTokenMaterial(t, capture.String(), bearer)
}

func TestLegacyTokenLog_PreviousKeyWithoutInstanceIDLogsBoth(t *testing.T) {
	interceptor, capture := rotatingInterceptor(t)
	bearer := mint(t, testSecret, jwt.SigningMethodHS256, validClaims())

	acceptUnary(t, interceptor, bearer)
	events := capture.events(t)
	if len(events) != 2 || events[0] != eventTokenPreviousKey || events[1] != eventTokenWithoutInstanceID {
		t.Fatalf("events = %v, want [%s %s]", events, eventTokenPreviousKey, eventTokenWithoutInstanceID)
	}
}

func TestLegacyTokenLog_SharedTokenLogsNothing(t *testing.T) {
	capture := &logCapture{}
	cfg := newSignedTestConfig(t)
	cfg.AuthMode = config.ConfigSyncAuthModeComposite
	cfg.Token = "shared-tok"
	cfg.TokenPrevious = "old-shared-tok"
	interceptor, err := NewAuthInterceptor(&config.Config{ConfigSync: cfg}, slog.New(slog.NewJSONHandler(capture, nil)), nil)
	if err != nil {
		t.Fatalf("NewAuthInterceptor: %v", err)
	}

	acceptUnary(t, interceptor, "shared-tok")
	acceptUnary(t, interceptor, "old-shared-tok")
	if events := capture.events(t); len(events) != 0 {
		t.Fatalf("events = %v, want none for the shared token", events)
	}
}

func TestLegacyTokenLog_OncePerScopePerInterval(t *testing.T) {
	interceptor, capture := rotatingInterceptor(t)
	now := time.Unix(1_800_000_000, 0)
	interceptor.legacyTokens.now = func() time.Time { return now }
	gw1 := mint(t, testSecret, jwt.SigningMethodHS256, instanceClaims("gw-1", "jti-1", 100))
	gw2 := mint(t, testSecret, jwt.SigningMethodHS256, instanceClaims("gw-2", "jti-2", 100))

	acceptUnary(t, interceptor, gw1)
	acceptUnary(t, interceptor, gw1)
	acceptUnary(t, interceptor, gw2)
	if got := len(capture.events(t)); got != 2 {
		t.Fatalf("events = %d, want 2 (one per scope)", got)
	}

	now = now.Add(legacyTokenLogInterval)
	acceptUnary(t, interceptor, gw1)
	if got := len(capture.events(t)); got != 3 {
		t.Fatalf("events = %d, want 3 once the interval has passed", got)
	}
}

func TestLegacyTokenLog_HugeScopeIsTruncatedAndNotRetained(t *testing.T) {
	interceptor, capture := rotatingInterceptor(t)
	huge := strings.Repeat("s", 1<<20)
	claims := validClaims()
	claims["scope"] = huge
	claims["sub"] = strings.Repeat("u", 1<<20)

	if !acceptUnary(t, interceptor, mint(t, testSecret, jwt.SigningMethodHS256, claims)) {
		t.Fatal("handler not called: logging must not change acceptance")
	}
	records := capture.records(t)
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2", len(records))
	}
	for _, record := range records {
		scope, _ := record["scope"].(string)
		if len(scope) > legacyTokenLogMaxScopeLength || record["scope_truncated"] != true || record["scope_ref"] != logref.Opaque(huge) {
			t.Fatalf("record scope = %d bytes, truncated = %v, scope_ref = %v; want at most %d bytes, flagged, with a ref",
				len(scope), record["scope_truncated"], record["scope_ref"], legacyTokenLogMaxScopeLength)
		}
	}
	if got := len(capture.String()); got > 4096 {
		t.Fatalf("log output = %d bytes for a 1 MiB scope and subject, want it bounded", got)
	}
}

func TestLegacyTokenLog_ManyDistinctScopesStayBounded(t *testing.T) {
	capture := &logCapture{}
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(capture, nil)))
	now := time.Unix(1_800_000_000, 0)
	log.now = func() time.Time { return now }

	for i := 0; i < 5*legacyTokenLogMaxKeys; i++ {
		log.observe(context.Background(), configsyncrevocation.Identity{Scope: strings.Repeat("x", 4096) + strconv.Itoa(i), Signed: true, PreviousKey: true, InstanceScoped: true})
	}
	if got := len(log.last); got > legacyTokenLogMaxKeys {
		t.Fatalf("remembered scopes = %d, want at most %d", got, legacyTokenLogMaxKeys)
	}
	if got := len(capture.events(t)); got != legacyTokenLogMaxLines {
		t.Fatalf("warnings = %d, want the global budget of %d", got, legacyTokenLogMaxLines)
	}
}

func TestLegacyTokenLog_GlobalBudgetReportsSuppressedCount(t *testing.T) {
	capture := &logCapture{}
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(capture, nil)))
	now := time.Unix(1_800_000_000, 0)
	log.now = func() time.Time { return now }
	previousKey := func(scope string) configsyncrevocation.Identity {
		return configsyncrevocation.Identity{Scope: scope, Signed: true, PreviousKey: true, InstanceScoped: true}
	}

	extra := 37
	for i := 0; i < legacyTokenLogMaxLines+extra; i++ {
		log.observe(context.Background(), previousKey("gw-"+strconv.Itoa(i)))
	}
	if got := len(capture.events(t)); got != legacyTokenLogMaxLines {
		t.Fatalf("warnings = %d, want %d", got, legacyTokenLogMaxLines)
	}

	now = now.Add(legacyTokenLogInterval)
	log.observe(context.Background(), previousKey("gw-next"))
	records := capture.records(t)
	summary := records[len(records)-2]
	if summary["event"] != eventTokenWarningsSuppressed || summary["suppressed"] != float64(extra) || summary["component"] != legacyTokenComponent {
		t.Fatalf("summary = %v, want %s with suppressed=%d", summary, eventTokenWarningsSuppressed, extra)
	}
	if last := records[len(records)-1]; last["event"] != eventTokenPreviousKey || last["scope"] != "gw-next" {
		t.Fatalf("last record = %v, want the new interval's warning", last)
	}

	now = now.Add(legacyTokenLogInterval)
	log.observe(context.Background(), previousKey("gw-later"))
	for _, record := range capture.records(t)[len(records):] {
		if record["event"] == eventTokenWarningsSuppressed {
			t.Fatalf("record = %v, want no summary after an interval with nothing suppressed", record)
		}
	}
}

func TestLegacyTokenKey_IsFixedSizeAndSeparatesEvents(t *testing.T) {
	huge := strings.Repeat("s", 1<<20)
	if legacyTokenKey(eventTokenPreviousKey, huge) == legacyTokenKey(eventTokenWithoutInstanceID, huge) {
		t.Fatal("the two events share a throttle key")
	}
	if legacyTokenKey(eventTokenPreviousKey, "a") == legacyTokenKey(eventTokenPreviousKey, "b") {
		t.Fatal("two scopes share a throttle key")
	}
}

func TestLegacyTokenLog_NilIsSafe(t *testing.T) {
	var log *legacyTokenLog
	log.observe(context.Background(), configsyncrevocation.Identity{Scope: "gw-1", Signed: true, PreviousKey: true})
}

func assertNoTokenMaterial(t *testing.T, logs, bearer string) {
	t.Helper()
	parts := strings.Split(bearer, ".")
	for _, part := range append(parts, bearer, testSecret, "new-secret", "jti-1") {
		if part != "" && strings.Contains(logs, part) {
			t.Fatalf("logs contain token material %q: %s", part, logs)
		}
	}
}
