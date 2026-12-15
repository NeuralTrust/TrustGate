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
	"sync"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func legacyTokenWarnings(t *testing.T, buf *syncBuffer) []map[string]any {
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

func newTestLegacyTokenLog(buf io.Writer) (*legacyTokenLog, *time.Time) {
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(buf, nil)))
	now := time.Unix(1_800_000_000, 0)
	log.now = func() time.Time { return now }
	return log, &now
}

func previousKeyIdentity(scope string) configsyncrevocation.Identity {
	return configsyncrevocation.Identity{Scope: scope, Signed: true, PreviousKey: true, InstanceScoped: true}
}

func TestLegacyTokenLog_WarnsAndStillAccepts(t *testing.T) {
	t.Parallel()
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
			t.Parallel()
			buf := &syncBuffer{}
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
				if _, ok := r["instance_id"]; ok {
					t.Fatalf("warning = %v, want no instance_id outside a Sync stream", r)
				}
				if want.JTI != "" && r["jti_ref"] != logref.Opaque(want.JTI) {
					t.Fatalf("warning = %v, want an opaque jti_ref", r)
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

func TestJWTAuthenticator_MarksOnlyThePreviousKey(t *testing.T) {
	t.Parallel()
	interceptor := rotatingInterceptor(t, slog.NewJSONHandler(io.Discard, nil))
	for secret, want := range map[string]bool{"new-secret": false, testSecret: true} {
		id, err := interceptor.authenticator.verify(mint(t, secret, jwt.SigningMethodHS256, validClaims()))
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if id.PreviousKey != want {
			t.Fatalf("PreviousKey = %v for the %q key, want %v", id.PreviousKey, secret, want)
		}
	}
}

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
	t.Parallel()
	interceptor := rotatingInterceptor(t, panicOnWarn{})
	bearer := mint(t, testSecret, jwt.SigningMethodHS256, validClaims())
	want, err := interceptor.authenticator.verify(bearer)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got := acceptUnary(t, interceptor, bearer); got != want {
		t.Fatalf("identity = %+v, want %+v", got, want)
	}
	interceptor.legacyTokens.streamOpened(context.Background(), want, "dp-1")
	interceptor.legacyTokens.streamAlive(context.Background(), want, "dp-1")
	interceptor.legacyTokens.streamClosed(want)
}

func TestLegacyTokenLog_NormalTokensCostNothing(t *testing.T) {
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	log.mu.Lock() // a lock taken on this path would deadlock the test
	defer log.mu.Unlock()
	ctx := context.Background()
	for _, id := range []configsyncrevocation.Identity{
		{Scope: "gw-1", JTI: "jti-1", IssuedAt: 100, Signed: true, InstanceScoped: true},
		{},
	} {
		allocs := testing.AllocsPerRun(100, func() {
			log.accepted(ctx, id, true)
			log.streamOpened(ctx, id, "dp-1")
			log.streamAlive(ctx, id, "dp-1")
			log.streamClosed(id)
		})
		if allocs != 0 {
			t.Fatalf("reporting %+v allocated %v times, want 0", id, allocs)
		}
	}
}

func TestLegacyTokenLog_PendingCountKeepsNormalTokensLockFree(t *testing.T) {
	log, _ := newTestLegacyTokenLog(io.Discard)
	for i := 0; i < legacyTokenLogMaxLines+1; i++ {
		log.accepted(context.Background(), previousKeyIdentity("gw-"+strconv.Itoa(i)), true)
	}
	if log.pendingUntil.Load() == 0 {
		t.Fatal("no suppressed count is pending")
	}
	log.mu.Lock() // a lock taken on this path would deadlock the test
	defer log.mu.Unlock()
	current := configsyncrevocation.Identity{Scope: "gw-ok", Signed: true, InstanceScoped: true}
	allocs := testing.AllocsPerRun(100, func() {
		log.accepted(context.Background(), current, true)
		log.streamAlive(context.Background(), current, "dp-ok")
	})
	if allocs != 0 {
		t.Fatalf("normal tokens allocated %v times while a count is pending, want 0", allocs)
	}
}

func TestLegacyTokenLog_BoundsTheHelloInstanceID(t *testing.T) {
	t.Parallel()
	buf := &syncBuffer{}
	log, _ := newTestLegacyTokenLog(buf)
	shared := configsyncrevocation.Identity{Scope: "gw-1", Signed: true}
	huge := strings.Repeat("i", 1<<20)

	log.streamOpened(context.Background(), shared, huge+"a")
	log.streamAlive(context.Background(), shared, huge+"b")

	records := legacyTokenWarnings(t, buf)
	if len(records) != 1 {
		t.Fatalf("warnings = %d, want one: ids that share their first %d bytes are one data plane in the logs", len(records), legacyTokenLogMaxAttr)
	}
	if id, _ := records[0]["instance_id"].(string); len(id) != legacyTokenLogMaxAttr {
		t.Fatalf("instance_id = %d bytes, want %d", len(id), legacyTokenLogMaxAttr)
	}
}

func TestLegacyTokenLog_IsBounded(t *testing.T) {
	t.Parallel()
	buf := &syncBuffer{}
	log, now := newTestLegacyTokenLog(buf)
	huge, extra := strings.Repeat("s", 1<<16), 37
	for i := 0; i < legacyTokenLogMaxLines+extra; i++ {
		log.accepted(context.Background(), previousKeyIdentity(huge+strconv.Itoa(i)), true)
	}
	log.accepted(context.Background(), previousKeyIdentity(huge+"0"), true)

	records := legacyTokenWarnings(t, buf)
	if len(records) != legacyTokenLogMaxLines {
		t.Fatalf("warnings = %d, want %d", len(records), legacyTokenLogMaxLines)
	}
	if scope, _ := records[0]["scope"].(string); len(scope) > legacyTokenLogMaxAttr || records[0]["scope_truncated"] != true {
		t.Fatalf("scope = %d bytes, truncated = %v, want at most %d bytes, flagged", len(scope), records[0]["scope_truncated"], legacyTokenLogMaxAttr)
	}
	if buf.Len() > legacyTokenLogMaxLines*1024 {
		t.Fatalf("log output = %d bytes, want each line bounded", buf.Len())
	}

	*now = now.Add(legacyTokenLogInterval)
	log.accepted(context.Background(), previousKeyIdentity("gw-next"), true)
	records = legacyTokenWarnings(t, buf)
	summary, last := records[len(records)-2], records[len(records)-1]
	if summary["event"] != eventTokenWarningsSuppressed || summary["suppressed"] != float64(extra) || last["scope"] != "gw-next" {
		t.Fatalf("records = %v, %v, want a count of %d suppressed, then the new warning", summary, last, extra)
	}
}

func TestLegacyTokenLog_AnyStreamFlushesTheSuppressedCount(t *testing.T) {
	t.Parallel()
	buf := &syncBuffer{}
	log, now := newTestLegacyTokenLog(buf)
	for i := 0; i < legacyTokenLogMaxLines+3; i++ {
		log.accepted(context.Background(), previousKeyIdentity("gw-"+strconv.Itoa(i)), true)
	}
	current := configsyncrevocation.Identity{Scope: "gw-ok", Signed: true, InstanceScoped: true}

	log.streamAlive(context.Background(), current, "dp-ok")
	if n := len(legacyTokenWarnings(t, buf)); n != legacyTokenLogMaxLines {
		t.Fatalf("warnings = %d before the interval ends, want %d", n, legacyTokenLogMaxLines)
	}

	*now = now.Add(legacyTokenLogInterval)
	log.streamAlive(context.Background(), current, "dp-ok")
	log.streamAlive(context.Background(), current, "dp-ok")
	records := legacyTokenWarnings(t, buf)
	if len(records) != legacyTokenLogMaxLines+1 {
		t.Fatalf("warnings = %d, want one summary after %d", len(records), legacyTokenLogMaxLines)
	}
	if last := records[len(records)-1]; last["event"] != eventTokenWarningsSuppressed || last["suppressed"] != float64(3) {
		t.Fatalf("last = %v, want a count of 3 suppressed", last)
	}
}

func TestLegacyTokenLog_OpenStreamIsReportedEveryInterval(t *testing.T) {
	t.Parallel()
	buf := &syncBuffer{}
	log, now := newTestLegacyTokenLog(buf)
	id := previousKeyIdentity("gw-1")

	log.accepted(context.Background(), id, false)
	log.streamOpened(context.Background(), id, "dp-1")
	log.streamAlive(context.Background(), id, "dp-1")
	*now = now.Add(legacyTokenLogInterval)
	log.streamAlive(context.Background(), id, "dp-1")
	log.streamAlive(context.Background(), id, "dp-1")

	records := legacyTokenWarnings(t, buf)
	if len(records) != 2 {
		t.Fatalf("warnings = %v, want one per interval", records)
	}
	for _, r := range records {
		if r["event"] != eventTokenPreviousKey || r["instance_id"] != "dp-1" {
			t.Fatalf("warning = %v, want the previous key event for instance dp-1", r)
		}
	}
}

func TestLegacyTokenLog_UnscopedTokensAreToldApartByInstance(t *testing.T) {
	t.Parallel()
	buf := &syncBuffer{}
	log, _ := newTestLegacyTokenLog(buf)
	shared := configsyncrevocation.Identity{Scope: "gw-1", Signed: true}
	bound := previousKeyIdentity("gw-2")

	log.streamOpened(context.Background(), shared, "dp-a")
	log.streamOpened(context.Background(), shared, "dp-b")
	log.streamOpened(context.Background(), shared, "dp-a")
	log.accepted(context.Background(), bound, true)
	log.streamOpened(context.Background(), bound, "dp-c")

	var got []string
	for _, r := range legacyTokenWarnings(t, buf) {
		instance, _ := r["instance_id"].(string)
		got = append(got, r["scope"].(string)+"/"+instance)
	}
	want := []string{"gw-1/dp-a", "gw-1/dp-b", "gw-2/"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("warnings = %v, want %v", got, want)
	}
}

func TestLegacyTokenLog_ConcurrentReports(t *testing.T) {
	t.Parallel()
	log := newLegacyTokenLog(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	var clock sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	log.now = func() time.Time {
		clock.Lock()
		defer clock.Unlock()
		now = now.Add(time.Second)
		return now
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				id := previousKeyIdentity("gw-" + strconv.Itoa((g*500+i)%400))
				log.accepted(context.Background(), id, true)
				log.streamAlive(context.Background(), id, "dp")
				log.streamAlive(context.Background(), configsyncrevocation.Identity{}, "")
			}
		}(g)
	}
	wg.Wait()
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.seen) > legacyTokenLogMaxLines {
		t.Fatalf("remembered = %d, want at most %d", len(log.seen), legacyTokenLogMaxLines)
	}
}

func newMeteredLegacyTokenLog(t *testing.T, w io.Writer) (*legacyTokenLog, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	return newLegacyTokenLogWithMeters(slog.New(slog.NewJSONHandler(w, nil)), provider), reader
}

func TestLegacyTokenLog_ExportsZeroFromBoot(t *testing.T) {
	t.Parallel()
	_, reader := newMeteredLegacyTokenLog(t, io.Discard)
	for _, name := range []string{legacyTokenAcceptsMetric, legacyTokenStreamsMetric} {
		got := legacyMetric(t, reader, name)
		for _, event := range []string{eventTokenPreviousKey, eventTokenWithoutInstanceID} {
			if v, ok := got[event]; !ok || v != 0 {
				t.Fatalf("%s{event=%s} = %d (present %v), want an exported 0 before any traffic", name, event, v, ok)
			}
		}
	}
}

func TestLegacyTokenLog_CountsAcceptsPerEvent(t *testing.T) {
	t.Parallel()
	log, reader := newMeteredLegacyTokenLog(t, io.Discard)
	log.accepted(context.Background(), configsyncrevocation.Identity{Scope: "gw-1", Signed: true, PreviousKey: true}, true)
	log.accepted(context.Background(), previousKeyIdentity("gw-2"), true)
	log.accepted(context.Background(), configsyncrevocation.Identity{Scope: "gw-3", Signed: true, InstanceScoped: true}, true)

	got := legacyMetric(t, reader, legacyTokenAcceptsMetric)
	if got[eventTokenPreviousKey] != 2 || got[eventTokenWithoutInstanceID] != 1 {
		t.Fatalf("accepts = %v, want 2 previous key and 1 without instance_id", got)
	}
}

func legacyMetric(t *testing.T, reader *sdkmetric.ManualReader, name string) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect: %v", err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || m.Name != name {
				continue
			}
			for _, dp := range sum.DataPoints {
				event, _ := dp.Attributes.Value(attribute.Key("event"))
				out[event.AsString()] = dp.Value
			}
		}
	}
	return out
}

func TestLegacyTokenLog_SyncStreamKeepsReportingUntilItCloses(t *testing.T) {
	t.Parallel()
	buf := &syncBuffer{}
	interceptor := rotatingInterceptor(t, slog.NewJSONHandler(buf, nil))
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	interceptor.legacyTokens = newLegacyTokenLogWithMeters(slog.New(slog.NewJSONHandler(buf, nil)), provider)
	var clock sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	interceptor.legacyTokens.now = func() time.Time {
		clock.Lock()
		defer clock.Unlock()
		return now
	}

	svc := NewService(NewHub(discardLogger(), nil), &fakeSource{}, discardLogger(), nil, WithLegacyTokenReports(interceptor))
	lis := bufconn.Listen(1 << 20)
	gsrv := grpc.NewServer(grpc.ChainStreamInterceptor(interceptor.StreamServerInterceptor()))
	snapshotpb.RegisterConfigSyncServer(gsrv, svc)
	go func() { _ = gsrv.Serve(lis) }()
	t.Cleanup(gsrv.Stop)

	stream := openSync(t, lis, mint(t, testSecret, jwt.SigningMethodHS256, instanceClaims("gw-1", "jti-1", 100)))
	waitFor(t, func() bool { return legacyMetric(t, reader, legacyTokenStreamsMetric)[eventTokenPreviousKey] == 1 })
	// The stream gauge moves before the open warning is written; advancing the
	// clock in between would start the window late and swallow the heartbeat's.
	waitFor(t, func() bool { return len(legacyTokenWarnings(t, buf)) == 1 })

	clock.Lock()
	now = now.Add(legacyTokenLogInterval)
	clock.Unlock()
	heartbeat := &snapshotpb.ClientMessage{Msg: &snapshotpb.ClientMessage_Heartbeat{Heartbeat: &snapshotpb.Heartbeat{Version: "v1"}}}
	if err := stream.Send(heartbeat); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	waitFor(t, func() bool { return len(legacyTokenWarnings(t, buf)) == 2 })
	for _, r := range legacyTokenWarnings(t, buf) {
		if r["event"] != eventTokenPreviousKey || r["instance_id"] != "dp" {
			t.Fatalf("warning = %v, want the previous key event for instance dp", r)
		}
	}

	if err := stream.CloseSend(); err != nil {
		t.Fatalf("close send: %v", err)
	}
	waitFor(t, func() bool { return legacyMetric(t, reader, legacyTokenStreamsMetric)[eventTokenPreviousKey] == 0 })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
