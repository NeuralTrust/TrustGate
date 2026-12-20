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

package o11y

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/version"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	// ServiceName is the OTLP service.name every operational signal carries. It
	// is the name operators and watchdog query on, and it distinguishes this
	// gateway from the legacy one (service.name=legacy-gateway).
	ServiceName = "trustgate"

	// gatewayAttribute stays on the resource alongside service.name so a query
	// can select "any NeuralTrust gateway" while both generations run.
	gatewayAttribute = "nt.gateway"

	// planeAttribute names the serving plane of the process (admin, proxy, mcp,
	// agent, worker or run). service.name stays the same on every plane, so this
	// is what tells the planes apart on a trace, a metric series or a dashboard.
	planeAttribute = "nt.plane"

	instrumentationScope = "github.com/NeuralTrust/TrustGate/operational"

	tracesSignalPath  = "/v1/traces"
	metricsSignalPath = "/v1/metrics"

	// fallbackSamplingRatio applies when the configured ratio is out of range.
	// Sampling nothing is spelled OPS_TRACES_ENABLED=false, not ratio 0.
	fallbackSamplingRatio = 1.0

	// fallbackProbeSamplingRatio applies when the configured probe ratio is out of
	// range. It must stay in step with defaultOpsTracesProbeSamplingRatio.
	fallbackProbeSamplingRatio = 0.01
)

// SDK owns the OpenTelemetry SDK providers behind operational telemetry: bounded
// HTTP metrics and one server span per request.
//
// Product request events are a different pipeline with a different lifetime and
// a different failure mode (pkg/infra/telemetry/otlp, OTLP logs), so they do not
// share these providers. What they do share is the collector, which is why both
// read the OTEL_EXPORTER_OTLP_* family — but each from its own endpoint key,
// because the product endpoint already ends in /v1/logs.
type SDK struct {
	traces  *sdktrace.TracerProvider
	metrics *sdkmetric.MeterProvider
}

// NewSDK builds the operational providers and installs them globally, which is
// what lets otel.Meter callers and future instrumentation libraries find them.
//
// Both signals are off by default. When one is switched on without an endpoint
// this fails at boot rather than starting a gateway that silently exports
// nothing — the exact failure AUT-576 took 30 days to notice.
//
// Both signals share one resource: service.name stays trustgate on every plane,
// and plane and k8s add nt.plane and the k8s.* identity when they are known.
func NewSDK(cfg *config.Config, logger *slog.Logger, plane Plane, k8s config.KubernetesResource) (*SDK, error) {
	sdk := &SDK{}
	tel := cfg.Telemetry
	res := newResource(cfg, plane, k8s)

	if tel.OpsTracesEnabled {
		provider, err := newTracerProvider(cfg, res)
		if err != nil {
			return nil, err
		}
		sdk.traces = provider
		otel.SetTracerProvider(provider)
		// Without this the global propagator stays the SDK's no-op composite, and
		// outbound instrumentation would open client spans while injecting no
		// headers at all — a connected-looking gateway with a disconnected trace.
		//
		// TraceContext alone, not the composite with Baggage: nothing here reads or
		// writes baggage, and it would be needless surface on a public edge. Note
		// this only installs the *writer*. Extraction is a middleware decision and
		// TrustGate deliberately does not extract (see requestSampler below).
		otel.SetTextMapPropagator(propagation.TraceContext{})
		logger.Info("operational traces enabled",
			slog.String("service", ServiceName),
			slog.Float64("samplingRatio", samplingRatio(tel.OpsTracesSamplingRatio)),
			slog.Float64("probeSamplingRatio", probeSamplingRatio(tel.OpsTracesProbeSamplingRatio)))
	}

	if tel.OpsMetricsEnabled {
		provider, err := newMeterProvider(cfg, res)
		if err != nil {
			return nil, err
		}
		sdk.metrics = provider
		otel.SetMeterProvider(provider)
		logger.Info("operational metrics enabled", slog.String("service", ServiceName))
	}

	return sdk, nil
}

// Tracer returns the operational tracer, or nil when traces are disabled. A nil
// tracer is the signal callers use to skip span work altogether.
func (s *SDK) Tracer() trace.Tracer {
	if s == nil || s.traces == nil {
		return nil
	}
	return s.traces.Tracer(instrumentationScope)
}

// Shutdown flushes both providers. Without it the last batch dies with the
// process, which on a rolling deploy is exactly the window an operator is
// looking at.
func (s *SDK) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.traces != nil {
		if err := s.traces.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("operational traces: %w", err))
		}
	}
	if s.metrics != nil {
		if err := s.metrics.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("operational metrics: %w", err))
		}
	}
	return errors.Join(errs...)
}

func newTracerProvider(cfg *config.Config, res *resource.Resource) (*sdktrace.TracerProvider, error) {
	endpoint, err := signalEndpoint(
		cfg.Telemetry.OTLP.TracesEndpoint, tracesSignalPath, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
	)
	if err != nil {
		return nil, err
	}
	opts := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(endpoint)}
	if headers := cfg.Telemetry.OTLP.Headers; len(headers) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(headers))
	}
	if timeout := cfg.Telemetry.OTLP.Timeout; timeout > 0 {
		opts = append(opts, otlptracehttp.WithTimeout(timeout))
	}
	exporter, err := otlptracehttp.New(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("operational traces exporter: %w", err)
	}
	return sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(requestSampler(
			samplingRatio(cfg.Telemetry.OpsTracesSamplingRatio),
			probeSamplingRatio(cfg.Telemetry.OpsTracesProbeSamplingRatio),
		)),
	), nil
}

// requestSampler builds the sampling policy: probe routes at their own ratio,
// every other route at the configured one, and child spans inheriting whatever
// their parent decided.
//
// ParentBased is left bare deliberately. It honours a remote parent that says
// sampled=0, which lets an upstream caller silence this service's traces — the
// AUT-576 failure mode that TrustGuard had to fix with WithRemoteParentNotSampled.
// It cannot happen here because TrustGate never extracts inbound trace context:
// it is the internet-facing edge, so it mints its own trace and only injects
// downstream (pkg/api/middleware/trace_id.go records why caller-supplied trace
// identity is refused). Adding inbound extraction means adding that guard here.
func requestSampler(ratio, probeRatio float64) sdktrace.Sampler {
	return sdktrace.ParentBased(routeSampler{
		other: sdktrace.TraceIDRatioBased(ratio),
		probe: sdktrace.TraceIDRatioBased(probeRatio),
	})
}

// routeSampler splits the root decision by route so probes get their own budget.
//
// It reads start-time attributes because ShouldSample runs before the handler.
// The bounded attributes a server span carries are otherwise only known at
// Finish, which is far too late to influence sampling.
type routeSampler struct {
	other sdktrace.Sampler
	probe sdktrace.Sampler
}

func (s routeSampler) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	if isProbeRoute(p.Attributes) {
		return s.probe.ShouldSample(p)
	}
	return s.other.ShouldSample(p)
}

func (s routeSampler) Description() string {
	return fmt.Sprintf("RouteSampler{probe:%s,other:%s}", s.probe.Description(), s.other.Description())
}

func isProbeRoute(attrs []attribute.KeyValue) bool {
	for _, attr := range attrs {
		if attr.Key == routeAttributeKey {
			return attr.Value.AsString() == string(RouteHealth)
		}
	}
	return false
}

func newMeterProvider(cfg *config.Config, res *resource.Resource) (*sdkmetric.MeterProvider, error) {
	endpoint, err := signalEndpoint(
		cfg.Telemetry.OTLP.MetricsEndpoint, metricsSignalPath, "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
	)
	if err != nil {
		return nil, err
	}
	opts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpointURL(endpoint)}
	if headers := cfg.Telemetry.OTLP.Headers; len(headers) > 0 {
		opts = append(opts, otlpmetrichttp.WithHeaders(headers))
	}
	if timeout := cfg.Telemetry.OTLP.Timeout; timeout > 0 {
		opts = append(opts, otlpmetrichttp.WithTimeout(timeout))
	}
	exporter, err := otlpmetrichttp.New(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("operational metrics exporter: %w", err)
	}
	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exporter)),
	), nil
}

func newResource(cfg *config.Config, plane Plane, k8s config.KubernetesResource) *resource.Resource {
	attrs := []attribute.KeyValue{
		semconv.ServiceNameKey.String(ServiceName),
		semconv.ServiceVersionKey.String(version.Version),
		semconv.DeploymentEnvironmentNameKey.String(cfg.AppEnv),
		semconv.ServiceInstanceIDKey.String(instanceID()),
		attribute.String(gatewayAttribute, ServiceName),
	}
	if plane != "" {
		attrs = append(attrs, attribute.String(planeAttribute, string(plane)))
	}
	for _, kv := range []attribute.KeyValue{
		semconv.K8SDeploymentNameKey.String(k8s.DeploymentName),
		semconv.K8SNamespaceNameKey.String(k8s.NamespaceName),
		semconv.K8SPodNameKey.String(k8s.PodName),
	} {
		if kv.Value.AsString() != "" {
			attrs = append(attrs, kv)
		}
	}
	return resource.NewWithAttributes(semconv.SchemaURL, attrs...)
}

// instanceID tells replicas apart. Without it every admin, proxy and mcp pod
// exports an identical resource, and two pods whose meters start in the same
// second (StartTimeUnix is stored to the second downstream) merge into one
// cumulative series whose counts interleave, so its rate cannot be computed.
// The hostname is the pod name in Kubernetes; a random id is the fallback.
func instanceID() string {
	if host, err := os.Hostname(); err == nil && host != "" {
		return host
	}
	return uuid.NewString()
}

// signalEndpoint normalises an OTLP/HTTP endpoint into a full URL. WithEndpointURL
// takes the path verbatim and treats it as set, which suppresses the SDK's own
// per-signal path, so a bare authority has to gain one here or every batch would
// POST to the collector root.
func signalEndpoint(raw, signalPath, envKey string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("o11y: %s is required when the matching signal is enabled", envKey)
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("o11y: invalid %s %q: %w", envKey, raw, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("o11y: %s %q has no host", envKey, raw)
	}
	if strings.Trim(u.Path, "/") == "" {
		u.Path = signalPath
	}
	return u.String(), nil
}

// samplingRatio clamps the configured ratio: a negative value would drop every
// span and a value above one is meaningless, and either way a typo must not turn
// the freshness signal off.
func samplingRatio(configured float64) float64 {
	switch {
	case configured <= 0, configured > 1:
		return fallbackSamplingRatio
	default:
		return configured
	}
}

// probeSamplingRatio clamps the probe ratio. It differs from samplingRatio in
// accepting 0, because dropping probe spans outright is the whole point of a
// separate knob, whereas a 0 on the main ratio is a typo that would blind the
// service.
//
// Out of range falls back to the default, not to the main ratio. The likely typo
// here is a percentage — "10" meaning 10% — and every overlay runs the main ratio
// at 1.0, so deferring to it would answer a typo by restoring the full probe
// flood this knob exists to stop. The effective value is logged at boot.
func probeSamplingRatio(configured float64) float64 {
	switch {
	case configured < 0, configured > 1:
		return fallbackProbeSamplingRatio
	default:
		return configured
	}
}
