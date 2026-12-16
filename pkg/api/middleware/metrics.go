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
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	appmetrics "github.com/NeuralTrust/TrustGate/pkg/app/metrics"
	appusage "github.com/NeuralTrust/TrustGate/pkg/app/usage"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	telemetrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/gofiber/fiber/v2"
)

type MetricsMiddleware struct {
	resolveClientIP     func(string, string) string
	worker              appmetrics.Worker
	usage               appusage.RequestRecorder
	telemetryEnabled    bool
	enableRequestTraces bool
	enablePluginTraces  bool
	mcpBaseDomain       string
}

func NewMetricsMiddleware(worker appmetrics.Worker, usage appusage.RequestRecorder, cfg *config.Config) *MetricsMiddleware {
	return &MetricsMiddleware{
		resolveClientIP:     requestmeta.NewIPResolver(cfg.ClientIP.Mode, cfg.ClientIP.TrustedProxyCIDRs),
		worker:              worker,
		usage:               usage,
		telemetryEnabled:    cfg.Telemetry.Enabled,
		enableRequestTraces: cfg.Telemetry.EnableRequestTraces,
		enablePluginTraces:  cfg.Telemetry.EnablePluginTraces,
		mcpBaseDomain:       cfg.Server.MCPBaseDomain,
	}
}

func (m *MetricsMiddleware) Middleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		if !m.enabled() && !usageEnabled(m.usage) {
			return c.Next()
		}

		gatewayID := gatewayIDFromContext(c)
		gw := gatewayFromContext(c)
		exporters := gatewayExporters(gw)

		traceID := newTraceID()
		c.Set(HeaderTraceID, traceID)
		requestTrace := trace.New(traceID, m.buildTraceMetadata(c, gatewayID, gw))
		startTime := requestTrace.StartedAt()
		// Gating is set once here, before the trace is shared with any
		// downstream goroutine (forwarder, plugins, finalizer).
		requestTrace.SetGating(m.enableRequestTraces, m.enablePluginTraces)
		m.attachTrace(c, requestTrace)

		var req *infracontext.RequestContext
		if m.enabled() {
			req = m.buildRequestContext(c, gatewayID)
		}

		streamed := false
		returned := false
		var err error
		c.Locals(infracontext.StreamMetricsFinalizerKey, m.streamFinalizer(requestTrace, startTime, gatewayID, exporters))

		defer func() {
			if streamed {
				return
			}
			statusCode := finalStatus(c, returned, err)
			var resp *infracontext.ResponseContext
			if m.enabled() {
				resp = m.buildResponseContext(c, gatewayID)
				// Read the verified outcome at completion rather than when req was
				// built, so it holds even if Metrics is ever mounted before Auth.
				markPlaygroundVerified(c, req)
			}
			endTime := time.Now()
			requestTrace.OnComplete(func() {
				m.complete(requestTrace, req, resp, statusCode, startTime, endTime, exporters)
			})
			requestTrace.Done()
		}()

		err = c.Next()
		returned = true

		if owned, _ := c.Locals(infracontext.StreamMetricsOwnedKey).(bool); owned {
			streamed = true
		}
		return err
	}
}

// streamFinalizer returns the StreamMetricsFinalizer the proxy stream writer
// calls after a streamed response is fully written.
func (m *MetricsMiddleware) streamFinalizer(
	requestTrace *trace.RequestTrace,
	startTime time.Time,
	gatewayID string,
	exporters []telemetrydomain.ExporterConfig,
) infracontext.StreamMetricsFinalizer {
	return func(req *infracontext.RequestContext, output []byte, statusCode int, headers map[string][]string) {
		var resp *infracontext.ResponseContext
		if m.enabled() {
			resp = &infracontext.ResponseContext{
				GatewayID:  gatewayID,
				RegistryID: req.RegistryID,
				Headers:    cloneStreamHeaders(headers),
				Body:       append([]byte(nil), output...),
				StatusCode: statusCode,
				Streaming:  true,
			}
		}
		endTime := time.Now()
		requestTrace.OnComplete(func() {
			m.complete(requestTrace, req, resp, statusCode, startTime, endTime, exporters)
		})
		requestTrace.Done()
	}
}

func (m *MetricsMiddleware) complete(
	requestTrace *trace.RequestTrace,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	statusCode int,
	startTime, endTime time.Time,
	exporters []telemetrydomain.ExporterConfig,
) {
	recordUsage(m.usage, requestTrace, statusCode, startTime)
	if m.enabled() {
		m.worker.Process(requestTrace, req, resp, startTime, endTime, exporters)
	}
}

func (m *MetricsMiddleware) enabled() bool {
	return m.telemetryEnabled
}

func usageEnabled(r appusage.RequestRecorder) bool {
	return r != nil && r.Enabled()
}

func recordUsage(r appusage.RequestRecorder, requestTrace *trace.RequestTrace, statusCode int, startTime time.Time) {
	if usageEnabled(r) {
		r.Record(context.Background(), requestTrace, statusCode, startTime)
	}
}

// finalStatus is the status the client ends up with. It is read before the
// outer middlewares finish: a panic is answered with 500 by PanicRecover, and
// a returned error by fiber's error handler, both after this point.
func finalStatus(c *fiber.Ctx, returned bool, err error) int {
	if !returned {
		return fiber.StatusInternalServerError
	}
	if err != nil {
		var fiberErr *fiber.Error
		if errors.As(err, &fiberErr) {
			return fiberErr.Code
		}
		return fiber.StatusInternalServerError
	}
	return c.Response().StatusCode()
}

func (m *MetricsMiddleware) attachTrace(c *fiber.Ctx, requestTrace *trace.RequestTrace) {
	c.SetUserContext(trace.NewContext(c.UserContext(), requestTrace))
}

func (m *MetricsMiddleware) buildTraceMetadata(c *fiber.Ctx, gatewayID string, gw *gatewaydomain.Gateway) trace.Metadata {
	meta := trace.Metadata{
		GatewayID:      gatewayID,
		GatewayMCPHost: gw.MCPHost(m.mcpBaseDomain),
		TenantID:       gw.TenantID(),
		Path:           strings.Clone(c.Path()),
		Method:         strings.Clone(c.Method()),
		IP:             strings.Clone(metricsClientIP(c, m.resolveClientIP)),
	}
	if window, ok := gw.RetentionWindow(); ok {
		meta.RetentionWindow = window
		meta.RetentionPlan = gw.Entitlements.Tier
	}
	meta.SessionID = strings.Clone(EffectiveSessionID(c))
	meta.ClientTraceID = requestmeta.ClientTraceID(requestHeaderValues(c, requestmeta.HeaderTraceparent))
	meta.EndUser = detectEndUser(c)
	return meta
}

func (m *MetricsMiddleware) buildRequestContext(c *fiber.Ctx, gatewayID string) *infracontext.RequestContext {
	headers := make(map[string][]string)
	for key, value := range c.Request().Header.All() {
		name := string(key)
		headers[name] = append(headers[name], string(value))
	}

	query := url.Values{}
	for key, value := range c.Context().QueryArgs().All() {
		query.Add(string(key), string(value))
	}

	req := &infracontext.RequestContext{
		GatewayID: gatewayID,
		Headers:   headers,
		Method:    strings.Clone(c.Method()),
		Path:      strings.Clone(c.Path()),
		Query:     query,
		IP:        strings.Clone(metricsClientIP(c, m.resolveClientIP)),
	}
	req.Body = c.Body()
	stampRequestTarget(c, req)
	req.Body, req.BodyOmitted = telemetryBody(req.Body)
	return req
}

// telemetryBody copies a body for the event. A body the event would not carry
// anyway is left out, and reported as omitted, so it is not copied on the
// request path.
func telemetryBody(body []byte) ([]byte, bool) {
	if len(body) > appmetrics.MaxEventBodyBytes {
		return nil, true
	}
	return append([]byte(nil), body...), false
}

// markPlaygroundVerified flags req as a verified playground request. The signal
// is the AuthContext the playground identity resolver produced, never the raw
// header a client can send.
func markPlaygroundVerified(c *fiber.Ctx, req *infracontext.RequestContext) {
	authCtx, ok := appauth.AuthContextFromContext(c.UserContext())
	req.PlaygroundVerified = ok && authCtx.Method == appauth.MethodPlayground
}

func gatewayIDFromContext(c *fiber.Ctx) string {
	if id, ok := appconsumer.GatewayIDFromContext(c.UserContext()); ok {
		return id.String()
	}
	return ""
}

func gatewayFromContext(c *fiber.Ctx) *gatewaydomain.Gateway {
	gw, ok := appgateway.FromContext(c.UserContext())
	if !ok {
		return nil
	}
	return gw
}

func gatewayExporters(gw *gatewaydomain.Gateway) []telemetrydomain.ExporterConfig {
	if gw == nil || gw.Telemetry == nil {
		return nil
	}
	return gw.Telemetry.Exporters
}

func (m *MetricsMiddleware) buildResponseContext(c *fiber.Ctx, gatewayID string) *infracontext.ResponseContext {
	headers := make(map[string][]string)
	for key, value := range c.Response().Header.All() {
		name := string(key)
		headers[name] = append(headers[name], string(value))
	}

	return &infracontext.ResponseContext{
		GatewayID:  gatewayID,
		Headers:    headers,
		Body:       append([]byte(nil), c.Response().Body()...),
		StatusCode: c.Response().StatusCode(),
		Streaming:  false,
	}
}

func cloneStreamHeaders(headers map[string][]string) map[string][]string {
	owned := make(map[string][]string, len(headers))
	for name, values := range headers {
		key := strings.Clone(name)
		for _, value := range values {
			owned[key] = append(owned[key], strings.Clone(value))
		}
	}
	return owned
}

// requestHeaderValues copies every value of one request header, so a repeated
// header stays visible to callers that must reject it.
func requestHeaderValues(c *fiber.Ctx, name string) []string {
	raw := c.Request().Header.PeekAll(name)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, len(raw))
	for i, v := range raw {
		out[i] = string(v)
	}
	return out
}

func metricsClientIP(c *fiber.Ctx, resolve func(string, string) string) string {
	if resolve == nil {
		resolve = requestmeta.NewIPResolver("peer", nil)
	}
	return resolve(c.Context().RemoteAddr().String(), c.Get(fiber.HeaderXForwardedFor))
}
