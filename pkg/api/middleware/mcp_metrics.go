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
	"strings"
	"time"

	appmetrics "github.com/NeuralTrust/TrustGate/pkg/app/metrics"
	appusage "github.com/NeuralTrust/TrustGate/pkg/app/usage"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/gofiber/fiber/v2"
)

type MCPMetricsMiddleware struct {
	resolveClientIP     func(string, string) string
	worker              appmetrics.Worker
	usage               appusage.RequestRecorder
	telemetryEnabled    bool
	enableRequestTraces bool
	enablePluginTraces  bool
	kind                string
	mcpBaseDomain       string
}

func NewMCPMetricsMiddleware(worker appmetrics.Worker, usage appusage.RequestRecorder, cfg *config.Config) *MCPMetricsMiddleware {
	return &MCPMetricsMiddleware{
		resolveClientIP:     requestmeta.NewIPResolver(cfg.ClientIP.Mode, cfg.ClientIP.TrustedProxyCIDRs),
		worker:              worker,
		usage:               usage,
		telemetryEnabled:    cfg.Telemetry.Enabled,
		enableRequestTraces: cfg.Telemetry.EnableRequestTraces,
		enablePluginTraces:  cfg.Telemetry.EnablePluginTraces,
		kind:                events.KindMCP,
		mcpBaseDomain:       cfg.Server.MCPBaseDomain,
	}
}

func (m *MCPMetricsMiddleware) Middleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		if !m.telemetryEnabled && !usageEnabled(m.usage) {
			return c.Next()
		}

		gatewayID := gatewayIDFromContext(c)
		gw := gatewayFromContext(c)
		exporters := gatewayExporters(gw)

		traceID := newTraceID()
		c.Set(HeaderTraceID, traceID)
		requestTrace := trace.New(traceID, m.buildTraceMetadata(c, gatewayID, gw))
		startTime := requestTrace.StartedAt()
		requestTrace.SetGating(m.enableRequestTraces, m.enablePluginTraces)
		c.SetUserContext(trace.NewContext(c.UserContext(), requestTrace))

		returned := false
		var err error
		defer func() {
			if skip, _ := c.Locals(string(infracontext.MCPSkipMetricsKey)).(bool); skip {
				return
			}
			statusCode := finalStatus(c, returned, err)
			var (
				req  *infracontext.RequestContext
				resp *infracontext.ResponseContext
			)
			if m.telemetryEnabled {
				req = m.buildRequestContext(c, gatewayID)
				resp = m.buildResponseContext(c, gatewayID)
				// Only the agent plane admits playground tokens; on the MCP plane
				// no resolver produces a playground AuthContext, so this stays false.
				markPlaygroundVerified(c, req)
			}
			endTime := time.Now()
			requestTrace.OnComplete(func() {
				recordUsage(m.usage, requestTrace, statusCode, startTime)
				if m.telemetryEnabled {
					m.worker.Process(requestTrace, req, resp, startTime, endTime, exporters)
				}
			})
			requestTrace.Done()
		}()

		err = c.Next()
		returned = true
		return err
	}
}

func (m *MCPMetricsMiddleware) buildTraceMetadata(c *fiber.Ctx, gatewayID string, gw *gatewaydomain.Gateway) trace.Metadata {
	meta := trace.Metadata{
		GatewayID:      gatewayID,
		GatewayMCPHost: gw.MCPHost(m.mcpBaseDomain),
		Path:           strings.Clone(c.Path()),
		Method:         strings.Clone(c.Method()),
		IP:             strings.Clone(metricsClientIP(c, m.resolveClientIP)),
		Kind:           m.kind,
	}
	meta.ClientTraceID = requestmeta.ClientTraceID(requestHeaderValues(c, requestmeta.HeaderTraceparent))
	if m.kind == events.KindMCP {
		meta.MCPSessionID = requestmeta.MCPSessionID(requestHeaderValues(c, requestmeta.HeaderMCPSessionID))
	}
	if gw != nil {
		meta.TenantID = gw.TenantID()
	}
	if window, ok := gw.RetentionWindow(); ok {
		meta.RetentionWindow = window
		meta.RetentionPlan = gw.Entitlements.Tier
	}
	meta.EndUser = detectEndUser(c)
	return meta
}

func (m *MCPMetricsMiddleware) buildRequestContext(c *fiber.Ctx, gatewayID string) *infracontext.RequestContext {
	headers := make(map[string][]string)
	for key, value := range c.Request().Header.All() {
		name := string(key)
		headers[name] = append(headers[name], string(value))
	}

	return &infracontext.RequestContext{
		GatewayID: gatewayID,
		Headers:   headers,
		Method:    strings.Clone(c.Method()),
		Path:      strings.Clone(c.Path()),
		Body:      append([]byte(nil), c.Body()...),
		IP:        strings.Clone(metricsClientIP(c, m.resolveClientIP)),
	}
}

func (m *MCPMetricsMiddleware) buildResponseContext(c *fiber.Ctx, gatewayID string) *infracontext.ResponseContext {
	headers := make(map[string][]string)
	for key, value := range c.Response().Header.All() {
		name := string(key)
		headers[name] = append(headers[name], string(value))
	}

	out := &infracontext.ResponseContext{
		GatewayID:  gatewayID,
		Headers:    headers,
		StatusCode: c.Response().StatusCode(),
	}
	// Reading the body of a streamed response drains the stream before
	// fasthttp writes a byte of it to the client.
	if c.Response().IsBodyStream() {
		out.Streaming = true
		return out
	}
	out.Body = append([]byte(nil), c.Response().Body()...)
	return out
}
