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

// Package server hosts the shared HTTP server lifecycle for admin and proxy.
package server

import (
	"log/slog"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/server/router"
	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"
)

// Server is the lifecycle contract for an HTTP listener.
type Server interface {
	Run() error
	Shutdown() error
}

type BaseServer struct {
	Name   string
	Addr   string
	Router *fiber.App
	logger *slog.Logger
	body   *proxyBody
}

func NewBaseServer(name, addr string, cfg config.ServerConfig, logger *slog.Logger) *BaseServer {
	proxy := name == ProxyServerName
	limit := bodyLimitFor(name, cfg)
	var errorHandler fiber.ErrorHandler
	var body *proxyBody
	if proxy {
		errorHandler = proxyErrorHandler(limit)
		body = newProxyBody(limit, cfg.ProxyBodyBudgetBytes(), logger)
	}
	r := fiber.New(fiber.Config{
		ErrorHandler:          errorHandler,
		DisableStartupMessage: true,
		ReduceMemoryUsage:     true,
		Network:               fiber.NetworkTCP,
		EnablePrintRoutes:     false,
		BodyLimit:             limit,
		ReadTimeout:           cfg.ReadTimeout,
		WriteTimeout:          cfg.WriteTimeout,
		IdleTimeout:           cfg.IdleTimeout,
		Concurrency:           16384,
		// Handlers need the whole body in memory. The proxy streams it only so
		// proxyBody can read a large one once the request is authenticated and
		// against the body budget: buffered up front, fasthttp would allocate a
		// body's declared Content-Length before reading a byte of it. The
		// multipart pre-parse is off there because it would read the body to
		// disk before any limit applies.
		StreamRequestBody:            proxy,
		DisablePreParseMultipartForm: proxy,
	})

	r.Server().MaxConnsPerIP = 1024
	r.Server().ReadBufferSize = 8192
	if name == "admin" {
		// Headroom over the 32 KiB user token so it still reaches the verifier.
		r.Server().ReadBufferSize = 40 * 1024
	}
	r.Server().WriteBufferSize = 8192
	r.Server().GetOnly = false
	r.Server().NoDefaultServerHeader = true
	r.Server().NoDefaultDate = true
	r.Server().NoDefaultContentType = true
	// Registered before any router so no handler on any plane, authenticated or
	// not, ever reads an encoded body.
	mcp := name == "mcp"
	if mcp {
		r.Server().HeaderReceived = func(h *fasthttp.RequestHeader) fasthttp.RequestConfig {
			return fasthttp.RequestConfig{MaxRequestBodySize: mcpRequestBodyLimit(h)}
		}
	}
	if proxy {
		r.Server().ExpectHandler = refuseOversizedExpect(limit)
		r.Use(body.admit())
	} else {
		r.Use(decodeRequestBody(limit, maxConcurrentDecodes, logger, mcp))
	}

	return &BaseServer{Name: name, Addr: addr, Router: r, logger: logger, body: body}
}

func (s *BaseServer) WithRouters(routers ...router.ServerRouter) *BaseServer {
	for _, rt := range routers {
		if err := rt.BuildRoutes(s.Router); err != nil {
			s.logger.Error("failed to build routes",
				slog.String("server", s.Name),
				slog.String("error", err.Error()),
			)
		}
	}
	return s
}
