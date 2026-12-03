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

package server

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"log/slog"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"
)

// maxConcurrentDecodes bounds how many request bodies are decompressed at once,
// so the memory decoding can claim stays near maxConcurrentDecodes*limit.
const maxConcurrentDecodes = 32

const decodeChunk = 32 << 10

// ProxyServerName is the name the LLM proxy listener is built with. The
// listener's own errors carry a stable code (pkg/domain/errcode) only under
// this name, so the module that builds it must use this constant.
const ProxyServerName = "proxy"

// An oversized request body is refused with one body, whether fasthttp refuses
// it before any middleware or the decoder refuses what it decoded.
const (
	errTooLargeName    = "request_too_large"
	errTooLargeMessage = "request body too large"
)

var (
	errChainedEncoding     = errors.New("chained content encodings are not supported")
	errUnsupportedEncoding = errors.New("unsupported content encoding")
	errDecodedTooLarge     = errors.New("decoded body exceeds the limit")
)

var decoders = map[string]func(io.Reader) (io.ReadCloser, error){
	"gzip":    func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) },
	"x-gzip":  func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) },
	"deflate": zlib.NewReader,
}

func mcpRequestBodyLimit(h *fasthttp.RequestHeader) int {
	if !h.IsPost() && !h.IsPut() {
		return bodyLimit
	}
	uri := fasthttp.AcquireURI()
	defer fasthttp.ReleaseURI(uri)
	if err := uri.Parse(h.Host(), h.RequestURI()); err != nil {
		return bodyLimit
	}
	path := strings.TrimRight(string(uri.PathOriginal()), "/")
	if h.IsPost() && strings.EqualFold(path, appoauth.RegisterBasePath) {
		return appoauth.MaxRegistrationBodyBytes
	}
	if h.IsPut() {
		i := strings.LastIndexByte(path, '/')
		if i >= 0 && strings.EqualFold(path[:i], appoauth.RegisterBasePath) {
			return appoauth.MaxRegistrationBodyBytes
		}
	}
	return bodyLimit
}

// decodeRequestBody decodes a compressed request body before any handler reads
// it. withCodes marks the LLM proxy listener, whose own errors carry a stable
// code (pkg/domain/errcode).
func decodeRequestBody(limit, concurrency int, logger *slog.Logger, mcp, withCodes bool) fiber.Handler {
	slots := make(chan struct{}, concurrency)
	reject := func(c *fiber.Ctx, status int, legacy string, code errcode.Code, message, coding string) error {
		if !withCodes {
			code = ""
		}
		return rejectBody(c, logger, status, legacy, code, message, coding)
	}
	return func(c *fiber.Ctx) error {
		req := c.Request()
		coding, err := requestContentCoding(&req.Header)
		if err != nil {
			return reject(c, fiber.StatusUnsupportedMediaType, "unsupported_content_encoding", errcode.UnsupportedEncoding, err.Error(), coding)
		}
		if coding == "" || len(req.Body()) == 0 {
			req.Header.Del(fiber.HeaderContentEncoding)
			return c.Next()
		}

		select {
		case slots <- struct{}{}:
		default:
			c.Set(fiber.HeaderRetryAfter, "1")
			return reject(c, fiber.StatusServiceUnavailable, "decoder_busy", errcode.ServiceUnavailable, "too many compressed requests in flight", coding)
		}
		requestLimit := limit
		if mcp {
			requestLimit = min(requestLimit, mcpRequestBodyLimit(&req.Header))
		}
		body, err := decodeBody(req.Body(), decoders[coding], requestLimit)
		<-slots
		switch {
		case errors.Is(err, errDecodedTooLarge):
			return reject(c, fiber.StatusRequestEntityTooLarge, errTooLargeName, errcode.RequestTooLarge, errTooLargeMessage, coding)
		case err != nil:
			return reject(c, fiber.StatusBadRequest, "invalid_compressed_body", errcode.InvalidRequestBody, "invalid compressed request body", coding)
		}

		req.SetBodyRaw(body)
		req.Header.Del(fiber.HeaderContentEncoding)
		req.Header.SetContentLength(len(body))
		return c.Next()
	}
}

func requestContentCoding(h *fasthttp.RequestHeader) (string, error) {
	var codings []string
	for key, value := range h.All() {
		if !strings.EqualFold(string(key), fiber.HeaderContentEncoding) {
			continue
		}
		for part := range strings.SplitSeq(string(value), ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			if part != "" && part != "identity" {
				codings = append(codings, part)
			}
		}
	}
	switch {
	case len(codings) == 0:
		return "", nil
	case len(codings) > 1:
		return strings.Join(codings, ","), errChainedEncoding
	case decoders[codings[0]] == nil:
		return codings[0], errUnsupportedEncoding
	default:
		return codings[0], nil
	}
}

// decodeBody never holds more than limit+1 decoded bytes, whatever the
// compression ratio of the input.
func decodeBody(raw []byte, open func(io.Reader) (io.ReadCloser, error), limit int) ([]byte, error) {
	r, err := open(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()

	out := make([]byte, 0, min(limit+1, max(decodeChunk, 4*len(raw))))
	for {
		if len(out) == cap(out) {
			if cap(out) > limit {
				return nil, errDecodedTooLarge
			}
			grown := make([]byte, len(out), min(limit+1, 2*cap(out)))
			copy(grown, out)
			out = grown
		}
		n, err := r.Read(out[len(out):cap(out)])
		out = out[:len(out)+n]
		if errors.Is(err, io.EOF) {
			if len(out) > limit {
				return nil, errDecodedTooLarge
			}
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// rejectBody answers a refused request body. A non-empty code is the stable
// code the body and the errcode.Header header carry.
func rejectBody(c *fiber.Ctx, logger *slog.Logger, status int, legacy string, code errcode.Code, message, coding string) error {
	if logger != nil {
		logger.Warn("request body decoding rejected",
			slog.Int("status", status),
			slog.String("reason", legacy),
			slog.String("content_encoding", coding),
			slog.String("method", c.Method()),
			slog.String("path", c.Path()),
			slog.String("remote_ip", c.IP()),
		)
	}
	body := httpio.ErrorBody{Error: legacy, Message: message, Code: string(code)}
	if code != "" {
		c.Set(errcode.Header, body.Code)
	}
	return c.Status(status).JSON(body)
}
