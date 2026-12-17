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
)

var decoders = map[string]func(io.Reader) (io.ReadCloser, error){
	"gzip":    func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) },
	"x-gzip":  func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) },
	"deflate": zlib.NewReader,
}

func mcpRequestBodyLimit(h *fasthttp.RequestHeader) int {
	if !h.IsPost() && !h.IsPut() {
		return defaultBodyLimit
	}
	uri := fasthttp.AcquireURI()
	defer fasthttp.ReleaseURI(uri)
	if err := uri.Parse(h.Host(), h.RequestURI()); err != nil {
		return defaultBodyLimit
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
	return defaultBodyLimit
}

// decodeRequestBody decodes a compressed request body before any handler reads
// it.
func decodeRequestBody(limit, concurrency int, logger *slog.Logger, mcp bool) fiber.Handler {
	slots := make(chan struct{}, concurrency)
	return func(c *fiber.Ctx) error {
		req := c.Request()
		coding, err := requestContentCoding(&req.Header)
		if err != nil {
			return rejectBody(c, logger, fiber.StatusUnsupportedMediaType, "unsupported_content_encoding", "", err.Error(), coding)
		}
		if coding == "" || len(req.Body()) == 0 {
			req.Header.Del(fiber.HeaderContentEncoding)
			return c.Next()
		}

		select {
		case slots <- struct{}{}:
		default:
			c.Set(fiber.HeaderRetryAfter, "1")
			return rejectBody(c, logger, fiber.StatusServiceUnavailable, "decoder_busy", "", "too many compressed requests in flight", coding)
		}
		requestLimit := limit
		if mcp {
			requestLimit = min(requestLimit, mcpRequestBodyLimit(&req.Header))
		}
		body, err := decodeBody(req.Body(), decoders[coding], requestLimit, requestLimit, nil, nil)
		<-slots
		switch {
		case errors.Is(err, errBodyTooLarge):
			return rejectBody(c, logger, fiber.StatusRequestEntityTooLarge, errTooLargeName, "", errTooLargeMessage, coding)
		case err != nil:
			return rejectBody(c, logger, fiber.StatusBadRequest, "invalid_compressed_body", "", "invalid compressed request body", coding)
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

// decodeBody decodes raw, refusing more than limit decoded bytes whatever the
// compression ratio. Its first free decoded bytes cost nothing; each block past
// them is charged through grow before it is decoded. release, when not nil,
// runs once a decoding past free has been read whole, after decodeBody has let
// go of raw, so the caller can drop it too before the decoding is copied.
func decodeBody(raw []byte, open func(io.Reader) (io.ReadCloser, error), limit, free int, grow func(int) error, release func()) ([]byte, error) {
	sizeHint := min(free+1, max(decodeChunk, 4*len(raw)))
	r, err := open(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	closeDecoder := func() {
		if r != nil {
			_ = r.Close()
			r = nil
		}
	}
	defer closeDecoder()
	head, over, err := readPast(r, make([]byte, 0, sizeHint), free)
	switch {
	case err != nil:
		return nil, err
	case !over:
		return head, nil
	case free >= limit:
		return nil, errBodyTooLarge
	}
	return readTail(r, head, limit, grow, func() {
		closeDecoder()
		if release != nil {
			release()
		}
	})
}

// maxLoggedCoding bounds the Content-Encoding a refusal logs, which the client
// chose.
const maxLoggedCoding = 64

// rejectBody answers a refused request body. A non-empty code is the stable
// code the body and the errcode.Header header carry.
func rejectBody(c *fiber.Ctx, logger *slog.Logger, status int, legacy string, code errcode.Code, message, coding string, attrs ...any) error {
	if logger != nil {
		logger.Warn("request body rejected", append([]any{
			slog.Int("status", status),
			slog.String("reason", legacy),
			slog.String("content_encoding", coding[:min(len(coding), maxLoggedCoding)]),
			slog.String("method", c.Method()),
			slog.String("path", c.Path()),
			slog.String("remote_ip", c.IP()),
		}, attrs...)...)
	}
	body := httpio.ErrorBody{Error: legacy, Message: message, Code: string(code)}
	if code != "" {
		c.Set(errcode.Header, body.Code)
	}
	return c.Status(status).JSON(body)
}
