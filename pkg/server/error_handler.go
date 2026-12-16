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
	"errors"
	"net/http"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/gofiber/fiber/v2"
)

// proxyErrorHandler answers the errors that reach fiber's error handler on the
// LLM proxy listener: requests fasthttp refuses before any middleware runs (a
// body over the size limit, headers too large, a read timeout, a malformed
// request) and errors a handler returns instead of writing. They get the JSON
// error body and the stable code the listener's other errors carry. The body
// of an oversized request matches the one the body decoder answers with, and
// names limit, the listener's body limit.
func proxyErrorHandler(limit int) fiber.ErrorHandler {
	return func(c *fiber.Ctx, err error) error {
		status := fiber.StatusInternalServerError
		message := http.StatusText(status)
		var fe *fiber.Error
		if errors.As(err, &fe) {
			status, message = fe.Code, fe.Message
		}
		legacy := legacyErrorName(status)
		if status == fiber.StatusRequestEntityTooLarge {
			message = tooLargeMessage(limit)
		}
		code := errcode.ForStatus(status)
		c.Set(errcode.Header, string(code))
		return c.Status(status).JSON(httpio.ErrorBody{Error: legacy, Message: message, Code: string(code)})
	}
}

// legacyErrorNames are the snake_case error names of the statuses that reach
// proxyErrorHandler, as the listener's other error bodies spell theirs.
var legacyErrorNames = map[int]string{
	fiber.StatusBadRequest:                  "bad_request",
	fiber.StatusNotFound:                    "not_found",
	fiber.StatusMethodNotAllowed:            "method_not_allowed",
	fiber.StatusRequestTimeout:              "request_timeout",
	fiber.StatusRequestEntityTooLarge:       errTooLargeName,
	fiber.StatusUnsupportedMediaType:        "unsupported_media_type",
	fiber.StatusRequestHeaderFieldsTooLarge: "request_header_fields_too_large",
	fiber.StatusInternalServerError:         "internal_error",
	fiber.StatusServiceUnavailable:          "service_unavailable",
}

// legacyErrorName is the snake_case error name of status: the table's, else
// one derived from the status text.
func legacyErrorName(status int) string {
	if name, ok := legacyErrorNames[status]; ok {
		return name
	}
	text := http.StatusText(status)
	if text == "" {
		return "error"
	}
	return strings.ReplaceAll(strings.ToLower(text), " ", "_")
}
