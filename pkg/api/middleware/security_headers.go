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

import "github.com/gofiber/fiber/v2"

const headerCrossOriginOpenerPolicy = "Cross-Origin-Opener-Policy"

type SecurityHeadersMiddleware struct{}

func NewSecurityHeadersMiddleware() *SecurityHeadersMiddleware {
	return &SecurityHeadersMiddleware{}
}

func (m *SecurityHeadersMiddleware) Middleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		err := c.Next()
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		// A handler that needs a different referrer policy sets its own and
		// keeps it: the connect pages use same-origin, which is what lets a
		// browser send the page's Origin on the form they submit.
		if len(c.Response().Header.Peek(fiber.HeaderReferrerPolicy)) == 0 {
			c.Set(fiber.HeaderReferrerPolicy, "no-referrer")
		}
		// The same holds for the opener policy: the OAuth authorization pages,
		// which Microsoft 365 Copilot opens in a popup, send unsafe-none so the
		// popup can still report back to the window that opened it.
		if len(c.Response().Header.Peek(headerCrossOriginOpenerPolicy)) == 0 {
			c.Set(headerCrossOriginOpenerPolicy, "same-origin")
		}
		c.Set("Cross-Origin-Resource-Policy", "same-site")
		if c.Protocol() == "https" {
			c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		return err
	}
}
