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
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
)

const (
	hs256LogWindow    = 5 * time.Minute
	hs256LogMaxKeys   = 1024
	hs256LogFieldSize = 128
)

// hs256Logger tells operators which callers still send shared-secret tokens.
// One line per caller per window, with a hard cap on tracked callers.
type hs256Logger struct {
	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

func newHS256Logger() *hs256Logger {
	return &hs256Logger{seen: make(map[string]time.Time), now: time.Now}
}

// allow reports whether key may log now, and records it when so.
func (l *hs256Logger) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if last, ok := l.seen[key]; ok {
		if now.Sub(last) < hs256LogWindow {
			return false
		}
		l.seen[key] = now
		return true
	}
	if len(l.seen) >= hs256LogMaxKeys {
		for k, t := range l.seen {
			if now.Sub(t) >= hs256LogWindow {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= hs256LogMaxKeys {
			return false
		}
	}
	l.seen[key] = now
	return true
}

// logHS256 records one HS256 token outcome. It never changes the decision and
// never logs the token itself: only a fixed set of claims, truncated.
func (m *AdminAuthMiddleware) logHS256(c *fiber.Ctx, tokenString string, fail *authFailure) {
	if m.logger == nil || m.hs256 == nil {
		return
	}
	claims := peekPayload(tokenString)
	result := "accepted"
	if fail != nil {
		result = "rejected"
	}
	iss, sub := claimString(claims, "iss"), claimString(claims, "sub")
	tenant := claimString(claims, "tenant_id")
	ua := truncateField(c.Get(fiber.HeaderUserAgent))
	if !m.hs256.allow(strings.Join([]string{result, iss, sub, tenant, ua}, "\x00")) {
		return
	}

	path := c.Path()
	if r := c.Route(); r != nil && r.Path != "" {
		path = r.Path
	}
	attrs := []slog.Attr{
		slog.String("result", result),
		slog.String("method", c.Method()),
		slog.String("path", truncateField(path)),
		slog.String("user_agent", ua),
	}
	if fail != nil {
		attrs = append(attrs, slog.String("reason", fail.message))
		if !fail.verified {
			attrs = append(attrs, slog.Bool("unverified", true))
		}
	}
	for _, f := range [...][2]string{
		{"iss", iss}, {"sub", sub}, {"user_id", claimString(claims, "user_id")},
		{"tenant", tenant}, {"aud", claimString(claims, "aud")}, {"purpose", claimString(claims, "purpose")},
	} {
		if f[1] != "" {
			attrs = append(attrs, slog.String(f[0], f[1]))
		}
	}
	m.logger.LogAttrs(c.UserContext(), slog.LevelInfo, "hs256 token", attrs...)
}

// peekPayload decodes the claims WITHOUT verifying the signature.
func peekPayload(raw string) map[string]any {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(b, &claims) != nil {
		return nil
	}
	return claims
}

func claimString(claims map[string]any, key string) string {
	switch v := claims[key].(type) {
	case string:
		return truncateField(v)
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return truncateField(strings.Join(out, ","))
	default:
		return ""
	}
}

func truncateField(s string) string {
	if len(s) <= hs256LogFieldSize {
		return s
	}
	s = s[:hs256LogFieldSize]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
