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

package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	"github.com/NeuralTrust/TrustGate/pkg/common/secret"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// wrapUnreachable classifies a failed connect. Both the URL it prints and the
// underlying error's text are redacted: catalog servers such as Bright Data or
// Browserbase carry the user's API token as a query variable (?token={token}),
// and this error is logged by the composer and, before the handler learned to
// map it, was returned verbatim to the MCP client.
func wrapUnreachable(rawURL string, err error) error {
	return fmt.Errorf("%w: %s: %w", appmcp.ErrUnreachable, redactURL(rawURL), redactError(err, rawURL))
}

// redactURL returns a form of the URL that is safe to log or return: userinfo
// and the fragment are dropped and every query value is replaced by the
// redaction marker. Keys are kept so the shape of the request stays
// recognisable to an operator.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			return raw[:i]
		}
		return raw
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery == "" {
		return u.String()
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, url.QueryEscape(k)+"="+secret.Redacted)
	}
	if len(parts) == 0 {
		u.RawQuery = secret.Redacted
	} else {
		u.RawQuery = strings.Join(parts, "&")
	}
	return u.String()
}

// redactError rewrites an upstream error's text so a secret carried in the
// target URL cannot leak through it. net/http's *url.Error embeds the full
// request URL — query string included — in its message, so redacting only the
// URL we print ourselves is not enough. The chain is preserved (Unwrap) so
// errors.Is on ErrUpstreamUnauthorized and friends keeps working.
func redactError(err error, rawURL string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	clean := redactText(msg, rawURL)
	if clean == msg {
		return err
	}
	return &redactedError{msg: clean, cause: err}
}

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

// minRedactedValueLen keeps the literal-value pass from mangling error text over
// trivially short query values ("1", "true"); the URL pass still hides those
// wherever they appear inside a URL.
const minRedactedValueLen = 6

var urlInText = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `]+`)

// redactText masks, in free text, (1) every literal query value and password of
// rawURL, raw and percent-escaped, longest first, and (2) the query of any URL
// embedded in the text.
func redactText(text, rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		var values []string
		for _, vs := range u.Query() {
			for _, v := range vs {
				if len(v) >= minRedactedValueLen {
					values = append(values, v, url.QueryEscape(v))
				}
			}
		}
		if u.User != nil {
			if pw, ok := u.User.Password(); ok && pw != "" {
				values = append(values, pw)
			}
		}
		sort.SliceStable(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
		for _, v := range values {
			text = strings.ReplaceAll(text, v, secret.Redacted)
		}
	}
	return urlInText.ReplaceAllStringFunc(text, redactURL)
}

func mapRPCError(err error) error {
	if err == nil {
		return nil
	}
	if je, ok := errors.AsType[*jsonrpc.Error](err); ok {
		if appmcp.IsGatewaySignalCode(je.Code) {
			return &appmcp.RPCError{Code: appmcp.CodeUpstreamError, Message: je.Message, Data: upstreamData(je.Code, je.Data)}
		}
		return &appmcp.RPCError{Code: je.Code, Message: je.Message, Data: je.Data}
	}
	return err
}

// transportRejectedCode and transportRejectedMessage are how the MCP SDK
// reports a call its transport refused (its jsonrpc2.ErrRejected, which is
// internal): among others, one the server answered with 429 or 5xx.
const (
	transportRejectedCode    = -32005
	transportRejectedMessage = "rejected by transport"
)

// isTransportRejection reports whether the first JSON-RPC error in err is the
// SDK's own transport rejection rather than an error the upstream sent.
func isTransportRejection(err error) bool {
	je, ok := errors.AsType[*jsonrpc.Error](err)
	return ok && je.Code == transportRejectedCode && je.Message == transportRejectedMessage
}

// upstreamData keeps what the upstream sent, nested, next to the code it used,
// so a client reading the relayed error finds none of the fields it would read
// from the gateway's own answer under that code.
func upstreamData(code int64, data json.RawMessage) json.RawMessage {
	wrapped := map[string]any{"upstream_code": code}
	if len(data) > 0 {
		wrapped["upstream_data"] = data
	}
	out, err := json.Marshal(wrapped)
	if err != nil {
		return nil
	}
	return out
}

func mapItems[T any](method string, items any) ([]T, error) {
	raw, err := json.Marshal(items)
	if err != nil {
		return nil, fmt.Errorf("mcp client: %s: encode items: %w", method, err)
	}
	var out []T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("mcp client: %s: map items: %w", method, err)
	}
	return out, nil
}
