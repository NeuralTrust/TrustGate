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

package proxy_test

import (
	"io"
	"net/http"
	"testing"

	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandle_GatewayErrorCarriesStableCode(t *testing.T) {
	tests := []struct {
		name string
		body string
		code errcode.Code
		want string
	}{
		{
			name: "flat TrustGuard block",
			body: `{"status":"block","message":"m","type":"trustguard_blocked","reason":"prompt_injection"}`,
			code: errcode.PromptInjection,
			want: `{"status":"block","message":"m","type":"trustguard_blocked","reason":"prompt_injection","code":"trustgate_prompt_injection"}`,
		},
		{
			name: "guardrail error object",
			body: `{"error":{"type":"content_flagged","message":"m"}}`,
			code: errcode.ToxicContent,
			// The error object stays exactly as the plugin wrote it: clients
			// read error.code and fall back to error.type.
			want: `{"error":{"type":"content_flagged","message":"m"},"code":"trustgate_toxic_content"}`,
		},
		{
			// A guardrail service's own top-level code is kept; the header,
			// which the docs make authoritative, still names the gateway's.
			name: "body with its own top-level code",
			body: `{"error":"rate limit exceeded","code":"service_specific","source":"trustguard"}`,
			code: errcode.GuardRateLimited,
			want: `{"error":"rate limit exceeded","code":"service_specific","source":"trustguard"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, fwd := newTestApp(t)
			// A plugin's header map may be shared between requests: the
			// handler must not write into it.
			shared := map[string][]string{"Content-Type": {"application/json"}}
			fwd.EXPECT().Forward(mock.Anything, mock.Anything).Return(&appproxy.ForwardResult{
				StatusCode: http.StatusForbidden,
				Headers:    shared,
				Body:       []byte(tt.body),
				ErrorCode:  tt.code,
			}, nil).Once()

			resp, err := app.Test(newProxyRequest())
			require.NoError(t, err)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			raw, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(raw))
			assert.Equal(t, string(tt.code), resp.Header.Get(errcode.Header))
			assert.NotContains(t, shared, errcode.Header)
		})
	}
}

// A body that is not a JSON object cannot carry the code, so the header is the
// only place it is.
func TestHandle_NonJSONGatewayErrorCarriesHeaderOnly(t *testing.T) {
	app, fwd := newTestApp(t)
	fwd.EXPECT().Forward(mock.Anything, mock.Anything).Return(&appproxy.ForwardResult{
		StatusCode: http.StatusForbidden,
		Headers:    map[string][]string{"Content-Type": {"text/plain"}},
		Body:       []byte("blocked"),
		ErrorCode:  errcode.PolicyBlocked,
	}, nil).Once()

	resp, err := app.Test(newProxyRequest())
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "blocked", string(raw))
	assert.Equal(t, string(errcode.PolicyBlocked), resp.Header.Get(errcode.Header))
}

func TestHandle_ProviderErrorCarriesNoCode(t *testing.T) {
	app, fwd := newTestApp(t)
	upstream := `{"error":{"message":"Request not allowed","type":"permission_error","code":"unsupported_country_region_territory"}}`
	fwd.EXPECT().Forward(mock.Anything, mock.Anything).Return(&appproxy.ForwardResult{
		StatusCode: http.StatusForbidden,
		Headers: map[string][]string{
			"Content-Type": {"application/json"},
			// An upstream that sends the header, another gateway in front of
			// the provider for one, does not make its error the gateway's.
			"x-neuraltrust-error-code": {"trustgate_policy_blocked"},
		},
		Body: []byte(upstream),
	}, nil).Once()

	resp, err := app.Test(newProxyRequest())
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.JSONEq(t, upstream, string(raw))
	assert.Empty(t, resp.Header.Get(errcode.Header))
}

func TestHandle_SuccessCarriesNoCode(t *testing.T) {
	app, fwd := newTestApp(t)
	fwd.EXPECT().Forward(mock.Anything, mock.Anything).Return(&appproxy.ForwardResult{
		StatusCode: http.StatusOK,
		Body:       []byte(`{"ok":true}`),
		// A code on a success is ignored.
		ErrorCode: errcode.PolicyBlocked,
	}, nil).Once()

	resp, err := app.Test(newProxyRequest())
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"ok":true}`, string(raw))
	assert.Empty(t, resp.Header.Get(errcode.Header))
}
