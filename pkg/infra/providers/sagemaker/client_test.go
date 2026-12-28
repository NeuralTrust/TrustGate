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

package sagemaker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime"
	smithy "github.com/aws/smithy-go"
	"github.com/aws/smithy-go/eventstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const chatCompletion = `{"id":"cmpl-1","object":"chat.completion","model":"org/example-model","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`

type fakeRuntime struct {
	in       *sagemakerruntime.InvokeEndpointInput
	out      *sagemakerruntime.InvokeEndpointOutput
	err      error
	hits     int
	streamIn *sagemakerruntime.InvokeEndpointWithResponseStreamInput
	stream   eventStream
}

func (f *fakeRuntime) InvokeEndpointStream(
	_ context.Context,
	in *sagemakerruntime.InvokeEndpointWithResponseStreamInput,
) (eventStream, error) {
	f.hits++
	f.streamIn = in
	if f.err != nil {
		return nil, f.err
	}
	return f.stream, nil
}

func (f *fakeRuntime) InvokeEndpoint(
	_ context.Context,
	in *sagemakerruntime.InvokeEndpointInput,
	_ ...func(*sagemakerruntime.Options),
) (*sagemakerruntime.InvokeEndpointOutput, error) {
	f.hits++
	f.in = in
	return f.out, f.err
}

func newTestClient(rt runtimeAPI) *client {
	return &client{runtimeFor: func(context.Context, providers.Credentials) (runtimeAPI, error) { return rt, nil }}
}

func testConfig(options map[string]any) *providers.Config {
	return &providers.Config{
		Options: options,
		Credentials: providers.Credentials{AwsBedrock: &providers.AwsBedrock{
			Region:    "eu-west-1",
			AccessKey: "test-access-key",
			SecretKey: "test-secret-key",
		}},
	}
}

func TestCompletions_SendsTheBodyToTheEndpoint(t *testing.T) {
	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}}
	body := []byte(`{"model":"org/example-model","messages":[{"role":"user","content":"hi"}],"max_tokens":8}`)

	got, err := newTestClient(rt).Completions(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), body)
	require.NoError(t, err)
	assert.Equal(t, chatCompletion, string(got))

	require.NotNil(t, rt.in)
	assert.Equal(t, "example-chat-endpoint", aws.ToString(rt.in.EndpointName))
	assert.Equal(t, "application/json", aws.ToString(rt.in.ContentType))
	assert.Equal(t, "application/json", aws.ToString(rt.in.Accept))
	assert.Nil(t, rt.in.InferenceComponentName)
	assert.Nil(t, rt.in.TargetVariant)
	assert.Equal(t, string(body), string(rt.in.Body), "the body is forwarded byte for byte")
}

func TestCompletions_InferenceComponentAndTargetVariant(t *testing.T) {
	for _, tc := range []struct {
		name      string
		options   map[string]any
		component string
		variant   string
	}{
		{name: "component", options: map[string]any{"endpoint_name": "example-chat-endpoint", "inference_component": "example-component"}, component: "example-component"},
		{name: "variant", options: map[string]any{"endpoint_name": "example-chat-endpoint", "target_variant": "AllTraffic"}, variant: "AllTraffic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}}
			_, err := newTestClient(rt).Completions(context.Background(), testConfig(tc.options), []byte(`{"messages":[]}`))
			require.NoError(t, err)
			assert.Equal(t, tc.component, aws.ToString(rt.in.InferenceComponentName))
			assert.Equal(t, tc.variant, aws.ToString(rt.in.TargetVariant))
		})
	}
}

func TestCompletions_ServedModelNameReplacesTheModel(t *testing.T) {
	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "org/served-model"})

	_, err := newTestClient(rt).Completions(context.Background(), cfg, []byte(`{"model":"client-alias","messages":[],"temperature":0.2}`))
	require.NoError(t, err)
	assert.JSONEq(t, `{"model":"org/served-model","messages":[],"temperature":0.2}`, string(rt.in.Body))
}

func TestCompletions_ServedModelNameAddsAMissingModel(t *testing.T) {
	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "org/served-model"})

	_, err := newTestClient(rt).Completions(context.Background(), cfg, []byte(`{"messages":[]}`))
	require.NoError(t, err)
	assert.JSONEq(t, `{"model":"org/served-model","messages":[]}`, string(rt.in.Body))
}

func TestCompletions_MalformedBodyWithServedModelName(t *testing.T) {
	rt := &fakeRuntime{}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "org/served-model"})

	_, err := newTestClient(rt).Completions(context.Background(), cfg, []byte(`{"model":`))
	require.Error(t, err)
	assert.True(t, adapter.IsRequestDecodeError(err))
	assert.Zero(t, rt.hits)
}

func TestCompletions_UnsupportedPayloadFormat(t *testing.T) {
	for name, body := range map[string]string{
		"tgi generate":  `[{"generated_text":"hi"}]`,
		"null choices":  `{"choices":null}`,
		"not json":      `hello`,
		"choices value": `{"choices":"hi"}`,
		"choices items": `{"choices":[1,2]}`,
	} {
		t.Run(name, func(t *testing.T) {
			rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(body)}}
			_, err := newTestClient(rt).Completions(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"messages":[]}`))

			be, ok := registry.IsBackendError(err)
			require.True(t, ok, "got %v", err)
			assert.Equal(t, http.StatusBadGateway, be.StatusCode)
			assert.Contains(t, string(be.Body), "unsupported payload format")
			assert.Contains(t, string(be.Body), "unsupported_payload_format")
		})
	}
}

func TestCompletions_RejectsBadConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *providers.Config
		want string
	}{
		{name: "missing endpoint", cfg: testConfig(nil), want: "endpoint_name"},
		{name: "no aws credentials", cfg: &providers.Config{Options: map[string]any{"endpoint_name": "example-chat-endpoint"}}, want: "aws credentials are required"},
		{name: "malformed region", cfg: func() *providers.Config {
			cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"})
			cfg.Credentials.AwsBedrock.Region = "eu-west-1.attacker.example"
			return cfg
		}(), want: "not an AWS region"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &fakeRuntime{}
			_, err := newTestClient(rt).Completions(context.Background(), tc.cfg, []byte(`{"messages":[]}`))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Zero(t, rt.hits)
		})
	}
}

func TestCompletions_RelaysUpstreamErrors(t *testing.T) {
	upstream := `{"error":{"message":"max_tokens is too large","type":"invalid_request_error"}}`
	rt := &fakeRuntime{err: modelError(400, upstream)}
	_, err := newTestClient(rt).Completions(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"messages":[]}`))

	be, ok := registry.IsBackendError(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusBadRequest, be.StatusCode)
	assert.JSONEq(t, upstream, string(be.Body))
}

func isolateAWSEnv(t *testing.T) {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	for _, key := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SAGEMAKER", "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_SAGEMAKER_RUNTIME", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"} {
		t.Setenv(key, "")
	}
}

func TestClientKey_IdentifiesTheCredentialsWithoutTheirSecrets(t *testing.T) {
	base := providers.AwsBedrock{Region: "eu-west-1", AccessKey: "AKIAEXAMPLE", SecretKey: "secret-key-value", SessionToken: "session-token-value", RoleARN: "r"}
	key := func(mutate func(*providers.AwsBedrock)) string {
		a := base
		mutate(&a)
		return clientKey(providers.Credentials{AwsBedrock: &a})
	}
	same := key(func(*providers.AwsBedrock) {})
	assert.Equal(t, same, key(func(*providers.AwsBedrock) {}))
	for name, mutate := range map[string]func(*providers.AwsBedrock){
		"region":     func(a *providers.AwsBedrock) { a.Region = "eu-central-1" },
		"access key": func(a *providers.AwsBedrock) { a.AccessKey = "AKIAOTHER" },
		"role":       func(a *providers.AwsBedrock) { a.RoleARN = "r2" },
		"use role":   func(a *providers.AwsBedrock) { a.UseRole = true },
	} {
		assert.NotEqual(t, same, key(mutate), name)
	}
	// The secrets are checked against the pooled client instead, so they are
	// neither in the key nor digested into it.
	assert.Equal(t, same, key(func(a *providers.AwsBedrock) { a.SecretKey = "s2"; a.SessionToken = "t2" }))
	assert.NotContains(t, same, base.SecretKey)
	assert.NotContains(t, same, base.SessionToken)
}

func TestGetOrCreateClient_PoolsByCredentials(t *testing.T) {
	isolateAWSEnv(t)
	c := NewSageMakerClient().(*client)
	creds := testConfig(nil).Credentials

	first, err := c.getOrCreateClient(context.Background(), creds)
	require.NoError(t, err)
	again, err := c.getOrCreateClient(context.Background(), creds)
	require.NoError(t, err)
	assert.Same(t, first, again)

	rotated := testConfig(nil).Credentials
	rotated.AwsBedrock.SessionToken = "rotated"
	other, err := c.getOrCreateClient(context.Background(), rotated)
	require.NoError(t, err)
	assert.NotSame(t, first, other)
}

func TestGetOrCreateClient_RotatedSecretReplacesThePooledClient(t *testing.T) {
	isolateAWSEnv(t)
	c := NewSageMakerClient().(*client)
	creds := testConfig(nil).Credentials

	first, err := c.getOrCreateClient(context.Background(), creds)
	require.NoError(t, err)

	rotated := testConfig(nil).Credentials
	rotated.AwsBedrock.SecretKey = "rotated-secret"
	second, err := c.getOrCreateClient(context.Background(), rotated)
	require.NoError(t, err)
	assert.NotSame(t, first, second, "a client signs with the secret it was built from")

	again, err := c.getOrCreateClient(context.Background(), rotated)
	require.NoError(t, err)
	assert.Same(t, second, again)

	entries := 0
	c.clientPool.Range(func(any, any) bool { entries++; return true })
	assert.Equal(t, 1, entries, "the rotated client replaces the old one instead of growing the pool")
}

func TestGetOrCreateClient_ReferencedCredentialsReplaceTheRegistrysOlderClient(t *testing.T) {
	isolateAWSEnv(t)
	c := NewSageMakerClient().(*client)
	withRef := func(poolKey, secret string) providers.Credentials {
		creds := testConfig(nil).Credentials
		creds.AwsBedrock.SecretKey = secret
		creds.PoolKey = poolKey
		return creds
	}

	_, err := c.getOrCreateClient(context.Background(), withRef("ref:reg-a:v1", "s1"))
	require.NoError(t, err)
	_, err = c.getOrCreateClient(context.Background(), withRef("ref:reg-b:v1", "s1"))
	require.NoError(t, err)
	_, err = c.getOrCreateClient(context.Background(), withRef("ref:reg-a:v2", "s2"))
	require.NoError(t, err)

	var keys []string
	c.clientPool.Range(func(k, _ any) bool {
		keys = append(keys, k.(string))
		return true
	})
	assert.Len(t, keys, 2)
	for _, k := range keys {
		assert.NotContains(t, k, "ref:reg-a:v1:")
	}
}

func TestGetOrCreateClient_RejectsMissingCredentials(t *testing.T) {
	_, err := NewSageMakerClient().(*client).getOrCreateClient(context.Background(), providers.Credentials{})
	require.ErrorIs(t, err, errCredentialsRequired)
}

func TestGetOrCreateClient_RetriesOnlyRequestsNeverSent(t *testing.T) {
	isolateAWSEnv(t)
	cl, err := NewSageMakerClient().(*client).getOrCreateClient(context.Background(), testConfig(nil).Credentials)
	require.NoError(t, err)
	retryer := cl.Options().Retryer
	assert.Equal(t, 2, retryer.MaxAttempts())

	notSentErrs := map[string]error{
		"dial refused":            &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"temporary dns":           &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "server misbehaving", Name: "runtime.sagemaker.eu-west-1.amazonaws.com", IsTemporary: true}},
		"server closed idle conn": errors.New("Post \"https://runtime.sagemaker.eu-west-1.amazonaws.com\": http: server closed idle connection"),
	}
	for name, err := range notSentErrs {
		assert.True(t, retryer.IsErrorRetryable(fmt.Errorf("send: %w", err)), name)
	}
	sentErrs := map[string]error{
		"reset after send": &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
		"dns not found":    &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}},
		"dns timeout":      &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "i/o timeout", Name: "x", IsTemporary: true, IsTimeout: true}},
		"dial timeout":     &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"service 500":      awsResponseError(http.StatusInternalServerError, &smithy.GenericAPIError{Code: "InternalFailure"}),
		"throttled":        &smithy.GenericAPIError{Code: "ThrottlingException"},
		"container error":  modelError(500, "boom"),
		"response timeout": &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded},
	}
	for name, err := range sentErrs {
		assert.False(t, retryer.IsErrorRetryable(err), name)
	}
}

func TestServerClosedIdleMatchesNetHTTP(t *testing.T) {
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skip("go toolchain not available")
	}
	src, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "src", "net", "http", "transport.go"))
	if err != nil {
		t.Skip("Go sources not available")
	}
	assert.Contains(t, string(src), `errors.New("`+serverClosedIdle+`")`)
}

func TestAWSConfig_SharesOneTunedHTTPClient(t *testing.T) {
	isolateAWSEnv(t)
	first, err := awsConfig(context.Background(), testConfig(nil).Credentials)
	require.NoError(t, err)
	other := testConfig(nil).Credentials
	other.AwsBedrock.AccessKey = "another-access-key"
	second, err := awsConfig(context.Background(), other)
	require.NoError(t, err)

	require.Same(t, first.HTTPClient, second.HTTPClient, "registries share one connection pool")
	_, buildable := first.HTTPClient.(*awshttp.BuildableClient)
	assert.False(t, buildable, "a BuildableClient would be cloned per SDK client")

	var tr http.Transport
	tuneTransport(&tr)
	assert.Equal(t, maxIdleConns, tr.MaxIdleConnsPerHost)
	assert.Equal(t, idleConnTimeout, tr.IdleConnTimeout)
	assert.Equal(t, responseHeaderTimeout(providers.DefaultResponseHeaderTimeout), tr.ResponseHeaderTimeout)
}

// Outside the legacy defaults mode the SDK clones a BuildableClient's
// transport per client; the frozen client must reach every client as is.
func TestRuntimeClients_ShareTheTransportInEveryDefaultsMode(t *testing.T) {
	for _, mode := range []string{"", "legacy", "standard", "in-region", "cross-region"} {
		t.Run("mode="+mode, func(t *testing.T) {
			isolateAWSEnv(t)
			t.Setenv("AWS_DEFAULTS_MODE", mode)
			first, err := awsConfig(context.Background(), testConfig(nil).Credentials)
			require.NoError(t, err)
			other := testConfig(nil).Credentials
			other.AwsBedrock.AccessKey = "another-access-key"
			second, err := awsConfig(context.Background(), other)
			require.NoError(t, err)

			a := sagemakerruntime.NewFromConfig(first, retryUnsentOnce).Options().HTTPClient
			b := sagemakerruntime.NewFromConfig(second, retryUnsentOnce).Options().HTTPClient
			require.Same(t, runtimeHTTPClient(), a, "the SDK keeps the shared client")
			require.Same(t, a, b)
		})
	}
}

func TestResponseHeaderTimeout_OutlastsTheInvocationLimit(t *testing.T) {
	for configured, want := range map[time.Duration]time.Duration{
		30 * time.Second:  30 * time.Second,
		60 * time.Second:  65 * time.Second,
		62 * time.Second:  65 * time.Second,
		120 * time.Second: 120 * time.Second,
		300 * time.Second: 300 * time.Second,
	} {
		assert.Equal(t, want, responseHeaderTimeout(configured), configured)
	}
}

func TestIsChatCompletion(t *testing.T) {
	for body, want := range map[string]bool{
		chatCompletion:                       true,
		`{"id":"x","choices":[],"usage":{}}`: true,
		`{"id":{"nested":["choices"]},"choices":[{"index":0,"message":{}}]}`: true,
		`{"choi\u0063es":[]}`:          true,
		`{"choices":null}`:             false,
		`{"choices":{}}`:               false,
		`{"choices":[{}]}`:             false,
		`{"embedding":[0.1]}`:          false,
		`{"generated_text":"choices"}`: false,
		`[{"choices":[]}]`:             false,
		`not json`:                     false,
		``:                             false,
		`{"id":`:                       false,
		// The shape decides, not the label: some servers (older TGI
		// Messages API) label real chat answers "text_completion".
		`{"object":"text_completion","choices":[{"index":0,"message":{"role":"assistant","content":"hi"}}]}`: true,
		`{"object":"text_completion","choices":[{"text":"hi"}]}`:                                             false,
		`{"choices":[{"text":"hi"}]}`: false,
		`{"object":"chat.completion.chunk","choices":[{"delta":{"content":"hi"}}]}`: false,
	} {
		assert.Equal(t, want, isChatCompletion([]byte(body)), body)
	}
}

// Concurrent streams on one pooled client must not share the SDK's
// event-stream decoder state.
func TestRuntime_ConcurrentStreamsThroughTheSDK(t *testing.T) {
	isolateAWSEnv(t)
	var frames bytes.Buffer
	for _, part := range []string{"data: " + firstChunk + "\n\n", "data: " + lastChunk + "\n\n", "data: [DONE]\n\n"} {
		var headers eventstream.Headers
		headers.Set(":message-type", eventstream.StringValue("event"))
		headers.Set(":event-type", eventstream.StringValue("PayloadPart"))
		headers.Set(":content-type", eventstream.StringValue("application/octet-stream"))
		require.NoError(t, eventstream.NewEncoder().Encode(&frames, eventstream.Message{Headers: headers, Payload: []byte(part)}))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
		_, _ = w.Write(frames.Bytes())
	}))
	t.Cleanup(srv.Close)

	cfg, err := awsConfig(context.Background(), testConfig(nil).Credentials)
	require.NoError(t, err)
	sdk := sagemakerruntime.NewFromConfig(cfg, retryUnsentOnce, func(o *sagemakerruntime.Options) {
		o.BaseEndpoint = aws.String(srv.URL)
	})
	c := &client{runtimeFor: func(context.Context, providers.Credentials) (runtimeAPI, error) { return sdkRuntime{Client: sdk}, nil }}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			seq, err := c.CompletionsStream(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"messages":[],"stream":true}`))
			if !assert.NoError(t, err) {
				return
			}
			lines, err := collect(seq)
			assert.NoError(t, err)
			assert.Contains(t, lines, "data: [DONE]")
		})
	}
	wg.Wait()
}

// A burst wider than the SDK's default of 10 idle connections per host must
// find its connections still open on the next burst.
func TestRuntimeClient_KeepsConnectionsAcrossBursts(t *testing.T) {
	isolateAWSEnv(t)
	const width = 30
	var opened, arrived atomic.Int32
	full := make(chan struct{}, 2*width)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Answer only once the whole burst is in flight, so every burst needs
		// exactly width connections however its goroutines are scheduled.
		if arrived.Add(1)%width == 0 {
			for range width {
				full <- struct{}{}
			}
		}
		select {
		case <-full:
		case <-time.After(10 * time.Second):
			t.Error("the burst never had all its requests in flight")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, chatCompletion)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)

	cfg, err := awsConfig(context.Background(), testConfig(nil).Credentials)
	require.NoError(t, err)
	rt := sagemakerruntime.NewFromConfig(cfg, retryUnsentOnce, func(o *sagemakerruntime.Options) {
		o.BaseEndpoint = aws.String(srv.URL)
	})
	burst := func() {
		var wg sync.WaitGroup
		for range width {
			wg.Go(func() {
				_, err := rt.InvokeEndpoint(context.Background(), &sagemakerruntime.InvokeEndpointInput{
					EndpointName: aws.String("example-chat-endpoint"),
					Body:         []byte(`{"messages":[]}`),
				})
				assert.NoError(t, err)
			})
		}
		wg.Wait()
	}

	burst()
	require.Equal(t, int32(width), opened.Load(), "each request of the first burst opens its own connection")
	burst()
	assert.Equal(t, int32(width), opened.Load(), "the second burst reuses the first burst's connections")
}

func TestCompletions_AnswerNamesTheRequestedModel(t *testing.T) {
	answer := `{"id":"cmpl-1","object":"chat.completion","model":"lmi","choices":[{"index":0,"message":{"role":"assistant","content":"the \"model\":\"lmi\" text stays"},"finish_reason":"stop"}]}`
	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(answer)}}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "lmi"})

	got, err := newTestClient(rt).Completions(context.Background(), cfg, []byte(`{"model":"org/example-model","messages":[]}`))
	require.NoError(t, err)

	assert.JSONEq(t, `"lmi"`, string(mustField(t, rt.in.Body, "model")), "the endpoint still receives the served name")
	assert.JSONEq(t, `"org/example-model"`, string(mustField(t, got, "model")), "the caller sees the model it asked for")
	assert.Contains(t, string(got), `the \"model\":\"lmi\" text stays`, "content is never rewritten")
}

func TestCompletions_AnswerIsUntouchedWithoutAServedModel(t *testing.T) {
	answer := []byte(`{"object":"chat.completion","model":"container-model","choices":[]}`)
	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: answer}}
	got, err := newTestClient(rt).Completions(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"model":"org/example-model","messages":[]}`))
	require.NoError(t, err)
	assert.Same(t, &answer[0], &got[0], "relayed as received")
}

func TestModelRename(t *testing.T) {
	assert.Nil(t, renameFor([]byte(`{"model":"x"}`), ""), "no served model")
	assert.Nil(t, renameFor([]byte(`{"messages":[]}`), "lmi"), "no requested model")
	assert.Nil(t, renameFor([]byte(`{"model":"lmi"}`), "lmi"), "nothing was replaced")

	r := renameFor([]byte(`{"model":"org/model \"quoted\""}`), "lmi")
	require.NotNil(t, r)
	for in, want := range map[string]string{
		`{"model":"lmi","x":1}`:            `{"model":"org/model \"quoted\"","x":1}`,
		`{"model" : "lmi"}`:                `{"model" : "org/model \"quoted\""}`,
		`{"object":"model","model":"lmi"}`: `{"object":"model","model":"org/model \"quoted\""}`,
		`{"model":"lmi-2"}`:                `{"model":"lmi-2"}`,
		`{"model":"other"}`:                `{"model":"other"}`,
		`{"content":"\"model\":\"lmi\""}`:  `{"content":"\"model\":\"lmi\""}`,
	} {
		assert.Equal(t, want, string(r.apply([]byte(in))), in)
	}
}

func mustField(t *testing.T, body []byte, key string) json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &fields), "body: %s", body)
	return fields[key]
}
