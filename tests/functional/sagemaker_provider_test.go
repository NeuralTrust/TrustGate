//go:build functional

package functional_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sageMakerRuntimeEndpoint is where the gateway binary sends SageMaker Runtime
// calls (AWS_ENDPOINT_URL_SAGEMAKER_RUNTIME in buildCmdEnv).
const sageMakerRuntimeEndpoint = "http://127.0.0.1:14597"

const (
	sageMakerAccessKey    = "AKIAFUNCTIONALTEST"
	sageMakerEndpointName = "example-chat-endpoint"

	sageMakerChatAnswer = `{"id":"cmpl-sm","object":"chat.completion","model":"org/example-model",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"sagemaker ok"},"finish_reason":"stop"}],` +
		`"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}`
)

type sageMakerCall struct {
	Path   string
	Header http.Header
	Body   []byte
}

// sageMakerRuntimeStub plays SageMaker Runtime: InvokeEndpoint answers with a
// chat completion, and InvokeEndpointWithResponseStream with the SSE events of
// streamEvents, each sent as one PayloadPart frame.
type sageMakerRuntimeStub struct {
	server *http.Server
	mu     sync.Mutex
	calls  []sageMakerCall

	// streamFrames are the stream's PayloadPart frames, encoded on the test
	// goroutine: the handler goroutine must not fail the test.
	streamFrames [][]byte
	streamGap    time.Duration
}

func (s *sageMakerRuntimeStub) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *sageMakerRuntimeStub) last(t *testing.T) sageMakerCall {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NotEmpty(t, s.calls, "SageMaker saw no call")
	return s.calls[len(s.calls)-1]
}

func payloadPartFrame(t *testing.T, payload string) []byte {
	t.Helper()
	var headers eventstream.Headers
	headers.Set(":message-type", eventstream.StringValue("event"))
	headers.Set(":event-type", eventstream.StringValue("PayloadPart"))
	headers.Set(":content-type", eventstream.StringValue("application/octet-stream"))
	var buf bytes.Buffer
	require.NoError(t, eventstream.NewEncoder().Encode(&buf, eventstream.Message{Headers: headers, Payload: []byte(payload)}))
	return buf.Bytes()
}

func newSageMakerRuntimeStub(t *testing.T, streamEvents []string, gap time.Duration) *sageMakerRuntimeStub {
	t.Helper()
	s := &sageMakerRuntimeStub{streamGap: gap}
	for _, event := range streamEvents {
		s.streamFrames = append(s.streamFrames, payloadPartFrame(t, event))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.calls = append(s.calls, sageMakerCall{Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
		s.mu.Unlock()

		switch r.URL.Path {
		case "/endpoints/" + sageMakerEndpointName + "/invocations":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, sageMakerChatAnswer)
		case "/endpoints/" + sageMakerEndpointName + "/invocations-response-stream":
			w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for _, frame := range s.streamFrames {
				if _, err := w.Write(frame); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(s.streamGap)
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Amzn-Errortype", "ValidationError")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"Endpoint not found."}`)
		}
	})

	listener, err := net.Listen("tcp", strings.TrimPrefix(sageMakerRuntimeEndpoint, "http://"))
	require.NoError(t, err, "fake SageMaker endpoint must bind the fixed port")
	s.server = &http.Server{Handler: mux} //nolint:gosec // local test endpoint
	go func() { _ = s.server.Serve(listener) }()
	t.Cleanup(func() { _ = s.server.Close() })
	return s
}

func sageMakerRegistryPayload(name string) map[string]any {
	return map[string]any{
		"name":     name,
		"provider": "sagemaker",
		"weight":   1,
		"auth": map[string]any{
			"type": "aws",
			"aws": map[string]any{
				"region":            "us-east-1",
				"access_key_id":     sageMakerAccessKey,
				"secret_access_key": "functional-test-secret",
			},
		},
		"provider_options": map[string]any{"endpoint_name": sageMakerEndpointName},
	}
}

// setupSageMakerRoute wires a consumer over one SageMaker registry with the
// given policies attached, and returns its proxy credential and chat path.
func setupSageMakerRoute(t *testing.T, policies ...map[string]any) (apiKey, path string) {
	t.Helper()
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("sagemaker-gw")})
	registryID := CreateRegistry(t, gatewayID, sageMakerRegistryPayload(uniqueName("sagemaker")))
	consumerID := CreateConsumerWithRegistries(t, gatewayID, uniqueName("cons"), registryID)
	for _, entry := range policies {
		payload := map[string]any{"name": uniqueName("pol")}
		for k, v := range entry {
			payload[k] = v
		}
		AttachPolicy(t, gatewayID, consumerID, CreatePolicy(t, gatewayID, payload))
	}
	return createAndAttachAPIKey(t, gatewayID, consumerID), chatCompletionsPath(t, consumerID)
}

func sageMakerStreamEvents() []string {
	return []string{
		`data: {"id":"cmpl-sm","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"sagemaker "},"finish_reason":null}]}` + "\n\n",
		`data: {"id":"cmpl-sm","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"stream"},"finish_reason":null}]}` + "\n\n",
		`data: {"id":"cmpl-sm","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n",
		`data: {"id":"cmpl-sm","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}` + "\n\n",
		"data: [DONE]\n\n",
	}
}

func TestSageMaker_ChatCompletion(t *testing.T) {
	defer Track(t, "SageMakerProvider")()
	stub := newSageMakerRuntimeStub(t, sageMakerStreamEvents(), 0)
	apiKey, path := setupSageMakerRoute(t)

	status, _, raw := proxyRequest(t, http.MethodPost, apiKey, path, nil, mustJSON(t, chatRequest(false)))

	require.Equal(t, http.StatusOK, status, "body: %s", raw)
	var answer struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	require.NoError(t, json.Unmarshal(raw, &answer), "body: %s", raw)
	require.Len(t, answer.Choices, 1)
	assert.Equal(t, "sagemaker ok", answer.Choices[0].Message.Content)

	got := stub.last(t)
	assert.Equal(t, "/endpoints/"+sageMakerEndpointName+"/invocations", got.Path)
	auth := got.Header.Get("Authorization")
	assert.Contains(t, auth, "Credential="+sageMakerAccessKey+"/", "the call is signed with the registry's credentials")
	assert.Contains(t, auth, "/us-east-1/sagemaker/aws4_request")
	assert.Empty(t, got.Header.Get(proxyAPIKeyHeader), "the gateway credential must never reach AWS")
	var sent map[string]any
	require.NoError(t, json.Unmarshal(got.Body, &sent), "body: %s", got.Body)
	assert.Contains(t, sent, "messages", "the endpoint receives an OpenAI chat body")
}

func TestSageMaker_StreamedChatCompletion(t *testing.T) {
	defer Track(t, "SageMakerProvider")()
	stub := newSageMakerRuntimeStub(t, sageMakerStreamEvents(), 0)
	apiKey, path := setupSageMakerRoute(t)

	status, header, raw := proxyRequest(t, http.MethodPost, apiKey, path, nil, mustJSON(t, chatRequest(true)))

	require.Equal(t, http.StatusOK, status, "body: %s", raw)
	assert.Equal(t, "text/event-stream", header.Get("Content-Type"))
	body := string(raw)
	assert.Contains(t, body, `"content":"sagemaker "`)
	assert.Contains(t, body, `"content":"stream"`)
	assert.True(t, strings.HasSuffix(body, "data: [DONE]\n\n"), "body: %s", body)
	assert.Equal(t, "/endpoints/"+sageMakerEndpointName+"/invocations-response-stream", stub.last(t).Path)
}

// The token rate limiter charges the usage the gateway read from the answer,
// so a limit below one answer's tokens closes the window after one request.
func TestSageMaker_UsageIsCharged(t *testing.T) {
	defer Track(t, "SageMakerProvider")()
	newSageMakerRuntimeStub(t, sageMakerStreamEvents(), 0)
	limiter := policyPlugin("token_rate_limiter", map[string]any{"window": map[string]any{"unit": "minute", "max": 5}})

	for _, stream := range []bool{false, true} {
		apiKey, path := setupSageMakerRoute(t, limiter)
		body := mustJSON(t, chatRequest(stream))

		status, _, raw := proxyRequest(t, http.MethodPost, apiKey, path, nil, body)
		require.Equal(t, http.StatusOK, status, "stream=%v body: %s", stream, raw)
		require.Eventually(t, func() bool {
			s, _, _ := proxyRequest(t, http.MethodPost, apiKey, path, nil, body)
			return s == http.StatusTooManyRequests
		}, 5*time.Second, 100*time.Millisecond, "stream=%v: the answer's 8 tokens must exhaust a 5-token window", stream)
	}
}

func TestSageMaker_TrustGuardBlocksTheStream(t *testing.T) {
	defer Track(t, "SageMakerProvider")()
	require.NotNil(t, TrustGuardFunctionalStub, "TrustGuard stub must be started in TestMain")
	tg := TrustGuardFunctionalStub
	stub := newSageMakerRuntimeStub(t, trustGuardStreamEvents(), trustGuardStreamGap)
	apiKey, path := setupSageMakerRoute(t, policyPlugin("trustguard", trustGuardStreamPolicySettings()))

	t.Run("a cleared stream reaches the client", func(t *testing.T) {
		tg.Reset()
		tg.SetGuardDelay(trustGuardStreamGuardDelay)

		status, _, raw := proxyRequest(t, http.MethodPost, apiKey, path, nil, mustJSON(t, trustGuardStreamRequest()))
		require.Equal(t, http.StatusOK, status, "body: %s", raw)
		for _, marker := range trustGuardStreamMarkers {
			assert.Contains(t, string(raw), marker)
		}
		assert.NotZero(t, tg.InStreamHits(), "the stream must reach the guard")
	})

	t.Run("a blocked head is cut carrying none of the answer", func(t *testing.T) {
		tg.Reset()
		tg.SetGuardDelay(trustGuardStreamGuardDelay)
		tg.BlockOnCall(1)
		before := stub.callCount()

		status, header, raw := proxyRequest(t, http.MethodPost, apiKey, path, nil, mustJSON(t, trustGuardStreamRequest()))
		body := string(raw)

		require.Equal(t, http.StatusOK, status, "body: %s", body)
		assert.Equal(t, "output", header.Get("X-NeuralTrust-Block-Direction"))
		assert.Contains(t, body, `"finish_reason":"content_filter"`)
		assert.Contains(t, body, `"type":"content_filter"`)
		for _, marker := range trustGuardStreamMarkers {
			assert.NotContains(t, body, marker, "text the guard blocked reached the client")
		}
		assert.Equal(t, 1, tg.InStreamHits())
		assert.Equal(t, before+1, stub.callCount())
	})
}
