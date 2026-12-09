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
	"context"
	"io"
	"iter"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	firstChunk = `{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}`
	lastChunk  = `{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	usageChunk = `{"id":"c1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`
)

type fakeStream struct {
	events    chan types.ResponseStream
	err       error
	closeOnce sync.Once
	closed    chan struct{}
}

func newFakeStream(err error, parts ...string) *fakeStream {
	s := &fakeStream{events: make(chan types.ResponseStream, len(parts)), err: err, closed: make(chan struct{})}
	for _, p := range parts {
		s.events <- &types.ResponseStreamMemberPayloadPart{Value: types.PayloadPart{Bytes: []byte(p)}}
	}
	close(s.events)
	return s
}

func newOpenFakeStream(parts ...string) *fakeStream {
	s := &fakeStream{events: make(chan types.ResponseStream, len(parts)), closed: make(chan struct{})}
	for _, p := range parts {
		s.events <- &types.ResponseStreamMemberPayloadPart{Value: types.PayloadPart{Bytes: []byte(p)}}
	}
	return s
}

func (s *fakeStream) Events() <-chan types.ResponseStream { return s.events }
func (s *fakeStream) Err() error                          { return s.err }
func (s *fakeStream) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func (s *fakeStream) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func streamOf(t *testing.T, stream *fakeStream, options map[string]any) iter.Seq2[[]byte, error] {
	t.Helper()
	if options == nil {
		options = map[string]any{"endpoint_name": "example-chat-endpoint"}
	}
	rt := &fakeRuntime{stream: stream}
	seq, err := newTestClient(rt).CompletionsStream(context.Background(), testConfig(options), []byte(`{"messages":[],"stream":true}`))
	require.NoError(t, err)
	return seq
}

func collect(seq iter.Seq2[[]byte, error]) ([]string, error) {
	var lines []string
	for line, err := range seq {
		if err != nil {
			return lines, err
		}
		lines = append(lines, string(line))
	}
	return lines, nil
}

func TestStream_ReassemblesPartsSplitInsideALine(t *testing.T) {
	stream := newFakeStream(nil,
		"data: "+firstChunk[:20],
		firstChunk[20:]+"\n\ndata: "+lastChunk+"\n",
		"\ndata: "+usageChunk+"\n\ndata: [DO",
		"NE]\n\n",
	)

	lines, err := collect(streamOf(t, stream, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"data: " + firstChunk, "",
		"data: " + lastChunk, "",
		"data: " + usageChunk, "",
		"data: [DONE]", "",
	}, lines)
	assert.True(t, stream.isClosed())
}

func TestStream_JSONLinesGetTheDataPrefixAndAFinalDone(t *testing.T) {
	stream := newFakeStream(nil, firstChunk+"\n"+lastChunk+"\n"+usageChunk+"\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"data: " + firstChunk, "",
		"data: " + lastChunk, "",
		"data: " + usageChunk, "",
		"data: [DONE]", "",
	}, lines)
}

func TestStream_DropsLinesThatCarryNoPayload(t *testing.T) {
	stream := newFakeStream(nil, ": keep-alive\nevent: message\nid: 1\nretry: 10\ndata: "+lastChunk+"\n\ndata: [DONE]\n\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"data: " + lastChunk, "", "data: [DONE]", ""}, lines)
}

func TestStream_EndWithoutFinishIsAnError(t *testing.T) {
	stream := newFakeStream(nil, "data: "+firstChunk+"\n\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.ErrorIs(t, err, errStreamUnterminated)
	assert.Equal(t, []string{"data: " + firstChunk, ""}, lines, "the answer so far is relayed, then the failure")
}

func TestStream_InBandErrorSettlesTheStream(t *testing.T) {
	errChunk := `{"error":{"message":"context length exceeded","type":"invalid_request_error"}}`
	stream := newFakeStream(nil, "data: "+errChunk+"\n\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"data: " + errChunk, ""}, lines)
}

func TestStream_UnsupportedPayload(t *testing.T) {
	for name, part := range map[string]string{
		"tgi generate stream": `data:{"token":{"id":1,"text":"hi","special":false},"generated_text":null}` + "\n\n",
		"not json":            "data: hello\n\n",
		// A container that ignores stream: true answers with one whole
		// completion; OpenAI SDKs would read no delta and show nothing.
		"whole chat completion":              chatCompletion + "\n",
		"whole completion without an object": `{"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]}` + "\n",
		"text completion chunk":              `data: {"object":"text_completion","choices":[{"index":0,"text":"hi","finish_reason":null}]}` + "\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := collect(streamOf(t, newFakeStream(nil, part), nil))
			require.ErrorIs(t, err, errUnsupportedStreamPayload)
		})
	}
}

func TestStream_MidStreamFailureIsReportedWithoutTheAccount(t *testing.T) {
	failure := &types.ModelStreamError{
		ErrorCode_: aws.String("ModelStreamError"),
		Message:    aws.String("container of account 000000000000 stopped"),
	}
	stream := newFakeStream(failure, "data: "+firstChunk+"\n\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ModelStreamError")
	assert.Contains(t, err.Error(), "[account]")
	assert.NotContains(t, err.Error(), "000000000000")
	assert.Equal(t, []string{"data: " + firstChunk, ""}, lines)
}

func TestStream_StoppingEarlyClosesTheEventStream(t *testing.T) {
	stream := newOpenFakeStream("data: " + firstChunk + "\n\n")

	for line, err := range streamOf(t, stream, nil) {
		require.NoError(t, err)
		require.NotEmpty(t, line)
		break
	}
	assert.True(t, stream.isClosed())
}

func TestStream_CancelEndsAStalledStream(t *testing.T) {
	stream := newOpenFakeStream()
	ctx, cancel := context.WithCancel(context.Background())
	rt := &fakeRuntime{stream: stream}
	seq, err := newTestClient(rt).CompletionsStream(ctx, testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"messages":[]}`))
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		_, err := collect(seq)
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled stream must end")
	}
	assert.True(t, stream.isClosed())
}

func TestCompletionsStream_RequestAndPreStreamErrors(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		rt := &fakeRuntime{stream: newFakeStream(nil, "data: [DONE]\n\n")}
		cfg := testConfig(map[string]any{
			"endpoint_name":       "example-chat-endpoint",
			"inference_component": "example-component",
			"served_model_name":   "org/served-model",
		})
		seq, err := newTestClient(rt).CompletionsStream(context.Background(), cfg, []byte(`{"model":"alias","messages":[],"stream":true}`))
		require.NoError(t, err)
		_, _ = collect(seq)
		assert.Equal(t, "example-chat-endpoint", aws.ToString(rt.streamIn.EndpointName))
		assert.Equal(t, "example-component", aws.ToString(rt.streamIn.InferenceComponentName))
		assert.Equal(t, "application/json", aws.ToString(rt.streamIn.ContentType))
		assert.Equal(t, "text/event-stream", aws.ToString(rt.streamIn.Accept))
		assert.JSONEq(t, `{"model":"org/served-model","messages":[],"stream":true}`, string(rt.streamIn.Body))
	})

	t.Run("container rejects the request before streaming", func(t *testing.T) {
		rt := &fakeRuntime{err: modelError(400, `{"error":{"message":"bad request"}}`)}
		_, err := newTestClient(rt).CompletionsStream(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"messages":[]}`))
		be, ok := registry.IsBackendError(err)
		require.True(t, ok)
		assert.Equal(t, http.StatusBadRequest, be.StatusCode)
	})

	t.Run("bad configuration never calls the endpoint", func(t *testing.T) {
		rt := &fakeRuntime{}
		_, err := newTestClient(rt).CompletionsStream(context.Background(), testConfig(nil), []byte(`{"messages":[]}`))
		require.Error(t, err)
		assert.Zero(t, rt.hits)
	})
}

func TestStream_EveryChoiceMustFinish(t *testing.T) {
	choice0 := `{"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":null},{"index":1,"delta":{"content":"b"},"finish_reason":null}]}`
	done0 := `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	done1 := `{"choices":[{"index":1,"delta":{},"finish_reason":"length"}]}`

	t.Run("one of two choices finished", func(t *testing.T) {
		_, err := collect(streamOf(t, newFakeStream(nil, choice0+"\n"+done0+"\n"), nil))
		require.ErrorIs(t, err, errStreamUnterminated)
	})
	t.Run("both choices finished", func(t *testing.T) {
		lines, err := collect(streamOf(t, newFakeStream(nil, choice0+"\n"+done0+"\n"+done1+"\n"), nil))
		require.NoError(t, err)
		assert.Equal(t, []string{"data: [DONE]", ""}, lines[len(lines)-2:])
	})
}

func TestStream_ChoicesMustBeObjects(t *testing.T) {
	_, err := collect(streamOf(t, newFakeStream(nil, `data: {"choices":["hi"]}`+"\n\n"), nil))
	require.ErrorIs(t, err, errUnsupportedStreamPayload)
}

func TestStream_LegacyVLLMErrorIsRelayedAsAnOpenAIError(t *testing.T) {
	legacy := `{"object":"error","message":"maximum context length exceeded","type":"BadRequestError","code":400}`
	for name, parts := range map[string][]string{
		"first chunk": {"data: " + legacy + "\n\n"},
		"mid stream":  {"data: " + firstChunk + "\n\n", "data: " + legacy + "\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			lines, err := collect(streamOf(t, newFakeStream(nil, parts...), nil))
			require.NoError(t, err, "the upstream error settles the stream")
			last := lines[len(lines)-2]
			require.True(t, strings.HasPrefix(last, "data: "))
			e := decodeOpenAIError(t, []byte(strings.TrimPrefix(last, "data: ")))
			assert.Equal(t, "maximum context length exceeded", e.Error.Message)
			assert.Equal(t, "invalid_request_error", e.Error.Type)
		})
	}
}

func TestStream_CancelClosesAStreamNobodyReads(t *testing.T) {
	stream := newOpenFakeStream("data: " + firstChunk + "\n\n")
	ctx, cancel := context.WithCancel(context.Background())
	rt := &fakeRuntime{stream: stream}
	_, err := newTestClient(rt).CompletionsStream(ctx, testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), []byte(`{"messages":[]}`))
	require.NoError(t, err)

	cancel()
	assert.Eventually(t, stream.isClosed, 5*time.Second, 10*time.Millisecond)
}

func TestStream_DataLinesAreRelayedWithoutACopy(t *testing.T) {
	line := []byte("data: " + firstChunk)
	out := dataLine(line, line[len("data: "):])
	assert.Same(t, &line[0], &out[0])
	assert.Equal(t, "data: "+firstChunk, string(dataLine([]byte(firstChunk), []byte(firstChunk))))
	assert.Equal(t, "data: "+firstChunk, string(dataLine([]byte("data:"+firstChunk), []byte(firstChunk))))
}

func TestStream_AlreadyCancelledContextClosesSafely(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 200 {
		stream := newOpenFakeStream()
		body := payloadBody(ctx, stream)
		assert.Eventually(t, stream.isClosed, 5*time.Second, time.Millisecond)
		require.NoError(t, body.Close())
	}
}

func TestStream_ErrorChunksWithLooselyTypedFields(t *testing.T) {
	cases := map[string]struct {
		chunk   string
		status  string
		message string
	}{
		"quoted numeric code":    {`{"object":"error","message":"too long","code":"400"}`, "invalid_request_error", "too long"},
		"non numeric code":       {`{"object":"error","message":"boom","code":"bad_request"}`, "server_error", "boom"},
		"object message":         {`{"object":"error","message":{"detail":"x"},"code":400}`, "invalid_request_error", `{"detail":"x"}`},
		"openai error, odd code": {`{"error":{"message":"overloaded"},"code":"server_error"}`, "", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			lines, err := collect(streamOf(t, newFakeStream(nil, "data: "+tc.chunk+"\n\n"), nil))
			require.NoError(t, err, "the upstream error settles the stream")
			last := strings.TrimPrefix(lines[len(lines)-2], "data: ")
			if tc.status == "" {
				assert.JSONEq(t, tc.chunk, last)
				return
			}
			e := decodeOpenAIError(t, []byte(last))
			assert.Equal(t, tc.message, e.Error.Message)
			assert.Equal(t, tc.status, e.Error.Type)
		})
	}
}

func TestPayloadBody_BlockedReadEndsOnCloseOrCancel(t *testing.T) {
	read := func(body io.Reader) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := body.Read(make([]byte, 8))
			done <- err
		}()
		return done
	}

	t.Run("close", func(t *testing.T) {
		stream := newOpenFakeStream()
		body := payloadBody(context.Background(), stream)
		done := read(body)
		require.NoError(t, body.Close())
		select {
		case err := <-done:
			assert.ErrorIs(t, err, io.ErrClosedPipe)
		case <-time.After(5 * time.Second):
			t.Fatal("a read blocked on an idle stream survived Close")
		}
		assert.True(t, stream.isClosed())
	})

	t.Run("cancel", func(t *testing.T) {
		stream := newOpenFakeStream()
		ctx, cancel := context.WithCancel(context.Background())
		body := payloadBody(ctx, stream)
		done := read(body)
		cancel()
		select {
		case err := <-done:
			assert.ErrorIs(t, err, context.Canceled)
		case <-time.After(5 * time.Second):
			t.Fatal("a read blocked on an idle stream survived the end of the context")
		}
		assert.Eventually(t, stream.isClosed, 5*time.Second, time.Millisecond)
	})
}

func TestPayloadBody_PartLargerThanTheReadBuffer(t *testing.T) {
	part := strings.Repeat("x", 100)
	body := payloadBody(context.Background(), newFakeStream(nil, part, "", "tail"))
	got, err := io.ReadAll(iotest.OneByteReader(body))
	require.NoError(t, err)
	assert.Equal(t, part+"tail", string(got), "empty parts are skipped and no byte is lost")
}

func TestStream_EmptyErrorFieldsAreNotErrors(t *testing.T) {
	for _, empty := range []string{`""`, `{}`, `false`, `0`} {
		chunk := `{"id":"c1","object":"chat.completion.chunk","error":` + empty + `,"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}`
		lines, err := collect(streamOf(t, newFakeStream(nil, "data: "+chunk+"\n\n"), nil))
		require.ErrorIs(t, err, errStreamUnterminated, "error=%s: a chunk with an empty error is an ordinary chunk, so a cut stream is still caught", empty)
		assert.Equal(t, []string{"data: " + chunk, ""}, lines)
	}
}

func TestStream_ChunksNameTheRequestedModel(t *testing.T) {
	chunk := `{"id":"c1","object":"chat.completion.chunk","model":"lmi","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}`
	last := `{"id":"c1","object":"chat.completion.chunk","model":"lmi","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	rt := &fakeRuntime{stream: newFakeStream(nil, chunk+"\n"+last+"\n")}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "lmi"})
	seq, err := newTestClient(rt).CompletionsStream(context.Background(), cfg, []byte(`{"model":"org/example-model","stream":true,"messages":[]}`))
	require.NoError(t, err)

	lines, err := collect(seq)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"data: " + strings.Replace(chunk, `"model":"lmi"`, `"model":"org/example-model"`, 1), "",
		"data: " + strings.Replace(last, `"model":"lmi"`, `"model":"org/example-model"`, 1), "",
		"data: [DONE]", "",
	}, lines)
}

func TestStream_ChunksWithoutAnObjectAreAccepted(t *testing.T) {
	first := `{"choices":[{"index":0,"delta":{"role":"assistant","content":"hi"},"finish_reason":null}]}`
	last := `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	stream := newFakeStream(nil, "data: "+first+"\n\ndata: "+last+"\n\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.NoError(t, err)
	assert.Contains(t, lines, "data: "+first)
}

// Some servers (older TGI Messages API) label real chat chunks "text_completion";
// the shape, a delta in every choice, decides.
func TestStream_ChatChunksLabelledTextCompletionAreAccepted(t *testing.T) {
	first := `{"object":"text_completion","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"},"finish_reason":null}]}`
	last := `{"object":"text_completion","choices":[{"index":0,"delta":{},"finish_reason":"eos_token"}]}`
	stream := newFakeStream(nil, "data:"+first+"\n\ndata:"+last+"\n\n")

	lines, err := collect(streamOf(t, stream, nil))
	require.NoError(t, err)
	assert.Contains(t, lines, "data: "+first)
}
