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

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net"
	"testing"

	"github.com/aws/smithy-go"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

const (
	anthropicStart = `data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude","content":[],"usage":{"input_tokens":1,"output_tokens":0}}}`
	anthropicBlock = `data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`
	anthropicText  = `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`
	anthropicStop  = `data: {"type":"content_block_stop","index":0}`
	anthropicDelta = `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}`
	anthropicEnd   = `data: {"type":"message_stop"}`
	openAIChunk    = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}`
	openAIFinish   = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	openAIDone     = `data: [DONE]`
)

func anthropicError(kind string) string {
	return `data: {"type":"error","error":{"type":"` + kind + `","message":"m"}}`
}

func upstreamLines(items ...any) iter.Seq2[[]byte, error] {
	var withBlanks []any
	for _, item := range items {
		withBlanks = append(withBlanks, item)
		if _, ok := item.(string); ok {
			withBlanks = append(withBlanks, "")
		}
	}
	return streamOf(withBlanks...)
}

// judgeThroughAdapter runs upstream lines through adaptStream and judgeStream
// as the provider path wires them, reads the client stream to its end and
// returns what the breaker was told.
func judgeThroughAdapter(t *testing.T, raw iter.Seq2[[]byte, error], client, upstream adapter.Format) []routingdomain.CallResult {
	t.Helper()
	ending := &streamEnding{}
	adapted := adaptStream(raw, adapter.NewRegistry(), client, upstream, slog.Default(), nil, withStreamEnding(ending))
	var got []routingdomain.CallResult
	for _, err := range judgeStream(adapted, false, false, ending, func(r routingdomain.CallResult) { got = append(got, r) }) {
		if err != nil {
			t.Logf("client stream error: %v", err)
		}
	}
	return got
}

// everyClient is each client format a stream can be adapted to.
var everyClient = []adapter.Format{
	adapter.FormatOpenAI, adapter.FormatMistral, adapter.FormatAnthropic,
	adapter.FormatOpenAIResponses, adapter.FormatGemini, adapter.FormatCohere,
	adapter.FormatBedrock,
}

const (
	geminiText      = `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"a"}]}}]}`
	geminiStop      = `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"b"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":2,"totalTokenCount":3}}`
	cohereStart     = `data: {"type":"message-start","id":"x","delta":{"message":{"role":"assistant"}}}`
	cohereText      = `data: {"type":"content-delta","index":0,"delta":{"message":{"content":{"text":"a"}}}}`
	cohereComplete  = `data: {"type":"message-end","delta":{"finish_reason":"COMPLETE"}}`
	openAIToolStart = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":"}}]}}]}`
)

const (
	bedrockStart      = `data: {"messageStart":{"role":"assistant"}}`
	bedrockText       = `data: {"contentBlockDelta":{"delta":{"text":"hi"},"contentBlockIndex":0}}`
	bedrockStop       = `data: {"messageStop":{"stopReason":"end_turn"}}`
	bedrockMeta       = `data: {"metadata":{"usage":{"inputTokens":1,"outputTokens":1,"totalTokens":2}}}`
	responsesStart    = `data: {"type":"response.created","response":{"id":"r1","model":"m","status":"in_progress"}}`
	responsesText     = `data: {"type":"response.output_text.delta","delta":"hi"}`
	responsesToolDone = `data: {"type":"response.function_call_arguments.done","output_index":0,"item_id":"fc1","name":"get_weather","arguments":"{\"city\":\"Rome\"}"}`
	responsesDone     = `data: {"type":"response.completed","response":{"id":"r1","model":"m","status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}`
)

// TestJudgeStream_ThroughTheAdapter runs each upstream answer through
// adaptStream for every client format and checks the breaker hears the same
// verdict whatever the client speaks.
func TestJudgeStream_ThroughTheAdapter(t *testing.T) {
	t.Parallel()
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	throttled := &smithy.GenericAPIError{Code: "ThrottlingException", Message: "m"}
	anthropicAnswer := []any{anthropicStart, anthropicBlock, anthropicText, anthropicStop, anthropicDelta, anthropicEnd}
	openAIAnswer := []any{openAIChunk, openAIFinish, openAIDone}
	bedrockAnswer := []any{bedrockStart, bedrockText, bedrockStop, bedrockMeta}
	then := func(answer []any, more ...any) []any { return append(append([]any{}, answer...), more...) }
	cases := []struct {
		name     string
		upstream adapter.Format
		lines    []any
		want     routingdomain.CallResultKind
	}{
		{name: "anthropic answer", upstream: adapter.FormatAnthropic, lines: anthropicAnswer, want: routingdomain.CallSuccess},
		{name: "openai answer", upstream: adapter.FormatOpenAI, lines: openAIAnswer, want: routingdomain.CallSuccess},
		{name: "gemini answer", upstream: adapter.FormatGemini, lines: []any{geminiText, geminiStop}, want: routingdomain.CallSuccess},
		{name: "cohere answer", upstream: adapter.FormatCohere, lines: []any{cohereStart, cohereText, cohereComplete}, want: routingdomain.CallSuccess},
		{name: "responses answer", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, responsesText, responsesDone}, want: routingdomain.CallSuccess},
		{name: "bedrock answer", upstream: adapter.FormatBedrock, lines: bedrockAnswer, want: routingdomain.CallSuccess},

		{name: "anthropic overloaded event", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, anthropicError("overloaded_error")}, want: routingdomain.CallFailure},
		{name: "anthropic overloaded event before any content", upstream: adapter.FormatAnthropic, lines: []any{anthropicError("overloaded_error")}, want: routingdomain.CallFailure},
		{name: "anthropic event about the request", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicError("invalid_request_error")}, want: routingdomain.CallNeutral},
		{name: "openai server error event", upstream: adapter.FormatOpenAI, lines: []any{openAIChunk, `data: {"error":{"type":"server_error","code":"internal","message":"m"}}`}, want: routingdomain.CallFailure},
		{name: "openai error named only in prose", upstream: adapter.FormatOpenAI, lines: []any{openAIChunk, `data: {"error":"tool internal_lookup unavailable"}`}, want: routingdomain.CallNeutral},
		{name: "gemini unavailable error", upstream: adapter.FormatGemini, lines: []any{geminiText, `data: {"error":{"code":503,"status":"UNAVAILABLE","message":"m"}}`}, want: routingdomain.CallFailure},
		{name: "gemini error named by its status only", upstream: adapter.FormatGemini, lines: []any{geminiText, `data: {"error":{"status":"UNAVAILABLE","message":"m"}}`}, want: routingdomain.CallFailure},
		{name: "cohere error object", upstream: adapter.FormatCohere, lines: []any{cohereStart, `data: {"error":{"code":503,"message":"m"}}`}, want: routingdomain.CallFailure},
		{name: "cohere message-end with an internal error", upstream: adapter.FormatCohere, lines: []any{cohereStart, cohereText, `data: {"type":"message-end","delta":{"finish_reason":"ERROR","error":"m"}}`}, want: routingdomain.CallFailure},
		{name: "cohere message-end that timed out is the request's", upstream: adapter.FormatCohere, lines: []any{cohereStart, cohereText, `data: {"type":"message-end","delta":{"finish_reason":"TIMEOUT","error":"m"}}`}, want: routingdomain.CallNeutral},
		{name: "responses server error event", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, responsesText, `data: {"type":"error","code":"server_error","message":"m"}`}, want: routingdomain.CallFailure},
		{name: "responses error event with a numeric code", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, `data: {"type":"error","code":503,"message":"m"}`}, want: routingdomain.CallFailure},
		{name: "responses failed on a rate limit", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, `data: {"type":"response.failed","response":{"id":"r1","model":"m","status":"failed","error":{"code":"rate_limit_exceeded","message":"m"}}}`}, want: routingdomain.CallFailure},
		{name: "bedrock throttling exception event", upstream: adapter.FormatBedrock, lines: []any{bedrockStart, bedrockText, `data: {"throttlingException":{"message":"m"}}`}, want: routingdomain.CallFailure},
		{name: "bedrock error object", upstream: adapter.FormatBedrock, lines: []any{bedrockStart, `data: {"error":{"type":"internal_error","message":"m"}}`}, want: routingdomain.CallFailure},
		{name: "bedrock validation exception event", upstream: adapter.FormatBedrock, lines: []any{bedrockStart, `data: {"validationException":{"message":"m"}}`}, want: routingdomain.CallNeutral},
		{name: "bedrock SDK throttling exception", upstream: adapter.FormatBedrock, lines: []any{bedrockStart, bedrockText, throttled}, want: routingdomain.CallFailure},

		{name: "gemini malformed tool call is the model's", upstream: adapter.FormatGemini, lines: []any{`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"a"}]},"finishReason":"MALFORMED_FUNCTION_CALL"}]}`}, want: routingdomain.CallSuccess},
		{name: "gemini prompt blocked by its safety filter", upstream: adapter.FormatGemini, lines: []any{`data: {"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":3,"totalTokenCount":3}}`}, want: routingdomain.CallNeutral},

		{name: "anthropic upstream closes before it finished", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText}, want: routingdomain.CallFailure},
		{name: "openai upstream closes before it finished", upstream: adapter.FormatOpenAI, lines: []any{openAIChunk}, want: routingdomain.CallFailure},
		{name: "responses upstream closes before it finished", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, responsesText}, want: routingdomain.CallFailure},
		{name: "bedrock upstream closes before it finished", upstream: adapter.FormatBedrock, lines: []any{bedrockStart, bedrockText}, want: routingdomain.CallFailure},
		{name: "openai upstream sends nothing", upstream: adapter.FormatOpenAI, lines: nil, want: routingdomain.CallFailure},
		{name: "responses upstream sends nothing", upstream: adapter.FormatOpenAIResponses, lines: nil, want: routingdomain.CallFailure},

		{name: "anthropic closes after its stop reason without message_stop", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, anthropicStop, anthropicDelta}, want: routingdomain.CallFailure},
		{name: "openai closes after its finish without [DONE]", upstream: adapter.FormatOpenAI, lines: []any{openAIChunk, openAIFinish}, want: routingdomain.CallFailure},
		{name: "anthropic overloaded after its stop reason", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, anthropicStop, anthropicDelta, anthropicError("overloaded_error")}, want: routingdomain.CallFailure},
		{name: "responses closes after a tool call is done", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, responsesToolDone}, want: routingdomain.CallFailure},
		{name: "responses server error after a tool call is done", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, responsesToolDone, `data: {"type":"error","code":"server_error","message":"m"}`}, want: routingdomain.CallFailure},
		{name: "responses tool call then completed", upstream: adapter.FormatOpenAIResponses, lines: []any{responsesStart, responsesToolDone, responsesDone}, want: routingdomain.CallSuccess},
		{name: "anthropic body cut short", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, fmt.Errorf("sse scanner error: %w", io.ErrUnexpectedEOF)}, want: routingdomain.CallFailure},
		{name: "openai HTTP/2 stream reset", upstream: adapter.FormatOpenAI, lines: []any{openAIChunk, errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")}, want: routingdomain.CallFailure},
		{name: "gemini prompt blocked without usage", upstream: adapter.FormatGemini, lines: []any{`data: {"promptFeedback":{"blockReason":"SAFETY"}}`}, want: routingdomain.CallNeutral},
		{name: "anthropic sends [DONE] before message_stop", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, openAIDone}, want: routingdomain.CallSuccess},
		{name: "openai sends [DONE] mid tool call", upstream: adapter.FormatOpenAI, lines: []any{openAIToolStart, openAIDone}, want: routingdomain.CallSuccess},
		{name: "anthropic reset after message_stop", upstream: adapter.FormatAnthropic, lines: then(anthropicAnswer, reset), want: routingdomain.CallSuccess},
		{name: "openai reset after [DONE]", upstream: adapter.FormatOpenAI, lines: then(openAIAnswer, reset), want: routingdomain.CallSuccess},
		{name: "gemini reset after its finish", upstream: adapter.FormatGemini, lines: []any{geminiText, geminiStop, reset}, want: routingdomain.CallSuccess},
		{name: "cohere reset after message-end", upstream: adapter.FormatCohere, lines: []any{cohereStart, cohereText, cohereComplete, reset}, want: routingdomain.CallSuccess},
		{name: "bedrock reset after its metadata", upstream: adapter.FormatBedrock, lines: then(bedrockAnswer, reset), want: routingdomain.CallSuccess},
		{name: "bedrock throttled after its metadata", upstream: adapter.FormatBedrock, lines: then(bedrockAnswer, throttled), want: routingdomain.CallSuccess},
		{name: "anthropic error event after message_stop", upstream: adapter.FormatAnthropic, lines: then(anthropicAnswer, anthropicError("overloaded_error")), want: routingdomain.CallSuccess},
		{name: "anthropic reset before it finished", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, reset}, want: routingdomain.CallFailure},
		{name: "anthropic timeout before it finished is the request's", upstream: adapter.FormatAnthropic, lines: []any{anthropicStart, anthropicBlock, anthropicText, context.DeadlineExceeded}, want: routingdomain.CallNeutral},
	}
	for _, tc := range cases {
		for _, client := range everyClient {
			t.Run(tc.name+"/"+string(client)+"_client", func(t *testing.T) {
				t.Parallel()
				got := judgeThroughAdapter(t, upstreamLines(tc.lines...), client, tc.upstream)
				if len(got) != 1 || got[0].Kind != tc.want {
					t.Fatalf("reported %+v, want one result of kind %v", got, tc.want)
				}
			})
		}
	}
}

func BenchmarkAdaptStream_Ending(b *testing.B) {
	lines := make([]any, 0, 202)
	lines = append(lines, anthropicStart, anthropicBlock)
	for range 200 {
		lines = append(lines, anthropicText)
	}
	lines = append(lines, anthropicStop, anthropicDelta, anthropicEnd)
	observe := func(*adapter.CanonicalStreamChunk) {}
	registry := adapter.NewRegistry()
	for _, client := range []adapter.Format{adapter.FormatAnthropic, adapter.FormatOpenAI} {
		for _, recorded := range []bool{false, true} {
			name := string(client) + "_client/without_ending"
			if recorded {
				name = string(client) + "_client/with_ending"
			}
			b.Run(name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					var opts []streamOption
					var ending *streamEnding
					if recorded {
						ending = &streamEnding{}
						opts = append(opts, withStreamEnding(ending))
					}
					stream := adaptStream(upstreamLines(lines...), registry, client, adapter.FormatAnthropic, slog.Default(), observe, opts...)
					for _, err := range judgeStream(stream, false, false, ending, func(routingdomain.CallResult) {}) {
						if err != nil {
							b.Fatal(err)
						}
					}
				}
			})
		}
	}
}
