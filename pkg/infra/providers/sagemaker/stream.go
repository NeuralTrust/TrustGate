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
	"iter"
	"net/http"
	"strconv"
	"sync"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	smithy "github.com/aws/smithy-go"
)

// errStreamUnterminated ends a stream whose container stopped before it sent
// [DONE] or a finish_reason for every choice it streamed, so the answer may be
// cut off.
var errStreamUnterminated = errors.New("sagemaker: the endpoint stream ended before the answer finished")

// errUnsupportedStreamPayload ends a stream whose container does not send
// OpenAI chat completion chunks.
var errUnsupportedStreamPayload = errors.New(unsupportedPayloadMessage)

var (
	dataPrefix      = []byte("data:")
	dataSpacePrefix = []byte("data: ")
	doneMarker      = []byte("[DONE]")
)

type eventStream interface {
	Events() <-chan types.ResponseStream
	Close() error
	Err() error
}

// payloadBody reassembles the payload parts of es into one byte stream. Parts
// split the container's output anywhere, even inside a line, so lines are
// only cut once the bytes are joined again. A stream error, or the end of
// ctx, fails the next read. Closing the body, or the end of ctx, closes es,
// even while nothing reads the body.
//
// The body reads the SDK's event channel directly, without a pipe or a
// goroutine of its own: the reader is the scanner of StreamResponse, which
// already runs on its own goroutine.
func payloadBody(ctx context.Context, es eventStream) io.ReadCloser {
	body := &partReader{ctx: ctx, es: es, events: es.Events(), closed: make(chan struct{})}
	body.stop = context.AfterFunc(ctx, body.shutdown)
	return body
}

type partReader struct {
	ctx       context.Context
	es        eventStream
	events    <-chan types.ResponseStream
	pending   []byte
	closed    chan struct{}
	closeOnce sync.Once
	stop      func() bool
}

// Read is called by one goroutine at a time, as io.Reader requires; Close and
// the end of ctx may run concurrently with it.
func (r *partReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		select {
		case <-r.closed:
			if err := r.ctx.Err(); err != nil {
				return 0, err
			}
			return 0, io.ErrClosedPipe
		case ev, ok := <-r.events:
			if !ok {
				if err := r.es.Err(); err != nil {
					return 0, err
				}
				return 0, io.EOF
			}
			if part, isPart := ev.(*types.ResponseStreamMemberPayloadPart); isPart {
				r.pending = part.Value.Bytes
			}
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// Close is only reachable once payloadBody has returned, so stop is set. The
// AfterFunc callback may run before that assignment, which is why it calls
// shutdown and never touches stop.
func (r *partReader) Close() error {
	r.stop()
	r.shutdown()
	return nil
}

func (r *partReader) shutdown() {
	r.closeOnce.Do(func() {
		close(r.closed)
		_ = r.es.Close()
	})
}

// normalizeStream turns the container's lines into OpenAI SSE events: one
// data line and its blank separator per chunk. Containers that stream bare
// JSON lines get the data prefix, and event, id, retry and comment lines are
// dropped. A missing [DONE] is added only once every choice the stream carried
// has had a finish_reason; otherwise the stream ends with errStreamUnterminated
// rather than look complete.
func normalizeStream(upstream iter.Seq2[[]byte, error], rename *modelRename) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		var s streamState
		for line, err := range upstream {
			if err != nil {
				yield(nil, streamError(err))
				return
			}
			trimmed := bytes.TrimSpace(line)
			payload, ok := chunkPayload(trimmed)
			if !ok {
				continue
			}
			if bytes.Equal(payload, doneMarker) {
				yieldDone(yield)
				return
			}
			out, err := s.observe(trimmed, payload)
			if err != nil {
				yield(nil, err)
				return
			}
			if !yield(rename.apply(out), nil) || !yield([]byte{}, nil) {
				return
			}
		}
		switch {
		case s.upstreamError:
		case s.finished():
			yieldDone(yield)
		default:
			yield(nil, errStreamUnterminated)
		}
	}
}

func yieldDone(yield func([]byte, error) bool) {
	if yield([]byte("data: [DONE]"), nil) {
		yield([]byte{}, nil)
	}
}

// chunkPayload returns the payload a line carries, or false for a line that
// carries none (blank, event, id, retry or comment lines).
func chunkPayload(line []byte) ([]byte, bool) {
	switch {
	case len(line) == 0:
		return nil, false
	case bytes.HasPrefix(line, dataPrefix):
		payload := bytes.TrimSpace(line[len(dataPrefix):])
		return payload, len(payload) > 0
	case line[0] == '{':
		return line, true
	default:
		return nil, false
	}
}

// streamState follows the choices of a stream. The answer is finished only
// once every choice it has seen carried a finish_reason, so with n > 1 a
// stream cut off after the first choice ends is not taken as complete.
type streamState struct {
	checked       bool
	upstreamError bool
	open          map[int]bool
	// chunk is decoded into for every chunk, so a stream allocates it once.
	chunk streamChunk
}

type streamChunk struct {
	Choices []struct {
		Index        int     `json:"index"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Error   json.RawMessage `json:"error"`
	Object  string          `json:"object"`
	Message json.RawMessage `json:"message"`
	Code    json.RawMessage `json:"code"`
}

// legacyErrorObject is how older vLLM servers stream an error: a flat object
// rather than OpenAI's {"error": {...}}.
const legacyErrorObject = "error"

// legacyErrorStatus reads the code of a legacy error object, which servers send
// as a number or as a quoted number, and falls back to 500.
func legacyErrorStatus(raw json.RawMessage) int {
	var code int
	if json.Unmarshal(raw, &code) != nil {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return http.StatusInternalServerError
		}
		if n, err := strconv.Atoi(text); err == nil {
			code = n
		}
	}
	if !isErrorStatus(code) {
		return http.StatusInternalServerError
	}
	return code
}

func legacyErrorMessage(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	return string(raw)
}

func (s *streamState) finished() bool {
	if s.open == nil {
		return false
	}
	for _, open := range s.open {
		if open {
			return false
		}
	}
	return true
}

// observe records a chunk and returns the data line to relay for it. line is
// the trimmed source line, relayed as is when it already reads "data: " and
// the payload; other chunks get the prefix. An older vLLM error object is
// relayed in OpenAI's error envelope.
func (s *streamState) observe(line, payload []byte) ([]byte, error) {
	s.chunk = streamChunk{}
	chunk := &s.chunk
	if err := json.Unmarshal(payload, chunk); err != nil {
		return nil, errUnsupportedStreamPayload
	}
	if adapter.HasStreamError(chunk.Error) {
		s.upstreamError = true
		return dataLine(line, payload), nil
	}
	if chunk.Object == legacyErrorObject && chunk.Choices == nil {
		s.upstreamError = true
		return dataLine(nil, adapter.EncodeOpenAIGatewayError(legacyErrorStatus(chunk.Code), "", redact(legacyErrorMessage(chunk.Message)))), nil
	}
	if !s.checked {
		if chunk.Choices == nil || !isChatChunk(chunk.Object, payload) {
			return nil, errUnsupportedStreamPayload
		}
		s.checked = true
	}
	for _, choice := range chunk.Choices {
		if s.open == nil {
			s.open = make(map[int]bool, 1)
		}
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			s.open[choice.Index] = false
		} else if _, seen := s.open[choice.Index]; !seen {
			s.open[choice.Index] = true
		}
	}
	return dataLine(line, payload), nil
}

const chatCompletionObject = "chat.completion"

// isChatChunk reports whether the first event of a stream has the shape OpenAI
// SDKs read: every choice carries a delta. A container that ignores stream:
// true and sends one whole chat.completion (choices[].message), or a text
// completion (choices[].text), would otherwise be relayed as a stream with no
// content. The shape decides, not the object label, which some OpenAI-
// compatible servers (older TGI Messages API) set to "text_completion". Only
// the first event is decoded again, so later chunks cost nothing extra.
func isChatChunk(object string, payload []byte) bool {
	if object == chatCompletionObject {
		return false
	}
	var first struct {
		Choices []struct {
			Delta json.RawMessage `json:"delta"`
		} `json:"choices"`
	}
	if json.Unmarshal(payload, &first) != nil {
		return false
	}
	for _, choice := range first.Choices {
		if !present(choice.Delta) {
			return false
		}
	}
	return true
}

func present(raw json.RawMessage) bool {
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

func dataLine(line, payload []byte) []byte {
	if len(line) == len(dataSpacePrefix)+len(payload) && bytes.HasPrefix(line, dataSpacePrefix) {
		return line
	}
	out := make([]byte, 0, len(dataSpacePrefix)+len(payload))
	out = append(out, dataSpacePrefix...)
	return append(out, payload...)
}

// streamError names the failure SageMaker reported mid-stream, without the
// account ID its messages may carry.
func streamError(err error) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return fmt.Errorf("sagemaker: stream failed: %s: %s", apiErr.ErrorCode(), redact(apiErr.ErrorMessage()))
	}
	return fmt.Errorf("sagemaker: stream failed: %w", err)
}
