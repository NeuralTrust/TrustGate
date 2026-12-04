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

// ErrStreamUnterminated ends a stream whose container stopped before it sent
// [DONE] or a finish_reason for every choice it streamed, so the answer may be
// cut off.
var ErrStreamUnterminated = errors.New("sagemaker: the endpoint stream ended before the answer finished")

// ErrUnsupportedStreamPayload ends a stream whose container does not send
// OpenAI chat completion chunks.
var ErrUnsupportedStreamPayload = errors.New(UnsupportedPayloadMessage)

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
func payloadBody(ctx context.Context, es eventStream) io.ReadCloser {
	pr, pw := io.Pipe()
	body := &streamBody{PipeReader: pr, es: es, closed: make(chan struct{})}
	body.stop = context.AfterFunc(ctx, body.shutdown)
	go func() {
		events := es.Events()
		for {
			select {
			case <-ctx.Done():
				_ = pw.CloseWithError(ctx.Err())
				return
			case <-body.closed:
				return
			case ev, ok := <-events:
				if !ok {
					_ = pw.CloseWithError(es.Err())
					return
				}
				part, isPart := ev.(*types.ResponseStreamMemberPayloadPart)
				if !isPart || len(part.Value.Bytes) == 0 {
					continue
				}
				if _, err := pw.Write(part.Value.Bytes); err != nil {
					return
				}
			}
		}
	}()
	return body
}

type streamBody struct {
	*io.PipeReader
	es        eventStream
	closed    chan struct{}
	closeOnce sync.Once
	stop      func() bool
}

// Close is only reachable once payloadBody has returned, so stop is set. The
// AfterFunc callback may run before that assignment, which is why it calls
// shutdown and never touches stop.
func (b *streamBody) Close() error {
	b.stop()
	b.shutdown()
	return nil
}

func (b *streamBody) shutdown() {
	b.closeOnce.Do(func() {
		close(b.closed)
		_ = b.PipeReader.Close()
		_ = b.es.Close()
	})
}

// normalizeStream turns the container's lines into OpenAI SSE events: one
// data line and its blank separator per chunk. Containers that stream bare
// JSON lines get the data prefix, and event, id, retry and comment lines are
// dropped. A missing [DONE] is added only once every choice the stream carried
// has had a finish_reason; otherwise the stream ends with ErrStreamUnterminated
// rather than look complete.
func normalizeStream(upstream iter.Seq2[[]byte, error]) iter.Seq2[[]byte, error] {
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
			if !yield(out, nil) || !yield([]byte{}, nil) {
				return
			}
		}
		switch {
		case s.upstreamError:
		case s.finished():
			yieldDone(yield)
		default:
			yield(nil, ErrStreamUnterminated)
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
	var chunk streamChunk
	if err := json.Unmarshal(payload, &chunk); err != nil {
		return nil, ErrUnsupportedStreamPayload
	}
	if len(chunk.Error) > 0 && !bytes.Equal(chunk.Error, []byte("null")) {
		s.upstreamError = true
		return dataLine(line, payload), nil
	}
	if chunk.Object == legacyErrorObject && chunk.Choices == nil {
		s.upstreamError = true
		return dataLine(nil, adapter.EncodeOpenAIGatewayError(legacyErrorStatus(chunk.Code), "", redact(legacyErrorMessage(chunk.Message)))), nil
	}
	if !s.checked {
		if chunk.Choices == nil {
			return nil, ErrUnsupportedStreamPayload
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
