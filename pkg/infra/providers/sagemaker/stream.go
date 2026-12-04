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
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	smithy "github.com/aws/smithy-go"
)

// ErrStreamUnterminated ends a stream whose container stopped before it sent
// either [DONE] or a chunk with a finish_reason, so the answer may be cut off.
var ErrStreamUnterminated = errors.New("sagemaker: the endpoint stream ended before the answer finished")

// ErrUnsupportedStreamPayload ends a stream whose container does not send
// OpenAI chat completion chunks.
var ErrUnsupportedStreamPayload = errors.New(UnsupportedPayloadMessage)

var (
	dataPrefix = []byte("data:")
	doneMarker = []byte("[DONE]")
)

type eventStream interface {
	Events() <-chan types.ResponseStream
	Close() error
	Err() error
}

// payloadBody reassembles the payload parts of es into one byte stream. Parts
// split the container's output anywhere, even inside a line, so lines are
// only cut once the bytes are joined again. A stream error, or the end of
// ctx, fails the next read; closing the body closes es.
func payloadBody(ctx context.Context, es eventStream) io.ReadCloser {
	pr, pw := io.Pipe()
	body := &streamBody{PipeReader: pr, es: es, closed: make(chan struct{})}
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
}

func (b *streamBody) Close() error {
	b.closeOnce.Do(func() {
		close(b.closed)
		_ = b.PipeReader.Close()
		_ = b.es.Close()
	})
	return nil
}

// normalizeStream turns the container's lines into OpenAI SSE events: one
// data line and its blank separator per chunk. Containers that stream bare
// JSON lines get the data prefix, and event, id, retry and comment lines are
// dropped. A missing [DONE] is added only after a chunk that carried a
// finish_reason; otherwise the stream ends with ErrStreamUnterminated rather
// than look complete.
func normalizeStream(upstream iter.Seq2[[]byte, error]) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		var s streamState
		for line, err := range upstream {
			if err != nil {
				yield(nil, streamError(err))
				return
			}
			payload, ok := chunkPayload(bytes.TrimSpace(line))
			if !ok {
				continue
			}
			if bytes.Equal(payload, doneMarker) {
				yieldDone(yield)
				return
			}
			if err := s.observe(payload); err != nil {
				yield(nil, err)
				return
			}
			if !yield(append([]byte("data: "), payload...), nil) || !yield([]byte{}, nil) {
				return
			}
		}
		switch {
		case s.upstreamError:
		case s.finished:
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

type streamState struct {
	checked       bool
	finished      bool
	upstreamError bool
}

type streamChunk struct {
	Choices []struct {
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Error json.RawMessage `json:"error"`
}

func (s *streamState) observe(payload []byte) error {
	var chunk streamChunk
	if err := json.Unmarshal(payload, &chunk); err != nil {
		return ErrUnsupportedStreamPayload
	}
	if len(chunk.Error) > 0 && !bytes.Equal(chunk.Error, []byte("null")) {
		s.upstreamError = true
		return nil
	}
	if !s.checked {
		if !isChatCompletion(payload) {
			return ErrUnsupportedStreamPayload
		}
		s.checked = true
	}
	for _, choice := range chunk.Choices {
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			s.finished = true
		}
	}
	return nil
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
