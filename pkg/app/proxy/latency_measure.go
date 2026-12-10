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
	"iter"
	"time"

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// measureStream calls done with the time from startedAt to the end of the
// provider stream, once the stream has been read to its end without an error.
// The time spent handing each chunk downstream (plugins, the client socket) is
// left out, so a slow client does not make the provider look slow. It wraps the
// provider stream itself, so a stream drained after a plugin stopped the
// response is still measured, while a stream the client abandoned or that
// failed yields no measurement. ending, when the stream passed through
// adaptStream, reports one that ended on an in-band upstream error or before
// its terminal event although its sequence ended cleanly; it yields no
// measurement either.
//
// A stream that times out midway calls timedOut once, unless most of its time
// went downstream: the stream deadline counts the client's time too. A native
// Bedrock stream (rawFrames) fails with an exception frame and a nil error, and
// that frame is the last one, so only the last frame is checked.
func measureStream(
	stream iter.Seq2[[]byte, error],
	rawFrames bool,
	startedAt time.Time,
	ending *streamEnding,
	done func(total time.Duration),
	timedOut func(),
) iter.Seq2[[]byte, error] {
	if stream == nil || done == nil || timedOut == nil {
		return stream
	}
	return func(yield func([]byte, error) bool) {
		failed := false
		var downstream time.Duration
		var last []byte
		for line, err := range stream {
			if err != nil && !failed {
				failed = true
				if isTimeoutError(err) && downstream < time.Since(startedAt)-downstream {
					timedOut()
				}
			}
			last = line
			handedAt := time.Now()
			if !yield(line, err) {
				return
			}
			downstream += time.Since(handedAt)
		}
		if failed || ending.failed() || (rawFrames && adapter.IsBedrockExceptionFrame(last)) {
			return
		}
		done(time.Since(startedAt) - downstream)
	}
}

func streamOutputTokens(req *infracontext.RequestContext) int {
	if req == nil || req.Metadata == nil {
		return 0
	}
	usage, _ := req.Metadata[adapter.MetadataUsageKey].(*adapter.CanonicalUsage)
	return outputTokens(usage)
}

func outputTokens(usage *adapter.CanonicalUsage) int {
	if usage == nil {
		return 0
	}
	return usage.OutputTokens
}
