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

package tokenratelimit

import (
	"bytes"
	"net/http"

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

var (
	sseDataPrefix = []byte("data:")
	sseDone       = []byte("[DONE]")
)

// abortedStreamUsage is what a stream that ended before its last event spent.
// A provider reports output, and often input, only at the end of a stream, so
// the usage it reported before stopping is raised to the estimated prompt and
// to the output the client was sent.
func (p *Plugin) abortedStreamUsage(req *infracontext.RequestContext, resp *infracontext.ResponseContext) *adapter.CanonicalUsage {
	if resp.StatusCode >= http.StatusBadRequest {
		return nil
	}
	var usage adapter.CanonicalUsage
	if req != nil {
		if observed, ok := req.Metadata[adapter.MetadataUsageKey].(*adapter.CanonicalUsage); ok && observed != nil {
			usage = *observed
		}
		if usage.InputTokens == 0 {
			usage.InputTokens = int(estimateRequest(req.Body).input)
		}
	}
	usage.OutputTokens = max(usage.OutputTokens, int(p.deliveredOutput(req, resp.Body)))
	usage.TotalTokens = max(usage.TotalTokens, usage.InputTokens+usage.OutputTokens)
	if usage.TotalTokens == 0 {
		return nil
	}
	return &usage
}

// deliveredOutput estimates the output tokens of the events a buffered stream
// body carries: its text, reasoning and tool-call deltas.
func (p *Plugin) deliveredOutput(req *infracontext.RequestContext, body []byte) int64 {
	format := adapter.Format(responseFormat(req))
	if p.registry == nil || format == "" || len(body) == 0 {
		return 0
	}
	text := 0
	for line := range bytes.Lines(body) {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, sseDataPrefix) {
			continue
		}
		payload := bytes.TrimSpace(line[len(sseDataPrefix):])
		if len(payload) == 0 || bytes.Equal(payload, sseDone) {
			continue
		}
		chunk, err := p.registry.DecodeStreamChunkFor(payload, format)
		if err != nil || chunk == nil {
			continue
		}
		text += len(chunk.Delta) + len(chunk.ReasoningDelta)
		for _, call := range chunk.ToolCallDeltas {
			text += len(call.Name) + len(call.ArgumentsDelta)
		}
	}
	return tokensForBytes(text)
}
