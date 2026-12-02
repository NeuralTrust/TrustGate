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

package alinia

import (
	"context"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// maxMessageChars is Alinia's limit on one message. What a character is stays
// undocumented, so text is measured in UTF-16 code units, which are never fewer
// than code points.
const maxMessageChars = 10000

// maxQuestionChars bounds the user question a response stage sends as context.
// Alinia renders the context and the evaluated answer together into each
// guard's context window and answers 413 when they do not fit, so the context
// is kept to the end of the question, closest to the answer, leaving the room
// to the answer being judged.
const maxQuestionChars = 2000

const (
	stageRequest  = "request"
	stageResponse = "response"
)

// newestUserText is the text of the newest user message, the one a request
// stage evaluates. It is empty when that message carries no text (only an
// image or a document): an older turn is never evaluated in its place, since it
// was screened when it was sent and the new content would pass unseen behind it.
func newestUserText(creq *adapter.CanonicalRequest) string {
	if creq == nil {
		return ""
	}
	for i := len(creq.Messages) - 1; i >= 0; i-- {
		if creq.Messages[i].Role == roleUser {
			return creq.Messages[i].Content
		}
	}
	return ""
}

// lastUserText is the content of the last user message that carries text, the
// question a response stage sends as context.
func lastUserText(creq *adapter.CanonicalRequest) string {
	if creq == nil {
		return ""
	}
	for i := len(creq.Messages) - 1; i >= 0; i-- {
		msg := creq.Messages[i]
		if msg.Role == roleUser && strings.TrimSpace(msg.Content) != "" {
			return msg.Content
		}
	}
	return ""
}

// tailWithin keeps the last limit UTF-16 code units of s, never cutting a
// character in two.
func tailWithin(s string, limit int) string {
	units := 0
	cut := len(s)
	for cut > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:cut])
		n := 1
		if utf16.RuneLen(r) == 2 {
			n = 2
		}
		if units+n > limit {
			break
		}
		units += n
		cut -= size
	}
	return s[cut:]
}

// conversation is the messages one call sends: the context (the user question
// on a response stage) followed by the evaluated text, which Alinia reads as the
// last message.
func conversation(stage policy.Stage, question, evaluated string) []message {
	if stage != policy.StagePreResponse {
		return []message{{Role: roleUser, Content: evaluated}}
	}
	question = questionContext(question)
	if question == "" {
		return []message{{Role: roleAssistant, Content: evaluated}}
	}
	return []message{
		{Role: roleUser, Content: question},
		{Role: roleAssistant, Content: evaluated},
	}
}

// questionContext is the part of the user question a response stage sends:
// its last maxQuestionChars units once surrounding whitespace is dropped, so
// trailing padding cannot push the question out of its own context. It is
// empty when the question has no text.
func questionContext(question string) string {
	return tailWithin(strings.TrimSpace(question), maxQuestionChars)
}

// metadataOf is what Alinia stores with each moderation so its results can be
// read per application, stage and conversation. The application is the
// consumer the request came from (its name, or its id when it has none); the
// conversation is the session id the gateway may expose, never a hidden
// generated one.
func metadataOf(ctx context.Context, stage policy.Stage, req *infracontext.RequestContext) *requestMetadata {
	md := &requestMetadata{Stage: stageRequest}
	if stage == policy.StagePreResponse {
		md.Stage = stageResponse
	}
	if req != nil {
		md.Application = strings.TrimSpace(req.ConsumerName)
		if md.Application == "" {
			md.Application = req.ConsumerID
		}
	}
	md.ConversationID = infracontext.EffectiveSessionID(ctx)
	return md
}
