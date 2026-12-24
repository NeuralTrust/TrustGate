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
	"slices"
	"strconv"

	"github.com/buger/jsonparser"
)

const (
	// estimateBytesPerToken is the usual ratio of text to tokens. The prompt
	// is estimated at admission, before any provider has counted it.
	estimateBytesPerToken = 4
	// estimateBase64MinRun is the length from which an unbroken base64 string
	// is taken for an attachment, which providers do not bill by its size.
	estimateBase64MinRun = 1024
	// undeclaredOutputHold is the output a request that sets no max_tokens
	// holds while it runs, under a policy that counts output: the order of a
	// typical chat answer. It is held, not required to fit, so it only makes
	// concurrent requests see each other.
	undeclaredOutputHold = 1024
	// estimateMaxDepth bounds how deep the estimate reads a body, so a
	// pathologically nested one costs no more than a flat one.
	estimateMaxDepth = 64
	// maxDeclaredOutput clamps a declared output cap far above anything a
	// model produces, so an absurd one still refuses without overflowing.
	maxDeclaredOutput = 1 << 40
)

var (
	outputCapFields       = []string{"max_tokens", "max_completion_tokens", "max_output_tokens"}
	nestedOutputCapFields = map[string]string{
		"generationConfig":  "maxOutputTokens",
		"generation_config": "max_output_tokens",
		"inferenceConfig":   "maxTokens",
	}
	dataURLPrefix = []byte("data:")
)

// requestEstimate is what a request is expected to spend before it is sent:
// its prompt, estimated from the text it carries, and the output cap it
// declares, zero when it declares none.
type requestEstimate struct {
	input     int64
	maxOutput int64
}

// estimateRequest reads the body in place, without decoding it, so a large
// body costs one pass over its bytes.
func estimateRequest(body []byte) requestEstimate {
	value, typ, _, err := jsonparser.Get(body)
	if err != nil {
		return requestEstimate{}
	}
	if typ != jsonparser.Object {
		return requestEstimate{input: tokensForBytes(textBytes(value, typ, 0))}
	}
	var est requestEstimate
	text := 0
	_ = jsonparser.ObjectEach(value, func(key, field []byte, fieldType jsonparser.ValueType, _ int) error {
		text += textBytes(field, fieldType, 1)
		est.maxOutput = max(est.maxOutput, outputCap(string(key), field, fieldType))
		return nil
	})
	est.input = tokensForBytes(text)
	return est
}

func outputCap(key string, field []byte, fieldType jsonparser.ValueType) int64 {
	if fieldType == jsonparser.Number && slices.Contains(outputCapFields, key) {
		return wholeNumber(field)
	}
	if child, ok := nestedOutputCapFields[key]; ok && fieldType == jsonparser.Object {
		if raw, typ, _, err := jsonparser.Get(field, child); err == nil && typ == jsonparser.Number {
			return wholeNumber(raw)
		}
	}
	return 0
}

func wholeNumber(raw []byte) int64 {
	n, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || n <= 0 {
		return 0
	}
	return int64(min(n, maxDeclaredOutput))
}

func tokensForBytes(n int) int64 {
	return int64((n + estimateBytesPerToken - 1) / estimateBytesPerToken)
}

func textBytes(value []byte, typ jsonparser.ValueType, depth int) int {
	if depth > estimateMaxDepth {
		return 0
	}
	n := 0
	switch typ {
	case jsonparser.String:
		if !bytes.HasPrefix(value, dataURLPrefix) && !looksLikeBase64(value) {
			n = len(value)
		}
	case jsonparser.Object:
		_ = jsonparser.ObjectEach(value, func(_, field []byte, fieldType jsonparser.ValueType, _ int) error {
			n += textBytes(field, fieldType, depth+1)
			return nil
		})
	case jsonparser.Array:
		_, _ = jsonparser.ArrayEach(value, func(item []byte, itemType jsonparser.ValueType, _ int, _ error) {
			n += textBytes(item, itemType, depth+1)
		})
	}
	return n
}

func looksLikeBase64(s []byte) bool {
	if len(s) < estimateBase64MinRun {
		return false
	}
	for _, c := range s {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// reservationFor is what a request holds while it runs and the part of it that
// must fit in what is left: the estimated prompt when the policy counts input,
// and the declared output cap when it counts output. Output a request does not
// cap is held as undeclaredOutputHold without having to fit.
func reservationFor(counting string, est requestEstimate) (amount, firm int64) {
	countsInput := counting != countingOutput
	countsOutput := counting != countingInput
	if countsInput {
		firm += est.input
	}
	if countsOutput {
		firm += est.maxOutput
	}
	amount = firm
	if countsOutput && est.maxOutput == 0 {
		amount += undeclaredOutputHold
	}
	return amount, firm
}
