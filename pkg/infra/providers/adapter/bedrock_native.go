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

package adapter

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/bedrocknative"
)

// BedrockNativeOp is the Bedrock Runtime operation a native request calls.
type BedrockNativeOp = bedrocknative.Op

const (
	BedrockOpConverse       = bedrocknative.Converse
	BedrockOpConverseStream = bedrocknative.ConverseStream
	BedrockOpInvoke         = bedrocknative.Invoke
	BedrockOpInvokeStream   = bedrocknative.InvokeStream
)

const bedrockNativeModelSegment = "/model/"

var (
	// ErrNotBedrockNativePath means the path is not shaped like a Bedrock
	// Runtime operation: it lacks the /model/ prefix or the operation segment.
	ErrNotBedrockNativePath = errors.New("path is not a native Bedrock Runtime route")
	// ErrInvalidBedrockModelID means the path is shaped like one, but the model
	// identifier in it is not one the gateway will write into an upstream path.
	ErrInvalidBedrockModelID = bedrocknative.ErrInvalidModelID
)

// BedrockNativeRoute is a parsed /model/{modelId}/{operation} path. RawModelID
// is the segment exactly as the client sent it, ModelID the same segment
// percent-decoded; ARNs reach the gateway in either spelling.
type BedrockNativeRoute struct {
	Op         BedrockNativeOp
	RawModelID string
	ModelID    string
}

// IsStream reports whether the route's operation answers with an event stream.
func (r BedrockNativeRoute) IsStream() bool { return r.Op.IsStream() }

// ParseBedrockNativePath parses the part of a proxy path after the consumer
// slug, "/model/{modelId}/{operation}". The operation is the last segment and
// everything before it is the model identifier, which may hold raw slashes
// when it is an ARN. The caller must pass the path as received, still
// percent-encoded, because %2F and %3A are part of how an ARN is spelled.
func ParseBedrockNativePath(rest string) (BedrockNativeRoute, error) {
	if !strings.HasPrefix(rest, bedrockNativeModelSegment) {
		return BedrockNativeRoute{}, ErrNotBedrockNativePath
	}
	tail := rest[len(bedrockNativeModelSegment):]
	cut := strings.LastIndex(tail, "/")
	if cut < 0 {
		return BedrockNativeRoute{}, ErrNotBedrockNativePath
	}
	op := BedrockNativeOp(tail[cut+1:])
	if !op.Valid() {
		return BedrockNativeRoute{}, ErrNotBedrockNativePath
	}
	raw := tail[:cut]
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return BedrockNativeRoute{}, fmt.Errorf("%w: %s", ErrInvalidBedrockModelID, "bad percent-encoding")
	}
	if err := ValidateBedrockModelID(decoded); err != nil {
		return BedrockNativeRoute{}, err
	}
	return BedrockNativeRoute{Op: op, RawModelID: raw, ModelID: decoded}, nil
}

// ValidateBedrockModelID accepts the identifiers Bedrock documents: model IDs,
// inference profile IDs and ARNs (bedrocknative.ValidateModelID).
func ValidateBedrockModelID(id string) error {
	return bedrocknative.ValidateModelID(id)
}

// UpstreamPath returns the path and the raw (escaped) path to put on the
// upstream URL. The identifier is forwarded as received, except that a literal
// slash of a raw ARN becomes %2F: AWS reads an extra segment otherwise.
func (r BedrockNativeRoute) UpstreamPath() (path, rawPath string) {
	path = bedrockNativeModelSegment + r.ModelID + "/" + string(r.Op)
	rawPath = bedrockNativeModelSegment + strings.ReplaceAll(r.RawModelID, "/", "%2F") + "/" + string(r.Op)
	return path, rawPath
}
