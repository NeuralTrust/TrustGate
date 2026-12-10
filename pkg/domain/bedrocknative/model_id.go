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

package bedrocknative

import (
	"errors"
	"fmt"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
)

// ModelIDMaxBytes bounds a Bedrock model identifier.
const ModelIDMaxBytes = 2048

// ErrInvalidModelID means a value is not a Bedrock model identifier.
var ErrInvalidModelID = errors.New("invalid Bedrock model identifier")

// ValidateModelID accepts the identifiers Bedrock documents: model IDs,
// inference profile IDs and ARNs. The value is written into the upstream path,
// so anything outside that alphabet, a dot segment, or a slash in a value that
// is not an ARN is refused rather than escaped.
func ValidateModelID(id string) error {
	switch {
	case id == "":
		return fmt.Errorf("%w: empty", ErrInvalidModelID)
	case len(id) > ModelIDMaxBytes:
		return fmt.Errorf("%w: longer than %d bytes", ErrInvalidModelID, ModelIDMaxBytes)
	}
	for i := range len(id) {
		if !isModelIDByte(id[i]) {
			return fmt.Errorf("%w: unsupported character", ErrInvalidModelID)
		}
	}
	if strings.Contains(id, "/") && !strings.HasPrefix(id, arnScheme+":") {
		return fmt.Errorf("%w: only an ARN may contain '/'", ErrInvalidModelID)
	}
	if strings.HasPrefix(id, arnScheme+":") {
		// An ARN names a partition, a region and an account, and code downstream
		// builds hosts from them: anything that is not an AWS scope is refused here.
		arn, ok := SplitBedrockARN(id)
		if !ok || !provider.ValidAWSScope(arn.Partition, arn.Region, arn.Account) {
			return fmt.Errorf("%w: not an AWS partition, region and account", ErrInvalidModelID)
		}
	}
	for _, segment := range strings.Split(id, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("%w: dot segment", ErrInvalidModelID)
		}
	}
	return nil
}

func isModelIDByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	default:
		return strings.IndexByte("._:/-", b) >= 0
	}
}
