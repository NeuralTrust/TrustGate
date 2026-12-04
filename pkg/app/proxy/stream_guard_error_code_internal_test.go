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
	"testing"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// A head refusal names the same cause as its buffered counterpart: a guard that
// could not be consulted is content_uninspectable, a mask that cannot be
// applied is mask_unsupported, and only a verdict is policy_blocked.
func TestStreamHeadRefusalCodes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		errType string
		want    errcode.Code
	}{
		{streamUnverifiableType, errcode.ContentUninspectable},
		{streamMaskedType, errcode.MaskUnsupported},
		{"trustguard_blocked", errcode.PolicyBlocked},
	}
	for _, tt := range tests {
		for _, source := range []adapter.Format{adapter.FormatOpenAI, adapter.FormatAnthropic} {
			pe := streamError(source, tt.errType, "m")
			if got := appplugins.ErrorCodeOf(pe); got != tt.want {
				t.Errorf("%s on %s: code = %q, want %q", tt.errType, source, got, tt.want)
			}
		}
	}
}

// A blocked head keeps the code its type names when the verdict carries none,
// and takes the verdict's own code when it has one.
func TestBlockedHeadErrorCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		outcome appplugins.SegmentOutcome
		want    errcode.Code
	}{
		{"uncoded unverifiable", appplugins.SegmentOutcome{Type: streamUnverifiableType}, errcode.ContentUninspectable},
		{"uncoded masked", appplugins.SegmentOutcome{Type: streamMaskedType}, errcode.MaskUnsupported},
		{"coded verdict", appplugins.SegmentOutcome{Type: "trustguard_blocked", ErrorCode: errcode.PIIDetected}, errcode.PIIDetected},
		{"uncoded verdict", appplugins.SegmentOutcome{Type: "trustguard_blocked"}, errcode.PolicyBlocked},
	}
	for _, tt := range tests {
		pe := blockedHeadError(adapter.FormatOpenAI, &tt.outcome)
		if got := appplugins.ErrorCodeOf(pe); got != tt.want {
			t.Errorf("%s: code = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A mask that native Bedrock bytes cannot carry is the same cause on every
// protocol; a native refusal that is not about a mask stays a policy block.
func TestNativeMaskRefusalCodes(t *testing.T) {
	t.Parallel()

	if got := appplugins.ErrorCodeOf(nativeMaskBlocked("p", adapter.MaskCausePatch)); got != errcode.MaskUnsupported {
		t.Errorf("buffered native mask: code = %q, want %q", got, errcode.MaskUnsupported)
	}
	g := &streamGuard{native: true, source: adapter.FormatBedrock}
	if got := appplugins.ErrorCodeOf(g.maskedHeadError()); got != errcode.MaskUnsupported {
		t.Errorf("stream native mask: code = %q, want %q", got, errcode.MaskUnsupported)
	}
	if got := appplugins.ErrorCodeOf(appplugins.NativeRewriteRefusal("a policy", policy.StagePreRequest)); got != errcode.PolicyBlocked {
		t.Errorf("native rewrite refusal: code = %q, want %q", got, errcode.PolicyBlocked)
	}
}
