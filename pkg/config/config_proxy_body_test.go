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

package config

import "testing"

func TestServerConfig_ProxyBodyLimitBytes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		mib  int64
		want int
	}{
		{name: "unset uses the default", mib: 0, want: ProxyRequestBodyLimit},
		{name: "negative uses the default", mib: -1, want: ProxyRequestBodyLimit},
		{name: "within the maximum", mib: 8, want: 8 << 20},
		{name: "at the maximum", mib: ProxyRequestBodyLimit >> 20, want: ProxyRequestBodyLimit},
		{name: "above the maximum is clamped", mib: 1 << 40, want: ProxyRequestBodyLimit},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := ServerConfig{ProxyBodyLimitMiB: tt.mib}
			if got := s.ProxyBodyLimitBytes(); got != tt.want {
				t.Fatalf("ProxyBodyLimitBytes() = %d, want %d", got, tt.want)
			}
		})
	}
}
