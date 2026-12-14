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

package registry

import (
	"math"
	"net/http"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		value string
		want  time.Duration
		ok    bool
	}{
		{name: "seconds", value: "10", want: 10 * time.Second, ok: true},
		{name: "seconds with spaces", value: " 7 ", want: 7 * time.Second, ok: true},
		{name: "http date", value: now.Add(90 * time.Second).Format(http.TimeFormat), want: 90 * time.Second, ok: true},
		{name: "empty", value: ""},
		{name: "zero", value: "0"},
		{name: "negative", value: "-5"},
		{name: "longer than an int64 holds", value: "99999999999999999999", want: time.Duration(math.MaxInt64), ok: true},
		{name: "negative beyond an int64", value: "-99999999999999999999"},
		{name: "longer than a duration holds", value: "99999999999999999", want: time.Duration(math.MaxInt64), ok: true},
		{name: "past date", value: now.Add(-time.Minute).Format(http.TimeFormat)},
		{name: "now", value: now.Format(http.TimeFormat)},
		{name: "fraction", value: "1.5"},
		{name: "garbage", value: "soon"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseRetryAfter(tt.value, now)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("ParseRetryAfter(%q) = %v, %v; want %v, %v", tt.value, got, ok, tt.want, tt.ok)
			}
		})
	}
}
