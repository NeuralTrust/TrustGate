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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeminiFuncResponseFailed(t *testing.T) {
	t.Parallel()

	for response, want := range map[string]bool{
		`{}`:                               false,
		`{"output":"error: boom"}`:         false,
		`{"error":null}`:                   false,
		`{"error":false}`:                  false,
		`{"error":0}`:                      false,
		`{"error":" "}`:                    false,
		`{"error":{}}`:                     false,
		`{"error":[]}`:                     false,
		`{"error":"boom"}`:                 true,
		`{"output":"part","error":"boom"}`: true,
		`{"error":true}`:                   true,
		`{"error":7}`:                      true,
		`{"error":{"message":"boom"}}`:     true,
		`{"error":["boom"]}`:               true,
	} {
		t.Run(response, func(t *testing.T) {
			t.Parallel()
			var fr geminiFuncResponse
			require.NoError(t, json.Unmarshal([]byte(`{"name":"run","response":`+response+`}`), &fr))
			assert.Equal(t, want, fr.failed())
		})
	}
}
