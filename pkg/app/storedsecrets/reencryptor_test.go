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

package storedsecrets

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func store(name string, moved, failed int, err error) Store {
	return Store{Name: name, Reencrypt: func(context.Context) (int, int, error) { return moved, failed, err }}
}

func TestReencryptor_Run(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		stores []Store
		want   []string
		refuse []string
	}{
		{"everything moved", []Store{store("registries", 2, 0, nil), store("vault", 1, 0, nil)},
			[]string{"level=INFO", "re-encryption complete", "moved=3", "remaining=0"}, []string{"incomplete"}},
		{"some values cannot be read", []Store{store("registries", 2, 1, nil), store("vault", 0, 4, nil)},
			[]string{"level=ERROR", "re-encryption incomplete", "moved=2", "remaining=5"}, nil},
		{"a store that cannot be listed is never reported as complete", []Store{store("registries", 0, 0, errors.New("no connection")), store("vault", 3, 0, nil)},
			[]string{"level=ERROR", "re-encryption incomplete", "moved=3", "stores_unchecked=registries", "no connection"}, []string{"re-encryption complete"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			NewReencryptor(slog.New(slog.NewTextHandler(&logs, nil)), tc.stores...).Run(context.Background())
			for _, want := range tc.want {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("logs miss %q:\n%s", want, logs.String())
				}
			}
			for _, refuse := range tc.refuse {
				if strings.Contains(logs.String(), refuse) {
					t.Errorf("logs must not say %q:\n%s", refuse, logs.String())
				}
			}
		})
	}
}

func TestReencryptor_StoppedRunReportsNothing(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	stopped := Store{Name: "registries", Reencrypt: func(ctx context.Context) (int, int, error) {
		cancel()
		return 0, 0, ctx.Err()
	}}
	NewReencryptor(slog.New(slog.NewTextHandler(&logs, nil)), stopped, store("vault", 1, 0, nil)).Run(ctx)
	if logs.Len() != 0 {
		t.Fatalf("a shutdown is not a failure to report:\n%s", logs.String())
	}
}
