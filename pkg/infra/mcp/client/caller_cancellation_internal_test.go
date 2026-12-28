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

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	"github.com/stretchr/testify/assert"
)

func TestAttachCallerCancellation(t *testing.T) {
	t.Parallel()
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	dropped := fmt.Errorf("connection closed: %w", io.EOF)
	unauthorized := fmt.Errorf("%w: %w", appmcp.ErrUpstreamUnauthorized, io.EOF)
	cases := []struct {
		name     string
		ctx      context.Context
		err      error
		canceled bool
	}{
		{"live caller", context.Background(), dropped, false},
		{"ended caller", ended, dropped, true},
		{"ended caller after a 401", ended, unauthorized, false},
		{"ended caller after an oversized answer", ended, ErrResponseTooLarge, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := attachCallerCancellation(tc.ctx, tc.err)
			assert.ErrorIs(t, got, tc.err)
			assert.Equal(t, tc.canceled, errors.Is(got, context.Canceled))
		})
	}
}
