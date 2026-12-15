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
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

func TestMemberPriceRejection_RelaysTheBudgetsOwnAnswer(t *testing.T) {
	body := []byte(`{"error":{"type":"model_unpriced","model":"arn"}}`)
	dto := &forwardRequestDTO{request: &infracontext.RequestContext{}, response: &infracontext.ResponseContext{}}
	last := memberPriceRejection(dto, &appplugins.PluginError{StatusCode: http.StatusForbidden, Message: "model_unpriced", Body: body})

	res, err := (&forwarder{}).relayLast(context.Background(), dto, last)

	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, res.StatusCode)
	assert.JSONEq(t, string(body), string(res.Body), "the client gets the budget's answer, as when it refuses at pre_request")

	other := errors.New("not a plugin answer")
	_, err = (&forwarder{}).relayLast(context.Background(), dto, memberPriceRejection(dto, other))
	assert.ErrorIs(t, err, other)
}
