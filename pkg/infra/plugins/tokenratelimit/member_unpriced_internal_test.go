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
	"context"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

func TestMemberUnpricedLog_WarnsOncePerMemberAndPeriod(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	l := newMemberUnpricedLog()
	member := func(registry, model string) *infracontext.RequestContext {
		return &infracontext.RequestContext{Provider: "bedrock", RegistryID: registry, UpstreamModel: model}
	}
	start := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	warnings := func() int { return strings.Count(buf.String(), "level=WARN") }

	for range 3 {
		l.note(context.Background(), logger, PluginName, member("reg-a", "arn-a"), start)
	}
	assert.Equal(t, 1, warnings(), "the same member warns once per period")

	l.note(context.Background(), logger, PluginName, member("reg-a", "arn-b"), start)
	l.note(context.Background(), logger, PluginName, member("reg-b", "arn-a"), start)
	assert.Equal(t, 3, warnings(), "another model or registry is another member")

	l.note(context.Background(), logger, PluginName, member("reg-a", "arn-a"), start.Add(memberUnpricedEvery-time.Second))
	assert.Equal(t, 3, warnings())
	l.note(context.Background(), logger, PluginName, member("reg-a", "arn-a"), start.Add(memberUnpricedEvery))
	assert.Equal(t, 4, warnings(), "the warning comes back once the period is over")
	assert.Contains(t, buf.String(), "member_model=arn-a")
	assert.Contains(t, buf.String(), "registry_id=reg-a")
}

func TestMemberUnpricedLog_StaysBounded(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	l := newMemberUnpricedLog()
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for i := range memberUnpricedMaxKeys + 10 {
		l.note(context.Background(), logger, PluginName, &infracontext.RequestContext{RegistryID: "reg", UpstreamModel: strconv.Itoa(i)}, now)
	}
	assert.LessOrEqual(t, len(l.last), memberUnpricedMaxKeys)
}
