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

package modules

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/stretchr/testify/require"
)

func TestStartSecretsReencryption_OffWithoutAKeyOfItsOwn(t *testing.T) {
	t.Parallel()
	stop := StartSecretsReencryption(SecretsReencryptionParams{Ctx: context.Background(), Config: &config.Config{}})
	stop()
}

func TestRunEvery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		stop := runEvery(t.Context(), 15*time.Minute, func(context.Context) { runs.Add(1) })
		synctest.Wait()
		require.EqualValues(t, 1, runs.Load(), "the first pass runs at boot")
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		require.EqualValues(t, 3, runs.Load())
		stop()
		time.Sleep(time.Hour)
		require.EqualValues(t, 3, runs.Load(), "nothing runs after stop")
	})
}
