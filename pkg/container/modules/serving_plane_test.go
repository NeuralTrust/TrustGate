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
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/container"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	"github.com/stretchr/testify/require"
)

func TestAllProvidesTheServingPlane(t *testing.T) {
	t.Setenv("SERVER_SECRET_KEY", strings.Repeat("serving-plane-secret-", 3))
	for _, tc := range []struct {
		plane  string
		dbless bool
		want   o11y.Plane
	}{
		{PlaneAdmin, false, o11y.PlaneAdmin},
		{PlaneProxy, false, o11y.PlaneProxy},
		{PlaneMCP, false, o11y.PlaneMCP},
		{PlaneAgent, false, o11y.PlaneAgent},
		{PlaneWorker, false, o11y.PlaneWorker},
		{PlaneRun, false, o11y.PlaneRun},
		{PlaneProxy, true, o11y.PlaneProxy},
		{PlaneMCP, true, o11y.PlaneMCP},
		{PlaneAgent, true, o11y.PlaneAgent},
		{PlaneWorker, true, o11y.PlaneWorker},
	} {
		c, err := container.New(All(tc.plane, tc.dbless)...)
		require.NoError(t, err, "plane %s dbless %v", tc.plane, tc.dbless)
		require.NoError(t, c.Invoke(func(got servingPlane) {
			require.Equal(t, tc.want, o11y.Plane(got), "plane %s dbless %v", tc.plane, tc.dbless)
		}))
	}
}

func TestServingPlaneOfAnUnknownArgumentIsTheProxy(t *testing.T) {
	c, err := container.New(container.WithModule(servingPlaneModule("actions")))
	require.NoError(t, err)
	require.NoError(t, c.Invoke(func(got servingPlane) {
		require.Equal(t, o11y.PlaneProxy, o11y.Plane(got))
	}))
}
