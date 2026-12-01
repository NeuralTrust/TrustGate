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

package postgres

import (
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSettingsDefaultsTable(t *testing.T) {
	t.Parallel()

	s, err := parseSettings(map[string]interface{}{"dsn_env": "SENSIBLE_PG_DSN"})
	require.NoError(t, err)
	assert.Equal(t, metrics.TableName, s.Table)
	assert.Equal(t, "SENSIBLE_PG_DSN", s.DSNEnv)
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		s       Settings
		wantErr string
	}{
		{"dsn_env accepted", Settings{DSNEnv: "SENSIBLE_PG_DSN", Table: metrics.TableName}, ""},
		{"literal dsn accepted", Settings{DSN: "postgres://localhost/db", Table: metrics.TableName}, ""},
		// Neither dsn nor dsn_env is valid: the template falls back to the
		// service DatabaseConfig (RUN-1086).
		{"neither dsn nor dsn_env", Settings{Table: metrics.TableName}, ""},
		{"foreign table rejected", Settings{DSNEnv: "SENSIBLE_PG_DSN", Table: "other_table"}, "owned"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.s.validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestHasDSNSource(t *testing.T) {
	t.Parallel()

	assert.True(t, Settings{DSN: "postgres://x"}.hasDSNSource())
	assert.True(t, Settings{DSNEnv: "SENSIBLE_PG_DSN"}.hasDSNSource())
	assert.False(t, Settings{}.hasDSNSource())
	assert.False(t, Settings{DSN: "  ", DSNEnv: "  "}.hasDSNSource())
}

func TestResolveDSNPrefersLiteral(t *testing.T) {
	got, err := Settings{DSN: "postgres://literal", DSNEnv: "IGNORED"}.resolveDSN()
	require.NoError(t, err)
	assert.Equal(t, "postgres://literal", got)
}

func TestResolveDSNReadsEnv(t *testing.T) {
	t.Setenv("SENSIBLE_PG_TEST_ENV", "postgres://from-env")
	got, err := Settings{DSNEnv: "SENSIBLE_PG_TEST_ENV"}.resolveDSN()
	require.NoError(t, err)
	assert.Equal(t, "postgres://from-env", got)
}

func TestResolveDSNMissingEnvFails(t *testing.T) {
	_, err := Settings{DSNEnv: "SENSIBLE_PG_DSN_DOES_NOT_EXIST"}.resolveDSN()
	require.Error(t, err)
}

func TestResolveDSNDefaultsToSensiblePGDSN(t *testing.T) {
	t.Setenv(defaultDSNEnv, "postgres://from-default-env")
	got, err := Settings{}.resolveDSN()
	require.NoError(t, err)
	assert.Equal(t, "postgres://from-default-env", got)
}

func TestResolveDSNEmptyWithoutSensiblePGDSN(t *testing.T) {
	t.Setenv(defaultDSNEnv, "")
	_, err := Settings{}.resolveDSN()
	require.Error(t, err)
}

func TestRetention(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     map[string]interface{}
		want    time.Duration
		wantErr string
	}{
		{"unset is 90 days", nil, 90 * 24 * time.Hour, ""},
		{"empty is 90 days", map[string]interface{}{"retention": ""}, 90 * 24 * time.Hour, ""},
		{"zero keeps records", map[string]interface{}{"retention": "0"}, 0, ""},
		{"a duration", map[string]interface{}{"retention": "720h"}, 720 * time.Hour, ""},
		{"negative rejected", map[string]interface{}{"retention": "-1h"}, 0, "negative"},
		{"not a duration rejected", map[string]interface{}{"retention": "30d"}, 0, "not a duration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, err := parseSettings(tt.raw)
			require.NoError(t, err)
			got, err := s.retention(false)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.ErrorContains(t, s.validate(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.NoError(t, s.validate())
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRetentionOnATenantChosenDatabase(t *testing.T) {
	t.Parallel()

	own := Settings{DSN: "postgres://tenant.example.com/db"}
	got, err := own.retention(own.tenantChosen(true))
	require.NoError(t, err)
	assert.Zero(t, got, "unset retention deletes nothing from a tenant's own database")

	own.Retention = "720h"
	got, err = own.retention(own.tenantChosen(true))
	require.NoError(t, err)
	assert.Equal(t, 720*time.Hour, got, "a tenant's own retention applies")

	operator := Settings{}
	got, err = operator.retention(operator.tenantChosen(true))
	require.NoError(t, err)
	assert.Equal(t, 90*24*time.Hour, got, "a tenant exporter without a dsn writes to the operator's database")
}
