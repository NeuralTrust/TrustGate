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

package awsauth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func isolateAWSEnv(t *testing.T) {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

type fakeSTS struct {
	mu       sync.Mutex
	calls    int
	form     url.Values
	lifetime time.Duration
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.calls++
	f.form = r.PostForm
	n := f.calls
	f.mu.Unlock()

	expiration := time.Now().Add(f.lifetime).UTC().Format(time.RFC3339)
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>assumed-key-%d</AccessKeyId>
      <SecretAccessKey>assumed-secret</SecretAccessKey>
      <SessionToken>assumed-token</SessionToken>
      <Expiration>%s</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <Arn>test-assumed-role-user</Arn>
      <AssumedRoleUserId>test-user-id</AssumedRoleUserId>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>test-request</RequestId></ResponseMetadata>
</AssumeRoleResponse>`, n, expiration)
}

func (f *fakeSTS) snapshot() (int, url.Values) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.form
}

func startFakeSTS(t *testing.T, lifetime time.Duration) *fakeSTS {
	t.Helper()
	fake := &fakeSTS{lifetime: lifetime}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)
	return fake
}

func TestLoadConfig_StaticKeys(t *testing.T) {
	isolateAWSEnv(t)

	cfg, err := LoadConfig(context.Background(), Settings{
		Region:          "eu-west-1",
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		SessionToken:    "test-session-token",
	})
	require.NoError(t, err)
	assert.Equal(t, "eu-west-1", cfg.Region)

	creds, err := cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "test-access-key", creds.AccessKeyID)
	assert.Equal(t, "test-secret-key", creds.SecretAccessKey)
	assert.Equal(t, "test-session-token", creds.SessionToken)
}

func TestLoadConfig_PartialStaticKeysUseDefaultChain(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "env-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret-key")

	cfg, err := LoadConfig(context.Background(), Settings{
		Region:      "eu-west-1",
		AccessKeyID: "test-access-key",
	})
	require.NoError(t, err)

	creds, err := cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "env-access-key", creds.AccessKeyID)
}

func TestLoadConfig_AssumeRole(t *testing.T) {
	isolateAWSEnv(t)
	fake := startFakeSTS(t, time.Hour)

	cfg, err := LoadConfig(context.Background(), Settings{
		Region:          "eu-west-1",
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		RoleARN:         "test-role-arn-placeholder",
		ExternalID:      "test-external-id",
		SessionName:     "TestClientSession",
	})
	require.NoError(t, err)

	creds, err := cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "assumed-key-1", creds.AccessKeyID)
	assert.Equal(t, "assumed-token", creds.SessionToken)

	calls, form := fake.snapshot()
	assert.Equal(t, 1, calls)
	assert.Equal(t, "AssumeRole", form.Get("Action"))
	assert.Equal(t, "test-role-arn-placeholder", form.Get("RoleArn"))
	assert.Equal(t, "TestClientSession", form.Get("RoleSessionName"))
	assert.Equal(t, "test-external-id", form.Get("ExternalId"))

	_, err = cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	calls, _ = fake.snapshot()
	assert.Equal(t, 1, calls, "valid assumed credentials are cached")
}

func TestLoadConfig_AssumeRoleWithoutExternalID(t *testing.T) {
	isolateAWSEnv(t)
	fake := startFakeSTS(t, time.Hour)

	cfg, err := LoadConfig(context.Background(), Settings{
		Region:          "eu-west-1",
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		RoleARN:         "test-role-arn-placeholder",
		SessionName:     "TestClientSession",
	})
	require.NoError(t, err)

	_, err = cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	_, form := fake.snapshot()
	assert.False(t, form.Has("ExternalId"))
}

func TestLoadConfig_AssumedCredentialsRefreshInsideExpiryWindow(t *testing.T) {
	isolateAWSEnv(t)
	fake := startFakeSTS(t, credentialsExpiryWindow-time.Minute)

	cfg, err := LoadConfig(context.Background(), Settings{
		Region:          "eu-west-1",
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		RoleARN:         "test-role-arn-placeholder",
		SessionName:     "TestClientSession",
	})
	require.NoError(t, err)

	first, err := cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	second, err := cfg.Credentials.Retrieve(context.Background())
	require.NoError(t, err)

	calls, _ := fake.snapshot()
	assert.Equal(t, 2, calls)
	assert.Equal(t, "assumed-key-1", first.AccessKeyID)
	assert.Equal(t, "assumed-key-2", second.AccessKeyID)
}
