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

package config

import (
	"bytes"
	"encoding/base64"
	stderrors "errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/errors"
)

func minimumEnv(t *testing.T) {
	t.Helper()
	t.Setenv("POSTGRES_LOGIN", "")
	t.Setenv("POSTGRES_ROLE", "")
	t.Setenv("DB_HOST", "db.example")
	t.Setenv("DB_USER", "u")
	t.Setenv("DB_NAME", "n")
	t.Setenv("REDIS_HOST", "redis.example")
	t.Setenv("SERVER_SECRET_KEY", testSecretKey())
}

func testSecretKey() string { return strings.Repeat("s", serverSecretKeyMinLen) }

func TestLoadConfig_AppliesDefaults(t *testing.T) {
	minimumEnv(t)
	t.Setenv("ADMIN_PLATFORM_CLAIM_REQUIRED", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if !cfg.AdminM2M.PlatformClaimRequired {
		t.Error("a console token with neither tenant_id nor platform_admin must be rejected by default")
	}
	if cfg.Server.AdminPort != defaultServerAdminPort {
		t.Errorf("AdminPort default = %d, want %d", cfg.Server.AdminPort, defaultServerAdminPort)
	}
	if cfg.Server.ProxyPort != defaultServerProxyPort {
		t.Errorf("ProxyPort default = %d, want %d", cfg.Server.ProxyPort, defaultServerProxyPort)
	}
	if cfg.Logger.Level != slog.LevelInfo {
		t.Errorf("Logger.Level default = %v, want INFO", cfg.Logger.Level)
	}
	if cfg.Database.MinConns != defaultDBMinConns {
		t.Errorf("DB.MinConns default = %d, want %d", cfg.Database.MinConns, defaultDBMinConns)
	}
	if cfg.Database.MaxConns != defaultDBMaxConns {
		t.Errorf("DB.MaxConns default = %d, want %d", cfg.Database.MaxConns, defaultDBMaxConns)
	}
	if !cfg.MCPConnectRateLimit.Enabled {
		t.Error("MCP connect rate limit must default to enabled")
	}
	if cfg.MCPConnectRateLimit.SourceLimit != defaultMCPConnectRateLimitSource {
		t.Errorf("MCP source limit default = %d, want %d", cfg.MCPConnectRateLimit.SourceLimit, defaultMCPConnectRateLimitSource)
	}
	if cfg.MCPConnectRateLimit.ConsumerLimit != defaultMCPConnectRateLimitConsumer {
		t.Errorf("MCP consumer limit default = %d, want %d", cfg.MCPConnectRateLimit.ConsumerLimit, defaultMCPConnectRateLimitConsumer)
	}
	if cfg.MCPConnectRateLimit.Window != defaultMCPConnectRateLimitWindow {
		t.Errorf("MCP rate limit window default = %s, want %s", cfg.MCPConnectRateLimit.Window, defaultMCPConnectRateLimitWindow)
	}
	if len(cfg.MCPConnectRateLimit.TrustedProxyCIDRs) != 0 {
		t.Errorf("trusted proxy CIDRs default = %v, want empty", cfg.MCPConnectRateLimit.TrustedProxyCIDRs)
	}
	if cfg.Telemetry.ExportersFile != defaultTelemetryExportersFile {
		t.Errorf("Telemetry.ExportersFile default = %q, want %q", cfg.Telemetry.ExportersFile, defaultTelemetryExportersFile)
	}
	if cfg.Telemetry.ExportersMetadata != "" || cfg.Telemetry.ExportersRaw != "" {
		t.Errorf("Telemetry exporters env defaults = %q/%q, want empty", cfg.Telemetry.ExportersMetadata, cfg.Telemetry.ExportersRaw)
	}
	if cfg.Server.MCPOAuthPublicBaseURL != "" {
		t.Errorf("MCPOAuthPublicBaseURL default = %q, want empty", cfg.Server.MCPOAuthPublicBaseURL)
	}
}

func TestLoadConfig_MCPOAuthPublicBaseURL(t *testing.T) {
	minimumEnv(t)
	t.Setenv("MCP_OAUTH_PUBLIC_BASE_URL", "https://oauth.mcp.example.com/")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server.MCPOAuthPublicBaseURL != "https://oauth.mcp.example.com" {
		t.Fatalf("MCPOAuthPublicBaseURL = %q, want normalized origin", cfg.Server.MCPOAuthPublicBaseURL)
	}
}

func TestLoadConfig_MCPOAuthPublicBaseURLRejectsPath(t *testing.T) {
	minimumEnv(t)
	t.Setenv("MCP_OAUTH_PUBLIC_BASE_URL", "https://oauth.mcp.example.com/oauth")

	_, err := LoadConfig()
	if err == nil {
		t.Fatal("LoadConfig: want error for path in public base URL")
	}
	if !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Fatalf("error = %v, want ErrInvalidConfig", err)
	}
	if !strings.Contains(err.Error(), "MCP_OAUTH_PUBLIC_BASE_URL") {
		t.Fatalf("error = %v, want MCP_OAUTH_PUBLIC_BASE_URL mention", err)
	}
}

func TestLoadConfig_MCPOAuthPublicBaseURLRejectsNonHTTP(t *testing.T) {
	minimumEnv(t)
	t.Setenv("MCP_OAUTH_PUBLIC_BASE_URL", "ftp://oauth.mcp.example.com")

	_, err := LoadConfig()
	if err == nil {
		t.Fatal("LoadConfig: want error for non-http scheme")
	}
	if !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Fatalf("error = %v, want ErrInvalidConfig", err)
	}
}

func TestLoadConfig_MCPConnectRateLimitConfigured(t *testing.T) {
	minimumEnv(t)
	t.Setenv("MCP_CONNECT_RATE_LIMIT_ENABLED", "false")
	t.Setenv("MCP_CONNECT_RATE_LIMIT_SOURCE", "20")
	t.Setenv("MCP_CONNECT_RATE_LIMIT_CONSUMER", "200")
	t.Setenv("MCP_CONNECT_RATE_LIMIT_WINDOW", "2m")
	t.Setenv("MCP_CONNECT_TRUSTED_PROXY_CIDRS", "10.0.0.1/8, 2001:db8::/32")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	got := cfg.MCPConnectRateLimit
	if got.Enabled || got.SourceLimit != 20 || got.ConsumerLimit != 200 || got.Window != 2*time.Minute {
		t.Fatalf("MCP connect rate limit = %+v", got)
	}
	if len(got.TrustedProxyCIDRs) != 2 {
		t.Fatalf("trusted proxy CIDRs = %v, want two prefixes", got.TrustedProxyCIDRs)
	}
	if got.TrustedProxyCIDRs[0].String() != "10.0.0.0/8" || got.TrustedProxyCIDRs[1].String() != "2001:db8::/32" {
		t.Fatalf("trusted proxy CIDRs = %v, want canonical prefixes", got.TrustedProxyCIDRs)
	}
}

func TestLoadConfig_RejectsInvalidMCPConnectRateLimit(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "invalid enabled", key: "MCP_CONNECT_RATE_LIMIT_ENABLED", value: "yes"},
		{name: "zero source", key: "MCP_CONNECT_RATE_LIMIT_SOURCE", value: "0"},
		{name: "negative source", key: "MCP_CONNECT_RATE_LIMIT_SOURCE", value: "-1"},
		{name: "malformed source", key: "MCP_CONNECT_RATE_LIMIT_SOURCE", value: "ten"},
		{name: "zero consumer", key: "MCP_CONNECT_RATE_LIMIT_CONSUMER", value: "0"},
		{name: "negative window", key: "MCP_CONNECT_RATE_LIMIT_WINDOW", value: "-1s"},
		{name: "zero window", key: "MCP_CONNECT_RATE_LIMIT_WINDOW", value: "0s"},
		{name: "malformed window", key: "MCP_CONNECT_RATE_LIMIT_WINDOW", value: "minute"},
		{name: "invalid CIDR", key: "MCP_CONNECT_TRUSTED_PROXY_CIDRS", value: "10.0.0.0/8,invalid"},
		{name: "all IPv4 addresses", key: "MCP_CONNECT_TRUSTED_PROXY_CIDRS", value: "0.0.0.0/0"},
		{name: "all IPv6 addresses", key: "MCP_CONNECT_TRUSTED_PROXY_CIDRS", value: "::/0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv(tc.key, tc.value)

			_, err := LoadConfig()
			if err == nil || !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error %q must be ErrInvalidConfig naming %s", err, tc.key)
			}
		})
	}
}

func TestGetTelemetryConfig_ExportersEnv(t *testing.T) {
	t.Setenv("TELEMETRY_EXPORTERS_METADATA", `[{"name":"metadata-otlp","type":"otlp"}]`)
	t.Setenv("TELEMETRY_EXPORTERS_RAW", `[{"name":"raw-otlp","type":"otlp"}]`)
	cfg := getTelemetryConfig()
	if cfg.ExportersMetadata != `[{"name":"metadata-otlp","type":"otlp"}]` {
		t.Errorf("ExportersMetadata = %q", cfg.ExportersMetadata)
	}
	if cfg.ExportersRaw != `[{"name":"raw-otlp","type":"otlp"}]` {
		t.Errorf("ExportersRaw = %q", cfg.ExportersRaw)
	}
}

func TestGetTelemetryConfig_EmptyExportersFileDisablesDefault(t *testing.T) {
	t.Setenv("TELEMETRY_EXPORTERS_FILE", "")
	cfg := getTelemetryConfig()
	if cfg.ExportersFile != "" {
		t.Errorf("ExportersFile = %q, want empty so env tokens are used", cfg.ExportersFile)
	}
}

func TestGetTelemetryConfig_UnsetExportersFileUsesDefault(t *testing.T) {
	t.Setenv("TELEMETRY_EXPORTERS_FILE", defaultTelemetryExportersFile)
	if err := os.Unsetenv("TELEMETRY_EXPORTERS_FILE"); err != nil {
		t.Fatalf("unset TELEMETRY_EXPORTERS_FILE: %v", err)
	}
	cfg := getTelemetryConfig()
	if cfg.ExportersFile != defaultTelemetryExportersFile {
		t.Errorf("ExportersFile = %q, want %q", cfg.ExportersFile, defaultTelemetryExportersFile)
	}
}

func TestGetFirewallComplexityConfig(t *testing.T) {
	t.Setenv("FIREWALL_BASE_URL", "https://firewall.example")
	t.Setenv("FIREWALL_SECRET_KEY", "signing-secret")
	cfg := getFirewallComplexityConfig()
	if cfg.BaseURL != "https://firewall.example" {
		t.Errorf("BaseURL = %q, want %q", cfg.BaseURL, "https://firewall.example")
	}
	if cfg.SecretKey != "signing-secret" {
		t.Errorf("SecretKey = %q, want configured value", cfg.SecretKey)
	}
	if cfg.Timeout != 30*time.Second {
		t.Errorf("Timeout = %s, want 30s", cfg.Timeout)
	}
}

func TestGetModelArmorConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv("MODEL_ARMOR_BASE_URL", "")
		if err := os.Unsetenv("MODEL_ARMOR_BASE_URL"); err != nil {
			t.Fatalf("unset MODEL_ARMOR_BASE_URL: %v", err)
		}
		if err := os.Unsetenv("MODEL_ARMOR_TIMEOUT"); err != nil {
			t.Fatalf("unset MODEL_ARMOR_TIMEOUT: %v", err)
		}
		t.Setenv("MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY", "")
		cfg := getModelArmorConfig()
		if !cfg.AllowAmbientIdentity {
			t.Error("AllowAmbientIdentity must default to true: hybrid and self-hosted gateways set nothing")
		}
		if cfg.BaseURL != "" {
			t.Errorf("BaseURL = %q, want empty so the client derives the regional host per call", cfg.BaseURL)
		}
		if cfg.Timeout != defaultModelArmorTimeout {
			t.Errorf("Timeout = %s, want default %s", cfg.Timeout, defaultModelArmorTimeout)
		}
	})

	t.Run("explicit values", func(t *testing.T) {
		t.Setenv("MODEL_ARMOR_BASE_URL", "https://modelarmor.example.internal")
		t.Setenv("MODEL_ARMOR_TIMEOUT", "5s")
		t.Setenv("MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY", "false")
		cfg := getModelArmorConfig()
		if cfg.AllowAmbientIdentity {
			t.Error("AllowAmbientIdentity = true, want false")
		}
		if cfg.BaseURL != "https://modelarmor.example.internal" {
			t.Errorf("BaseURL = %q, want %q", cfg.BaseURL, "https://modelarmor.example.internal")
		}
		if cfg.Timeout != 5*time.Second {
			t.Errorf("Timeout = %s, want 5s", cfg.Timeout)
		}
	})
}

func TestGetProviderConfig_ResponseHeaderTimeout(t *testing.T) {
	tests := []struct {
		name           string
		requestTimeout string
		headerTimeout  string
		wantRequest    time.Duration
		wantHeader     time.Duration
	}{
		{
			name:        "both unset fall back to defaults",
			wantRequest: defaultProviderRequestTimeout,
			wantHeader:  defaultProviderRequestTimeout,
		},
		{
			name:           "header timeout tracks request timeout when unset",
			requestTimeout: "300s",
			wantRequest:    300 * time.Second,
			wantHeader:     300 * time.Second,
		},
		{
			name:           "explicit header timeout wins",
			requestTimeout: "300s",
			headerTimeout:  "45s",
			wantRequest:    300 * time.Second,
			wantHeader:     45 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PROVIDER_REQUEST_TIMEOUT", tc.requestTimeout)
			t.Setenv("PROVIDER_RESPONSE_HEADER_TIMEOUT", tc.headerTimeout)

			cfg := getProviderConfig()

			if cfg.RequestTimeout != tc.wantRequest {
				t.Errorf("RequestTimeout = %s, want %s", cfg.RequestTimeout, tc.wantRequest)
			}
			if cfg.ResponseHeaderTimeout != tc.wantHeader {
				t.Errorf("ResponseHeaderTimeout = %s, want %s", cfg.ResponseHeaderTimeout, tc.wantHeader)
			}
		})
	}
}

func TestLoadConfig_PostgresLoginModes(t *testing.T) {
	tests := []struct {
		name, login, password, sslMode, wantPassword string
		wantLogin                                    PostgresLogin
	}{
		{name: "blank defaults to default", wantLogin: PostgresLoginDefault, wantPassword: defaultDBPassword},
		{name: "whitespace defaults to default", login: " \t ", wantLogin: PostgresLoginDefault, wantPassword: defaultDBPassword},
		{name: "default is trimmed and lowercased", login: " DeFaUlT ", wantLogin: PostgresLoginDefault, wantPassword: defaultDBPassword},
		{name: "default preserves configured password", login: "default", password: "configured-password", wantLogin: PostgresLoginDefault, wantPassword: "configured-password"},
		{name: "aws is normalized and drops configured password", login: " AwS ", password: "configured-password", sslMode: "require", wantLogin: PostgresLoginAWS},
		{name: "azure is normalized and drops configured password", login: " AzUrE ", password: "configured-password", sslMode: "require", wantLogin: PostgresLoginAzure},
		{name: "gcp is normalized and drops configured password", login: " GcP ", password: "configured-password", sslMode: "verify-ca", wantLogin: PostgresLoginGCP},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv("POSTGRES_LOGIN", tc.login)
			t.Setenv("DB_PASSWORD", tc.password)
			t.Setenv("DB_SSL_MODE", tc.sslMode)
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Database.Login != tc.wantLogin || cfg.Database.Password != tc.wantPassword {
				t.Errorf("database login/password = %q/%q, want %q/%q", cfg.Database.Login, cfg.Database.Password, tc.wantLogin, tc.wantPassword)
			}
		})
	}
}

func TestLoadConfig_RejectsInvalidPostgresLogin(t *testing.T) {
	for name, dbLess := range map[string]bool{"postgres graph": false, "DB-less graph": true} {
		t.Run(name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv("POSTGRES_LOGIN", " unsupported ")
			if dbLess {
				t.Setenv("CONFIG_SYNC_DATA_PLANE_ENABLED", "true")
				t.Setenv("CONFIG_SYNC_TOKEN", "config-sync-token")
				t.Setenv("CONFIG_SYNC_GRPC_ENDPOINT", "control.example:8083")
				t.Setenv("CONFIG_SYNC_LKG_KEY", aes256Key())
			}
			_, err := LoadConfig()
			if err == nil || !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "POSTGRES_LOGIN") {
				t.Fatalf("error %q must be ErrInvalidConfig naming POSTGRES_LOGIN", err)
			}
		})
	}
}

func TestNormalizeRedisLogin(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{name: "empty defaults to default", in: "", want: redisLoginDefault},
		{name: "whitespace defaults to default", in: " \t ", want: redisLoginDefault},
		{name: "default is trimmed and lowercased", in: " DeFaUlT ", want: redisLoginDefault},
		{name: "aws is trimmed and lowercased", in: " AWS ", want: redisLoginAWS},
		{name: "unknown is preserved for validation", in: " iam ", want: "iam"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeRedisLogin(tc.in); got != tc.want {
				t.Errorf("normalizeRedisLogin(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestLoadConfig_RedisLoginModes(t *testing.T) {
	tests := []struct {
		name, login, password, wantLogin, wantPassword string
		awsExtras                                      bool
	}{
		{name: "blank defaults to default and preserves password", password: "configured-password", wantLogin: redisLoginDefault, wantPassword: "configured-password"},
		{name: "whitespace defaults to default", login: " \t ", password: "configured-password", wantLogin: redisLoginDefault, wantPassword: "configured-password"},
		{name: "default is trimmed and lowercased", login: " DeFaUlT ", wantLogin: redisLoginDefault},
		{name: "aws is normalized and drops configured password", login: " AwS ", password: "configured-password", wantLogin: redisLoginAWS, awsExtras: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv("REDIS_LOGIN", tc.login)
			t.Setenv("REDIS_PASSWORD", tc.password)
			if tc.awsExtras {
				t.Setenv("REDIS_TLS_ENABLED", "true")
				t.Setenv("REDIS_CACHE_NAME", "cache.example")
				t.Setenv("REDIS_USERNAME", "rbac-user")
			}
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Redis.Login != tc.wantLogin || cfg.Redis.Password != tc.wantPassword {
				t.Errorf("redis login/password = %q/%q, want %q/%q", cfg.Redis.Login, cfg.Redis.Password, tc.wantLogin, tc.wantPassword)
			}
		})
	}
}

func redisAWSValid() *Config {
	cfg := postgresValid()
	cfg.Redis = RedisConfig{
		Login:      redisLoginAWS,
		Host:       "r",
		Password:   "static-password",
		TLSEnabled: true,
		CacheName:  "cache.example",
		Username:   "rbac-user",
	}
	return cfg
}

func TestValidate_RedisAWSGatePasses(t *testing.T) {
	cfg := redisAWSValid()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("aws redis config should validate: %v", err)
	}
	if cfg.Redis.Password != "" {
		t.Errorf("Redis.Password = %q, want blanked on aws login", cfg.Redis.Password)
	}
}

func TestValidate_RedisAWSGateRejects(t *testing.T) {
	tests := []struct {
		name, wantContains string
		mut                func(c *Config)
	}{
		{"invalid login", "REDIS_LOGIN", func(c *Config) { c.Redis.Login = "iam" }},
		{"tls disabled", "REDIS_TLS_ENABLED", func(c *Config) { c.Redis.TLSEnabled = false }},
		{"empty cache name", "REDIS_CACHE_NAME", func(c *Config) { c.Redis.CacheName = "" }},
		{"empty username", "REDIS_USERNAME", func(c *Config) { c.Redis.Username = "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := redisAWSValid()
			tc.mut(cfg)
			err := cfg.Validate()
			if err == nil || !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.wantContains) {
				t.Fatalf("error %q must be ErrInvalidConfig naming %s", err, tc.wantContains)
			}
		})
	}
}

func TestLoadConfig_RedisKeyScope(t *testing.T) {
	minimumEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Redis.KeyScope != "" {
		t.Errorf("Redis.KeyScope = %q, want empty by default", cfg.Redis.KeyScope)
	}

	t.Setenv("REDIS_KEY_SCOPE", " dp-acme ")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Redis.KeyScope != "dp-acme" {
		t.Errorf("Redis.KeyScope = %q, want %q", cfg.Redis.KeyScope, "dp-acme")
	}
}

func TestValidate_RedisKeyScopeRejectsUnsafeValues(t *testing.T) {
	for _, scope := range []string{"dp{acme}", "dp:acme", "dp-*"} {
		t.Run(scope, func(t *testing.T) {
			cfg := redisAWSValid()
			cfg.Redis.KeyScope = scope
			err := cfg.Validate()
			if err == nil || !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "REDIS_KEY_SCOPE") {
				t.Fatalf("error %q must be ErrInvalidConfig naming REDIS_KEY_SCOPE", err)
			}
		})
	}
}

func TestLoadConfig_RedisGCPLogin(t *testing.T) {
	minimumEnv(t)
	t.Setenv("REDIS_LOGIN", " GcP ")
	t.Setenv("REDIS_PASSWORD", "configured-password")
	t.Setenv("REDIS_TLS_ENABLED", "true")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Redis.Login != redisLoginGCP || cfg.Redis.Password != "" {
		t.Errorf("redis login/password = %q/%q, want %q with the password dropped", cfg.Redis.Login, cfg.Redis.Password, redisLoginGCP)
	}
}

func TestValidate_RedisGCPLogin(t *testing.T) {
	t.Run("passes with TLS and needs no username or cache name", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Redis = RedisConfig{Login: redisLoginGCP, Host: "r", Password: "static-password", TLSEnabled: true}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("gcp redis config should validate: %v", err)
		}
		if cfg.Redis.Password != "" {
			t.Errorf("Redis.Password = %q, want blanked on gcp login", cfg.Redis.Password)
		}
	})
	t.Run("requires TLS", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Redis = RedisConfig{Login: redisLoginGCP, Host: "r"}
		err := cfg.Validate()
		if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "REDIS_TLS_ENABLED") || !strings.Contains(err.Error(), redisLoginGCP) {
			t.Fatalf("error %v must be ErrInvalidConfig naming REDIS_TLS_ENABLED and gcp", err)
		}
	})
	t.Run("rejects a username", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Redis = RedisConfig{Login: redisLoginGCP, Host: "r", Username: "default", TLSEnabled: true}
		err := cfg.Validate()
		if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "REDIS_USERNAME") {
			t.Fatalf("error %v must be ErrInvalidConfig naming REDIS_USERNAME", err)
		}
	})
}

func TestLoadConfig_RedisUnsetKeepsStandaloneDefaults(t *testing.T) {
	minimumEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Redis.Cluster || cfg.Redis.TLSCAFile != "" || cfg.Redis.DB != defaultRedisDB {
		t.Errorf("redis defaults changed: %+v", cfg.Redis)
	}
	if cfg.SemanticCache.VectorStore != defaultSemanticCacheVectorStore {
		t.Errorf("SemanticCache.VectorStore = %q, want %q", cfg.SemanticCache.VectorStore, defaultSemanticCacheVectorStore)
	}
}

func TestLoadConfig_RedisCluster(t *testing.T) {
	tests := []struct {
		name, db, store, wantStore, wantErr string
		dbSet, storeSet                     bool
		wantDB                              int
	}{
		{name: "unset db resolves to 0 and the store to in_memory", wantDB: 0, wantStore: "in_memory"},
		{name: "explicit db 0", db: "0", dbSet: true, wantDB: 0, wantStore: "in_memory"},
		{name: "explicit non-zero db is rejected", db: "3", dbSet: true, wantErr: "REDIS_DB"},
		{name: "explicit redis store is rejected", store: "redis", storeSet: true, wantErr: "SEMANTIC_CACHE_VECTOR_STORE"},
		{name: "mixed-case redis store is rejected", store: " Redis ", storeSet: true, wantErr: "SEMANTIC_CACHE_VECTOR_STORE"},
		{name: "explicit pgvector store is kept", store: "pgvector", storeSet: true, wantStore: "pgvector"},
		{name: "explicit in_memory store is kept", store: "in_memory", storeSet: true, wantStore: "in_memory"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv("REDIS_CLUSTER", "true")
			if tc.dbSet {
				t.Setenv("REDIS_DB", tc.db)
			}
			if tc.storeSet {
				t.Setenv("SEMANTIC_CACHE_VECTOR_STORE", tc.store)
			}
			cfg, err := LoadConfig()
			if tc.wantErr != "" {
				if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "REDIS_CLUSTER") {
					t.Fatalf("error %v must be ErrInvalidConfig naming %s and REDIS_CLUSTER", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if !cfg.Redis.Cluster || cfg.Redis.DB != tc.wantDB || cfg.SemanticCache.VectorStore != tc.wantStore {
				t.Errorf("cluster=%t db=%d store=%q, want true/%d/%q", cfg.Redis.Cluster, cfg.Redis.DB, cfg.SemanticCache.VectorStore, tc.wantDB, tc.wantStore)
			}
		})
	}
}

func TestValidate_RedisClusterResolvesAnEmptyVectorStore(t *testing.T) {
	cfg := postgresValid()
	cfg.Redis = RedisConfig{Host: "r", Cluster: true}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cluster config should validate: %v", err)
	}
	if cfg.SemanticCache.VectorStore != defaultClusterSemanticCacheVectorStore {
		t.Errorf("SemanticCache.VectorStore = %q, want %q", cfg.SemanticCache.VectorStore, defaultClusterSemanticCacheVectorStore)
	}
}

func TestValidate_RedisTLSCAFile(t *testing.T) {
	tests := []struct {
		name, wantErr string
		redis         RedisConfig
	}{
		{name: "with TLS", redis: RedisConfig{Host: "r", TLSEnabled: true, TLSCAFile: "/etc/redis/ca.pem"}},
		{name: "without TLS", redis: RedisConfig{Host: "r", TLSCAFile: "/etc/redis/ca.pem"}, wantErr: "REDIS_TLS_ENABLED"},
		{name: "with insecure verify", redis: RedisConfig{Host: "r", TLSEnabled: true, TLSInsecureVerify: true, TLSCAFile: "/etc/redis/ca.pem"}, wantErr: "REDIS_TLS_INSECURE_VERIFY"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := postgresValid()
			cfg.Redis = tc.redis
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected validation error: %v", err)
				}
				return
			}
			if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "REDIS_TLS_CA_FILE") {
				t.Fatalf("error %v must be ErrInvalidConfig naming REDIS_TLS_CA_FILE and %s", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfig_RedisTLSCAFile(t *testing.T) {
	minimumEnv(t)
	t.Setenv("REDIS_TLS_ENABLED", "true")
	t.Setenv("REDIS_TLS_CA_FILE", " /etc/redis/ca.pem ")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Redis.TLSCAFile != "/etc/redis/ca.pem" {
		t.Errorf("Redis.TLSCAFile = %q, want trimmed path", cfg.Redis.TLSCAFile)
	}
}

func TestValidate_RedisDefaultPreservesPassword(t *testing.T) {
	cfg := postgresValid()
	cfg.Redis = RedisConfig{Login: redisLoginDefault, Host: "r", Password: "static-password"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default redis config should validate: %v", err)
	}
	if cfg.Redis.Password != "static-password" {
		t.Errorf("Redis.Password = %q, want preserved on default login", cfg.Redis.Password)
	}
	if cfg.Redis.Username != "" {
		t.Errorf("Redis.Username = %q, want empty allowed on default login", cfg.Redis.Username)
	}
}

func TestLoadConfig_EnvOverridesDefault(t *testing.T) {
	minimumEnv(t)
	t.Setenv("SERVER_ADMIN_PORT", "9090")
	t.Setenv("DB_MAX_CONNS", "50")
	t.Setenv("LOG_LEVEL", "DEBUG")
	t.Setenv("MCP_EXTRA_BASE_DOMAINS", "a.example,b.example, c.example ")
	t.Setenv("AGENT_BASE_DOMAIN", "agents.example")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server.AdminPort != 9090 {
		t.Errorf("AdminPort = %d, want 9090", cfg.Server.AdminPort)
	}
	if cfg.Database.MaxConns != 50 {
		t.Errorf("DB.MaxConns = %d, want 50", cfg.Database.MaxConns)
	}
	if cfg.Logger.Level != slog.LevelDebug {
		t.Errorf("Logger.Level = %v, want DEBUG", cfg.Logger.Level)
	}
	if got, want := len(cfg.Server.MCPExtraBaseDomains), 3; got != want {
		t.Fatalf("Server.MCPExtraBaseDomains len = %d, want %d", got, want)
	}
	if cfg.Server.MCPExtraBaseDomains[2] != "c.example" {
		t.Errorf("Server.MCPExtraBaseDomains[2] = %q, want trimmed %q", cfg.Server.MCPExtraBaseDomains[2], "c.example")
	}
	if cfg.Server.AgentBaseDomain != "agents.example" {
		t.Errorf("Server.AgentBaseDomain = %q, want agents.example", cfg.Server.AgentBaseDomain)
	}
}

func TestLoadConfig_DurationOverride(t *testing.T) {
	minimumEnv(t)
	t.Setenv("DB_MAX_CONN_LIFETIME", "2h30m")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if want := 2*time.Hour + 30*time.Minute; cfg.Database.MaxConnLifetime != want {
		t.Errorf("MaxConnLifetime = %v, want %v", cfg.Database.MaxConnLifetime, want)
	}
}

func TestLoadConfig_InvalidIntFallsBack(t *testing.T) {
	minimumEnv(t)
	t.Setenv("SERVER_ADMIN_PORT", "not-a-number")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server.AdminPort != defaultServerAdminPort {
		t.Errorf("AdminPort fell back to %d, want %d", cfg.Server.AdminPort, defaultServerAdminPort)
	}
}

func TestLoadConfig_CORSDefaultsAndOverride(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got, want := cfg.CORS.AllowOrigins, []string{"*"}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("default CORS.AllowOrigins = %v, want %v", got, want)
	}
	if cfg.CORS.AllowCredentials {
		t.Errorf("default CORS.AllowCredentials = true, want false")
	}

	t.Setenv("CORS_ALLOW_ORIGINS", "https://app.example, https://admin.example")
	t.Setenv("CORS_ALLOW_CREDENTIALS", "true")
	t.Setenv("CORS_MAX_AGE", "3600")

	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig with overrides: %v", err)
	}
	if got, want := len(cfg.CORS.AllowOrigins), 2; got != want {
		t.Fatalf("CORS.AllowOrigins len = %d, want %d", got, want)
	}
	if cfg.CORS.AllowOrigins[1] != "https://admin.example" {
		t.Errorf("CORS.AllowOrigins[1] = %q, want trimmed %q", cfg.CORS.AllowOrigins[1], "https://admin.example")
	}
	if !cfg.CORS.AllowCredentials {
		t.Errorf("CORS.AllowCredentials = false, want true")
	}
	if cfg.CORS.MaxAge != "3600" {
		t.Errorf("CORS.MaxAge = %q, want %q", cfg.CORS.MaxAge, "3600")
	}
}

func TestLoadConfig_B1RuntimeDefaultsAndOverrides(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Redis.TLSEnabled {
		t.Errorf("Redis.TLSEnabled default = true, want false")
	}
	if cfg.Redis.Username != "" {
		t.Errorf("Redis.Username default = %q, want empty", cfg.Redis.Username)
	}
	if cfg.Telemetry.ExportersFile != defaultTelemetryExportersFile {
		t.Errorf("Telemetry.ExportersFile = %q, want %q", cfg.Telemetry.ExportersFile, defaultTelemetryExportersFile)
	}
	if cfg.Telemetry.OpsMetricsEnabled {
		t.Errorf("Telemetry.OpsMetricsEnabled default = true, want false")
	}
	if cfg.Metrics.QueueSize != defaultMetricsQueueSize {
		t.Errorf("Metrics.QueueSize = %d, want %d", cfg.Metrics.QueueSize, defaultMetricsQueueSize)
	}
	if cfg.Upstream.Timeout != defaultUpstreamTimeout {
		t.Errorf("Upstream.Timeout = %v, want %v", cfg.Upstream.Timeout, defaultUpstreamTimeout)
	}
	if cfg.Provider.MaxRetries != defaultProviderMaxRetries {
		t.Errorf("Provider.MaxRetries = %d, want %d", cfg.Provider.MaxRetries, defaultProviderMaxRetries)
	}

	if cfg.BedrockNative != (BedrockNativeConfig{
		LookupWait: 1500 * time.Millisecond, ToolHold: 30 * time.Second, MaxResponseBytes: 32 << 20,
		ResolverMaxInFlight: 8, ResolverMaxPerRegistry: 2, ResolverCacheEntries: 2048,
		ResolverResolvedTTL: 6 * time.Hour, ResolverUnresolvedTTL: 5 * time.Minute, ResolverControlPlaneTimeout: 10 * time.Second,
	}) {
		t.Errorf("BedrockNative defaults changed: %+v", cfg.BedrockNative)
	}

	t.Setenv("BEDROCK_NATIVE_LOOKUP_WAIT", "2s")
	t.Setenv("BEDROCK_NATIVE_TOOL_HOLD", "10s")
	t.Setenv("BEDROCK_MODEL_RESOLVER_MAX_PER_REGISTRY", "4")
	t.Setenv("REDIS_TLS_ENABLED", "true")
	t.Setenv("REDIS_TLS_INSECURE_VERIFY", "true")
	t.Setenv("REDIS_USERNAME", "cacheuser")
	t.Setenv("TELEMETRY_ENABLE_PLUGIN_TRACES", "false")
	t.Setenv("METRICS_QUEUE_SIZE", "42")
	t.Setenv("METRICS_WORKER_COUNT", "3")
	t.Setenv("METRICS_FLUSH_INTERVAL", "250ms")
	t.Setenv("UPSTREAM_TIMEOUT", "12s")
	t.Setenv("UPSTREAM_ERROR_PASSTHROUGH", "false")
	t.Setenv("PROVIDER_REQUEST_TIMEOUT", "9s")
	t.Setenv("PROVIDER_MAX_RETRIES", "5")

	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig with overrides: %v", err)
	}
	if !cfg.Redis.TLSEnabled || !cfg.Redis.TLSInsecureVerify {
		t.Errorf("Redis TLS override not applied: %+v", cfg.Redis)
	}
	if cfg.Redis.Username != "cacheuser" {
		t.Errorf("Redis.Username override = %q, want %q", cfg.Redis.Username, "cacheuser")
	}
	if cfg.Telemetry.EnablePluginTraces {
		t.Errorf("Telemetry override not applied: %+v", cfg.Telemetry)
	}
	if cfg.Metrics.QueueSize != 42 || cfg.Metrics.WorkerCount != 3 || cfg.Metrics.FlushInterval != 250*time.Millisecond {
		t.Errorf("Metrics override not applied: %+v", cfg.Metrics)
	}
	if cfg.Upstream.Timeout != 12*time.Second || cfg.Upstream.ErrorPassthrough {
		t.Errorf("Upstream override not applied: %+v", cfg.Upstream)
	}
	if cfg.Provider.RequestTimeout != 9*time.Second || cfg.Provider.MaxRetries != 5 {
		t.Errorf("Provider override not applied: %+v", cfg.Provider)
	}
	if cfg.BedrockNative.LookupWait != 2*time.Second || cfg.BedrockNative.ToolHold != 10*time.Second || cfg.BedrockNative.ResolverMaxPerRegistry != 4 {
		t.Errorf("BedrockNative override not applied: %+v", cfg.BedrockNative)
	}
}

func TestBedrockNativeConfig_ValidateRefusesNegativeDurations(t *testing.T) {
	for name, mutate := range map[string]func(*BedrockNativeConfig){
		"lookup wait": func(c *BedrockNativeConfig) { c.LookupWait = -1 },
		"tool hold":   func(c *BedrockNativeConfig) { c.ToolHold = -1 },
		"resolved":    func(c *BedrockNativeConfig) { c.ResolverResolvedTTL = -1 },
		"unresolved":  func(c *BedrockNativeConfig) { c.ResolverUnresolvedTTL = -1 },
		"timeout":     func(c *BedrockNativeConfig) { c.ResolverControlPlaneTimeout = -1 },
	} {
		c := DefaultBedrockNative()
		mutate(&c)
		if err := c.validate(); err == nil {
			t.Errorf("%s: a negative duration was accepted", name)
		}
	}
	if err := DefaultBedrockNative().validate(); err != nil {
		t.Errorf("the defaults are invalid: %v", err)
	}
}

func TestLoadConfig_BedrockNativeLimitsMustNotBeNegative(t *testing.T) {
	for _, key := range []string{
		"BEDROCK_MODEL_RESOLVER_MAX_IN_FLIGHT", "BEDROCK_MODEL_RESOLVER_MAX_PER_REGISTRY", "BEDROCK_MODEL_RESOLVER_CACHE_ENTRIES",
	} {
		t.Run(key, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv(key, "-1")
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("%s=-1 was accepted", key)
			}
		})
	}
}

func TestLoadConfig_OTLPDefaultsAndOverrides(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Telemetry.OTLP.Endpoint != "" {
		t.Errorf("OTLP.Endpoint default = %q, want empty", cfg.Telemetry.OTLP.Endpoint)
	}
	if cfg.Telemetry.OTLP.Protocol != "http/protobuf" {
		t.Errorf("OTLP.Protocol default = %q, want http/protobuf", cfg.Telemetry.OTLP.Protocol)
	}
	if cfg.Telemetry.OTLP.Timeout != 0 {
		t.Errorf("OTLP.Timeout default = %v, want 0", cfg.Telemetry.OTLP.Timeout)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4317")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "authorization=Bearer x,team=core")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "15000")
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")

	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig with OTLP overrides: %v", err)
	}
	otlp := cfg.Telemetry.OTLP
	if otlp.Endpoint != "collector:4317" {
		t.Errorf("OTLP.Endpoint = %q", otlp.Endpoint)
	}
	if otlp.Protocol != "http/protobuf" {
		t.Errorf("OTLP.Protocol = %q", otlp.Protocol)
	}
	if otlp.Timeout != 15*time.Second {
		t.Errorf("OTLP.Timeout = %v, want 15s", otlp.Timeout)
	}
	if !otlp.Insecure {
		t.Errorf("OTLP.Insecure = false, want true")
	}
	if otlp.Compression != "gzip" {
		t.Errorf("OTLP.Compression = %q", otlp.Compression)
	}
	if otlp.Headers["authorization"] != "Bearer x" || otlp.Headers["team"] != "core" {
		t.Errorf("OTLP.Headers = %v", otlp.Headers)
	}
}

func TestParseOTLPHeaders(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want map[string]string
	}{
		{"empty", "", nil},
		{"single", "a=1", map[string]string{"a": "1"}},
		{"multi with spaces", " a = 1 , b=2 ", map[string]string{"a": "1", "b": "2"}},
		{"skips malformed", "a=1,noequals,=novalue,b=2", map[string]string{"a": "1", "b": "2"}},
		{"empty value kept", "a=", map[string]string{"a": ""}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseOTLPHeaders(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("parseOTLPHeaders(%q) = %v, want %v", tc.raw, got, tc.want)
			}
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("key %q = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestGetOTLPTimeout(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{"unset", "", 0},
		{"milliseconds", "15000", 15 * time.Second},
		{"go duration", "5s", 5 * time.Second},
		{"zero", "0", 0},
		{"negative ms", "-5", 0},
		{"garbage", "abc", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", tc.value)
			if got := getOTLPTimeout(); got != tc.want {
				t.Errorf("getOTLPTimeout(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestLoadConfig_TrustGuardDefaults(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.TrustGuard.BaseURL != "" {
		t.Errorf("TrustGuard.BaseURL default = %q, want empty", cfg.TrustGuard.BaseURL)
	}
	if cfg.TrustGuard.Timeout != defaultTrustGuardTimeout {
		t.Errorf("TrustGuard.Timeout default = %v, want %v", cfg.TrustGuard.Timeout, defaultTrustGuardTimeout)
	}
}

func TestLoadConfig_TrustGuardEnvOverrides(t *testing.T) {
	minimumEnv(t)
	t.Setenv("TRUSTGUARD_BASE_URL", "https://guard.example")
	t.Setenv("TRUSTGUARD_TIMEOUT", "30s")
	t.Setenv("TRUSTGUARD_CLIENT_ID", "tgc_gateway")
	t.Setenv("TRUSTGUARD_CLIENT_SECRET", "super-secret")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.TrustGuard.BaseURL != "https://guard.example" {
		t.Errorf("TrustGuard.BaseURL = %q, want %q", cfg.TrustGuard.BaseURL, "https://guard.example")
	}
	if cfg.TrustGuard.Timeout != 30*time.Second {
		t.Errorf("TrustGuard.Timeout = %v, want %v", cfg.TrustGuard.Timeout, 30*time.Second)
	}
	if cfg.TrustGuard.ClientID != "tgc_gateway" {
		t.Errorf("TrustGuard.ClientID = %q, want %q", cfg.TrustGuard.ClientID, "tgc_gateway")
	}
	if cfg.TrustGuard.ClientSecret != "super-secret" {
		t.Errorf("TrustGuard.ClientSecret = %q, want %q", cfg.TrustGuard.ClientSecret, "super-secret")
	}
}

func TestLoadConfig_TrustGuardMalformedTimeoutFallsBack(t *testing.T) {
	minimumEnv(t)
	t.Setenv("TRUSTGUARD_TIMEOUT", "not-a-duration")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.TrustGuard.Timeout != defaultTrustGuardTimeout {
		t.Errorf("TrustGuard.Timeout fell back to %v, want %v", cfg.TrustGuard.Timeout, defaultTrustGuardTimeout)
	}
}

func TestLoadConfig_TrustGuardIgnoresV2Settings(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	minimumEnv(t)
	t.Setenv("TRUSTGUARD_BASE_URL", "https://guard.example")
	t.Setenv("TRUSTGUARD_TIMEOUT", "7s")
	t.Setenv("TRUSTGUARD_CLIENT_ID", "tgc_platform")
	t.Setenv("TRUSTGUARD_CLIENT_SECRET", "platform-secret")
	t.Setenv("TRUSTGUARD_V2_BASE_URL", "https://v2.example")
	t.Setenv("TRUSTGUARD_V2_TIMEOUT", "2s")
	t.Setenv("TRUSTGUARD_V2_CLIENT_ID", "other-id")
	t.Setenv("TRUSTGUARD_V2_CLIENT_SECRET", "other-secret")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	want := TrustGuardConfig{
		BaseURL:      "https://guard.example",
		Timeout:      7 * time.Second,
		ClientID:     "tgc_platform",
		ClientSecret: "platform-secret",
	}
	if cfg.TrustGuard != want {
		t.Errorf("TrustGuard = %+v, want %+v", cfg.TrustGuard, want)
	}
	out := buf.String()
	for _, name := range []string{"TRUSTGUARD_V2_BASE_URL", "TRUSTGUARD_V2_TIMEOUT", "TRUSTGUARD_V2_CLIENT_ID", "TRUSTGUARD_V2_CLIENT_SECRET"} {
		if !strings.Contains(out, "env="+name) {
			t.Errorf("log = %q, want a warning for %s", out, name)
		}
	}
	if strings.Contains(out, "other-secret") {
		t.Errorf("log = %q, must not print the secret", out)
	}
}

func TestLoadConfig_TrustGuardWarnsOnRemovedShadowSettings(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	minimumEnv(t)
	t.Setenv("TRUSTGUARD_V2_SHADOW", "all")
	t.Setenv("TRUSTGUARD_V2_GATEWAYS", "")
	if _, err := LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "env=TRUSTGUARD_V2_SHADOW") {
		t.Errorf("log = %q, want a warning for TRUSTGUARD_V2_SHADOW", out)
	}
	if strings.Contains(out, "env=TRUSTGUARD_V2_GATEWAYS") {
		t.Errorf("log = %q, want no warning for an empty TRUSTGUARD_V2_GATEWAYS", out)
	}
}

func valid() *Config {
	return &Config{
		Server:   validServer(),
		Database: DatabaseConfig{Host: "db", User: "u", Name: "n"},
		Redis:    RedisConfig{Host: "r"},
	}
}

func validServer() ServerConfig {
	return ServerConfig{
		GatewayBaseDomain: "gw.example",
		SecretKey:         testSecretKey(),
	}
}

func postgresValid() *Config {
	return &Config{
		Server:   validServer(),
		Database: DatabaseConfig{Host: "db", User: "u", Name: "n"},
		Redis:    RedisConfig{Host: "r"},
	}
}

func aes256Key() string {
	return base64.StdEncoding.EncodeToString(make([]byte, configSyncKeyBytes))
}

func dbLessValid() *Config {
	return &Config{
		Server: validServer(),
		Redis:  RedisConfig{Host: "r"},
		ConfigSync: ConfigSyncConfig{
			DataPlaneEnabled: true,
			Token:            "config-sync-token",
			GRPCEndpoint:     "control.example:8083",
			LKGPath:          defaultConfigSyncLKGPath,
			LKGKey:           aes256Key(),
			PollInterval:     5 * time.Minute,
		},
	}
}

func TestValidate_RejectsBlankRequiredFields(t *testing.T) {
	tests := []struct {
		name string
		mut  func(c *Config)
	}{
		{"DB_HOST", func(c *Config) { c.Database.Host = "" }},
		{"DB_USER", func(c *Config) { c.Database.User = "" }},
		{"DB_NAME", func(c *Config) { c.Database.Name = "" }},
		{"REDIS_HOST", func(c *Config) { c.Redis.Host = "" }},
		{"SERVER_SECRET_KEY", func(c *Config) { c.Server.SecretKey = "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mut(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error when %s is blank", tc.name)
			}
			if !stderrors.Is(err, errors.ErrInvalidConfig) {
				t.Errorf("error %v is not ErrInvalidConfig", err)
			}
		})
	}
}

func TestValidate_PostgresGraphStillValidates(t *testing.T) {
	if err := postgresValid().Validate(); err != nil {
		t.Fatalf("postgres graph should validate: %v", err)
	}
}

func TestValidate_ServerSecretKey(t *testing.T) {
	tests := []struct {
		name    string
		appEnv  string
		secret  string
		wantErr bool
	}{
		{name: "dev rejects empty", appEnv: "dev", wantErr: true},
		{name: "dev rejects short", appEnv: "dev", secret: strings.Repeat("s", serverSecretKeyMinLen-1), wantErr: true},
		{name: "dev accepts minimum length", appEnv: "dev", secret: testSecretKey()},
		{name: "staging rejects empty", appEnv: "staging", wantErr: true},
		{name: "prod resolves the secret from Redis", appEnv: "prod"},
		{name: "production is normalized", appEnv: " PRODUCTION "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := postgresValid()
			cfg.AppEnv = tc.appEnv
			cfg.Server.SecretKey = tc.secret
			err := cfg.Validate()
			if tc.wantErr && !stderrors.Is(err, errors.ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestStoredSecretsKeys(t *testing.T) {
	signing, encryption, other := strings.Repeat("s", 32), strings.Repeat("e", 32), strings.Repeat("o", 32)
	tests := []struct {
		name      string
		server    ServerConfig
		wantWrite string
		wantRead  []string
	}{
		{name: "only the server secret", server: ServerConfig{SecretKey: signing}, wantWrite: signing},
		{name: "a key of its own still reads what the server secret encrypted",
			server:    ServerConfig{SecretKey: signing, StoredSecretsKey: encryption},
			wantWrite: encryption, wantRead: []string{signing}},
		{name: "a new key can be read before it is written with",
			server:    ServerConfig{SecretKey: signing, StoredSecretsReadKeys: []string{encryption}},
			wantWrite: signing, wantRead: []string{encryption}},
		{name: "extra read keys come before the server secret",
			server:    ServerConfig{SecretKey: signing, StoredSecretsKey: encryption, StoredSecretsReadKeys: []string{other}},
			wantWrite: encryption, wantRead: []string{other, signing}},
		{name: "a server secret too short to have encrypted anything is not a read key",
			server:    ServerConfig{SecretKey: "short", StoredSecretsKey: encryption},
			wantWrite: encryption},
		{name: "the same key twice is read once",
			server:    ServerConfig{SecretKey: signing, StoredSecretsKey: encryption, StoredSecretsReadKeys: []string{encryption, signing}},
			wantWrite: encryption, wantRead: []string{signing}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			write, read := tc.server.StoredSecretsKeys()
			if write != tc.wantWrite || !slices.Equal(read, tc.wantRead) {
				t.Fatalf("StoredSecretsKeys() = %q, %q; want %q, %q", write, read, tc.wantWrite, tc.wantRead)
			}
		})
	}
}

func TestLoadConfig_StoredSecretsKeys(t *testing.T) {
	minimumEnv(t)
	t.Setenv("SERVER_SECRET_KEY", testSecretKey())
	t.Setenv("STORED_SECRETS_KEY", strings.Repeat("e", 32)+"\n")
	t.Setenv("STORED_SECRETS_READ_KEYS", strings.Repeat("a", 32)+","+strings.Repeat("b", 32)+"\n,")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server.StoredSecretsKey != strings.Repeat("e", 32)+"\n" {
		t.Errorf("StoredSecretsKey must be read byte for byte, as SERVER_SECRET_KEY is: %q", cfg.Server.StoredSecretsKey)
	}
	if want := []string{strings.Repeat("a", 32), strings.Repeat("b", 32) + "\n"}; !slices.Equal(cfg.Server.StoredSecretsReadKeys, want) {
		t.Errorf("StoredSecretsReadKeys = %q, want %q", cfg.Server.StoredSecretsReadKeys, want)
	}
}

func TestValidate_StoredSecretsKeys(t *testing.T) {
	short, long := strings.Repeat("s", serverSecretKeyMinLen-1), strings.Repeat("s", serverSecretKeyMinLen)
	for _, env := range []string{"dev", "prod"} {
		for name, tc := range map[string]struct {
			key     string
			read    []string
			wantErr bool
		}{
			"unset":          {},
			"long enough":    {key: long, read: []string{long}},
			"short key":      {key: short, wantErr: true},
			"short read key": {read: []string{long, short}, wantErr: true},
		} {
			t.Run(env+"/"+name, func(t *testing.T) {
				cfg := postgresValid()
				cfg.AppEnv = env
				cfg.Server.StoredSecretsKey, cfg.Server.StoredSecretsReadKeys = tc.key, tc.read
				err := cfg.Validate()
				if stderrors.Is(err, errors.ErrInvalidConfig) != tc.wantErr {
					t.Fatalf("Validate() = %v, want error %v", err, tc.wantErr)
				}
				if err != nil && strings.Contains(err.Error(), short) {
					t.Fatal("the error must not print the key")
				}
			})
		}
	}
}

func TestValidate_TokenLoginSSLModes(t *testing.T) {
	for _, login := range []PostgresLogin{PostgresLoginAWS, PostgresLoginAzure, PostgresLoginGCP} {
		for mode, valid := range map[string]bool{" ReQuIrE ": true, " VERIFY-CA ": true, "verify-full": true, "disable": false, "allow": false, "prefer": false, "": false, "unknown": false} {
			t.Run(string(login)+"/"+mode, func(t *testing.T) {
				cfg := postgresValid()
				cfg.Database.Login, cfg.Database.SSLMode = login, mode
				err := cfg.Validate()
				if valid {
					if err != nil || cfg.Database.SSLMode != strings.ToLower(strings.TrimSpace(mode)) {
						t.Fatalf("secure %s DB_SSL_MODE %q rejected or not normalized: mode=%q err=%v", login, mode, cfg.Database.SSLMode, err)
					}
					return
				}
				if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "DB_SSL_MODE") {
					t.Fatalf("insecure %s DB_SSL_MODE %q error must be ErrInvalidConfig naming DB_SSL_MODE: %v", login, mode, err)
				}
			})
		}
	}
}

func TestValidate_GCPLoginRejectsServiceAccountSuffix(t *testing.T) {
	for _, user := range []string{"trustgate-db@my-project.iam.gserviceaccount.com", "TrustGate-DB@My-Project.IAM.GServiceAccount.com"} {
		t.Run(user, func(t *testing.T) {
			cfg := postgresValid()
			cfg.Database.Login, cfg.Database.SSLMode, cfg.Database.User = PostgresLoginGCP, "require", user
			err := cfg.Validate()
			if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "DB_USER") || !strings.Contains(err.Error(), gcpServiceAccountSuffix) {
				t.Fatalf("gcp DB_USER %q error must be ErrInvalidConfig naming DB_USER and the suffix: %v", user, err)
			}
		})
	}

	t.Run("gcp accepts the IAM user name", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Database.Login, cfg.Database.SSLMode, cfg.Database.User = PostgresLoginGCP, "require", "trustgate-db@my-project.iam"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})

	t.Run("other logins keep any DB_USER", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Database.Login, cfg.Database.SSLMode, cfg.Database.User = PostgresLoginAWS, "require", "trustgate-db@my-project.iam.gserviceaccount.com"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})

	t.Run("DB-less data plane skips the check", func(t *testing.T) {
		cfg := dbLessValid()
		cfg.Database.Login, cfg.Database.User = PostgresLoginGCP, "trustgate-db@my-project.iam.gserviceaccount.com"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("DB-less data plane should not validate DB_USER: %v", err)
		}
	})
}

func TestLoadConfig_AzureScope(t *testing.T) {
	tests := []struct{ name, scope, want string }{
		{name: "unset falls back to the public cloud scope", want: DefaultAzureScope},
		{name: "blank falls back to the public cloud scope", scope: "  \t ", want: DefaultAzureScope},
		{name: "sovereign cloud override is trimmed", scope: " https://ossrdbms-aad.database.usgovcloudapi.net/.default \n", want: "https://ossrdbms-aad.database.usgovcloudapi.net/.default"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv("DB_AZURE_SCOPE", tc.scope)
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Database.AzureScope != tc.want {
				t.Errorf("AzureScope = %q, want %q", cfg.Database.AzureScope, tc.want)
			}
		})
	}
}

func TestLoadConfig_PostgresRole(t *testing.T) {
	tests := []struct{ name, role, want string }{
		{name: "unset keeps the login role"},
		{name: "blank keeps the login role", role: " \t "},
		{name: "role is trimmed", role: " agentgateway \n", want: "agentgateway"},
		{name: "case is preserved", role: "AgentGateway", want: "AgentGateway"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv("POSTGRES_ROLE", tc.role)
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Database.Role != tc.want {
				t.Errorf("Role = %q, want %q", cfg.Database.Role, tc.want)
			}
		})
	}
}

func TestValidate_PostgresRole(t *testing.T) {
	t.Run("accepts the longest identifier", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Database.Role = strings.Repeat("r", maxPostgresIdentifierBytes)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
	})
	t.Run("rejects none, which PostgreSQL reads as the login", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Database.Role = "none"
		err := cfg.Validate()
		if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "POSTGRES_ROLE") {
			t.Fatalf("error must be ErrInvalidConfig naming POSTGRES_ROLE: %v", err)
		}
	})
	t.Run("rejects a name PostgreSQL would truncate", func(t *testing.T) {
		cfg := postgresValid()
		cfg.Database.Role = strings.Repeat("r", maxPostgresIdentifierBytes+1)
		err := cfg.Validate()
		if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "POSTGRES_ROLE") {
			t.Fatalf("error must be ErrInvalidConfig naming POSTGRES_ROLE: %v", err)
		}
	})
}

func TestValidate_DBLessSkipsDatabaseFields(t *testing.T) {
	cfg := dbLessValid()
	cfg.Database.Login, cfg.Database.SSLMode = PostgresLoginAWS, "disable"
	if cfg.Database.Host != "" || cfg.Database.User != "" || cfg.Database.Name != "" {
		t.Fatal("dbLessValid should leave DB fields blank")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DB-less data plane should validate with blank DB_*: %v", err)
	}
}

func TestValidate_DBLessRequiresConfigSync(t *testing.T) {
	tests := []struct {
		name string
		mut  func(cs *ConfigSyncConfig)
	}{
		{"missing token", func(cs *ConfigSyncConfig) { cs.Token = "" }},
		{"missing grpc endpoint", func(cs *ConfigSyncConfig) { cs.GRPCEndpoint = "" }},
		{"malformed grpc endpoint", func(cs *ConfigSyncConfig) { cs.GRPCEndpoint = "not-a-host-port" }},
		{"grpc endpoint missing port", func(cs *ConfigSyncConfig) { cs.GRPCEndpoint = "control.example" }},
		{"missing lkg path", func(cs *ConfigSyncConfig) { cs.LKGPath = "" }},
		{"key not base64", func(cs *ConfigSyncConfig) { cs.LKGKey = "!!!not-base64!!!" }},
		{"key wrong length", func(cs *ConfigSyncConfig) {
			cs.LKGKey = base64.StdEncoding.EncodeToString(make([]byte, 16))
		}},
		{"empty key", func(cs *ConfigSyncConfig) { cs.LKGKey = "" }},
		{"non-positive poll", func(cs *ConfigSyncConfig) { cs.PollInterval = 0 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := dbLessValid()
			tc.mut(&cfg.ConfigSync)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			if !stderrors.Is(err, errors.ErrInvalidConfig) {
				t.Errorf("error %v is not ErrInvalidConfig", err)
			}
		})
	}
}

func TestValidate_DBLessAcceptsValid32ByteKey(t *testing.T) {
	if err := dbLessValid().ConfigSync.Validate(); err != nil {
		t.Fatalf("valid 32-byte config-sync should pass: %v", err)
	}
}

func TestValidate_DBLessStillRequiresRedis(t *testing.T) {
	tests := []struct {
		name string
		mut  func(c *Config)
	}{
		{"REDIS_HOST", func(c *Config) { c.Redis.Host = "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := dbLessValid()
			tc.mut(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error when %s is blank on DB-less data plane", tc.name)
			}
			if !stderrors.Is(err, errors.ErrInvalidConfig) {
				t.Errorf("error %v is not ErrInvalidConfig", err)
			}
		})
	}
}

func TestLoadConfig_InstanceHeartbeat(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cs := cfg.ConfigSync
	if cs.HeartbeatEvery() != 30*time.Second {
		t.Errorf("ConfigSync.HeartbeatEvery() = %v, want 30s", cs.HeartbeatEvery())
	}
	if cs.DeploymentType != InstanceDeploymentSelfHosted {
		t.Errorf("ConfigSync.DeploymentType = %q, want self-hosted by default", cs.DeploymentType)
	}
	if cs.Region != "" {
		t.Errorf("ConfigSync.Region = %q, want empty by default", cs.Region)
	}

	t.Setenv("CONFIG_SYNC_HEARTBEAT_INTERVAL", "10s")
	t.Setenv("INSTANCE_REGION", " eu-west-1 ")
	t.Setenv("INSTANCE_DEPLOYMENT_TYPE", "SaaS")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cs = cfg.ConfigSync
	if cs.HeartbeatEvery() != 10*time.Second {
		t.Errorf("ConfigSync.HeartbeatEvery() = %v, want 10s", cs.HeartbeatEvery())
	}
	if cs.Region != "eu-west-1" {
		t.Errorf("ConfigSync.Region = %q, want eu-west-1", cs.Region)
	}
	if cs.DeploymentType != InstanceDeploymentSaaS {
		t.Errorf("ConfigSync.DeploymentType = %q, want saas", cs.DeploymentType)
	}
}

func TestWarnAgentHostWithoutSaaS(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	withHost := Config{Server: ServerConfig{AgentBaseDomain: "agents.example"}}

	withHost.WarnAgentHostWithoutSaaS(log)
	if !strings.Contains(buf.String(), "INSTANCE_DEPLOYMENT_TYPE") {
		t.Fatalf("unset deployment type: log = %q", buf.String())
	}
	buf.Reset()

	selfHosted := withHost
	selfHosted.ConfigSync.DeploymentType = InstanceDeploymentSelfHosted
	selfHosted.WarnAgentHostWithoutSaaS(log)
	if !strings.Contains(buf.String(), "self-hosted") {
		t.Fatalf("self-hosted: log = %q", buf.String())
	}
	buf.Reset()

	saas := withHost
	saas.ConfigSync.DeploymentType = InstanceDeploymentSaaS
	saas.WarnAgentHostWithoutSaaS(log)
	withoutHost := Config{ConfigSync: ConfigSyncConfig{DeploymentType: InstanceDeploymentSelfHosted}}
	withoutHost.WarnAgentHostWithoutSaaS(log)
	(*Config)(nil).WarnAgentHostWithoutSaaS(log)
	withHost.WarnAgentHostWithoutSaaS(nil)
	if buf.Len() != 0 {
		t.Fatalf("saas and no agent host must stay quiet, log = %q", buf.String())
	}
}

func TestLoadConfig_InstanceHeartbeatRejectsBadValues(t *testing.T) {
	minimumEnv(t)
	t.Setenv("INSTANCE_DEPLOYMENT_TYPE", "on-prem")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "INSTANCE_DEPLOYMENT_TYPE") {
		t.Fatalf("LoadConfig with INSTANCE_DEPLOYMENT_TYPE=on-prem: err = %v, want INSTANCE_DEPLOYMENT_TYPE error", err)
	}

	t.Setenv("INSTANCE_DEPLOYMENT_TYPE", "")
	t.Setenv("CONFIG_SYNC_HEARTBEAT_INTERVAL", "100ms")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "CONFIG_SYNC_HEARTBEAT_INTERVAL") {
		t.Fatalf("LoadConfig with a 100ms heartbeat: err = %v, want CONFIG_SYNC_HEARTBEAT_INTERVAL error", err)
	}
}

func TestConfigSyncValidate_DisabledIsInert(t *testing.T) {
	cs := ConfigSyncConfig{DataPlaneEnabled: false}
	if err := cs.Validate(); err != nil {
		t.Fatalf("config-sync validation should be a no-op when disabled: %v", err)
	}
}

func TestLoadConfig_ConfigSyncDefaults(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ConfigSync.DataPlaneEnabled {
		t.Errorf("ConfigSync.DataPlaneEnabled default = true, want false")
	}
	if cfg.ConfigSync.PollInterval != defaultConfigSyncPollInterval {
		t.Errorf("ConfigSync.PollInterval = %v, want %v", cfg.ConfigSync.PollInterval, defaultConfigSyncPollInterval)
	}
	if cfg.ConfigSync.RecompileDebounce != defaultConfigSyncRecompileDebounce {
		t.Errorf("ConfigSync.RecompileDebounce = %v, want %v", cfg.ConfigSync.RecompileDebounce, defaultConfigSyncRecompileDebounce)
	}
	if cfg.ConfigSync.RecompileBackstop != defaultConfigSyncRecompileBackstop {
		t.Errorf("ConfigSync.RecompileBackstop = %v, want %v", cfg.ConfigSync.RecompileBackstop, defaultConfigSyncRecompileBackstop)
	}
	if cfg.ConfigSync.TokenPrevious != "" {
		t.Errorf("ConfigSync.TokenPrevious default = %q, want empty", cfg.ConfigSync.TokenPrevious)
	}
}

func TestLoadConfig_DBLessDataPlaneViaEnv(t *testing.T) {
	t.Setenv("REDIS_HOST", "redis.example")
	t.Setenv("SERVER_SECRET_KEY", testSecretKey())
	t.Setenv("CONFIG_SYNC_DATA_PLANE_ENABLED", "true")
	t.Setenv("CONFIG_SYNC_TOKEN", "config-sync-token")
	t.Setenv("CONFIG_SYNC_GRPC_ENDPOINT", "control.example:8083")
	t.Setenv("CONFIG_SYNC_LKG_KEY", aes256Key())

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig on DB-less data plane: %v", err)
	}
	if !cfg.ConfigSync.DataPlaneEnabled {
		t.Errorf("ConfigSync.DataPlaneEnabled = false, want true")
	}
	if !DBLessDataPlaneEnabled() {
		t.Errorf("DBLessDataPlaneEnabled() = false, want true")
	}
	if cfg.ConfigSync.Token != "config-sync-token" {
		t.Errorf("ConfigSync.Token = %q, want %q", cfg.ConfigSync.Token, "config-sync-token")
	}
	if cfg.ConfigSync.InstanceID == "" {
		t.Errorf("ConfigSync.InstanceID = empty, want a resolved host id")
	}
}

func TestLoadConfig_DBLessRejectsMissingConfigSyncToken(t *testing.T) {
	t.Setenv("REDIS_HOST", "redis.example")
	t.Setenv("SERVER_SECRET_KEY", testSecretKey())
	t.Setenv("CONFIG_SYNC_DATA_PLANE_ENABLED", "true")
	t.Setenv("CONFIG_SYNC_GRPC_ENDPOINT", "control.example:8083")
	t.Setenv("CONFIG_SYNC_LKG_KEY", aes256Key())

	_, err := LoadConfig()
	if err == nil {
		t.Fatal("expected validation error when CONFIG_SYNC_TOKEN is missing on DB-less data plane")
	}
	if !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Errorf("error %v is not ErrInvalidConfig", err)
	}
}

func TestLoadConfig_ConfigSyncGRPCDefaults(t *testing.T) {
	minimumEnv(t)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cs := cfg.ConfigSync
	if cs.GRPCListenAddr != defaultConfigSyncGRPCListenAddr {
		t.Errorf("GRPCListenAddr = %q, want %q", cs.GRPCListenAddr, defaultConfigSyncGRPCListenAddr)
	}
	if cs.GRPCKeepaliveTime != defaultConfigSyncGRPCKeepaliveTime {
		t.Errorf("GRPCKeepaliveTime = %v, want %v", cs.GRPCKeepaliveTime, defaultConfigSyncGRPCKeepaliveTime)
	}
	if cs.GRPCKeepaliveTimeout != defaultConfigSyncGRPCKeepaliveTimeout {
		t.Errorf("GRPCKeepaliveTimeout = %v, want %v", cs.GRPCKeepaliveTimeout, defaultConfigSyncGRPCKeepaliveTimeout)
	}
	if cs.GRPCMinBackoff != defaultConfigSyncGRPCMinBackoff {
		t.Errorf("GRPCMinBackoff = %v, want %v", cs.GRPCMinBackoff, defaultConfigSyncGRPCMinBackoff)
	}
	if cs.GRPCMaxBackoff != defaultConfigSyncGRPCMaxBackoff {
		t.Errorf("GRPCMaxBackoff = %v, want %v", cs.GRPCMaxBackoff, defaultConfigSyncGRPCMaxBackoff)
	}
	if cs.OutboxRetention != defaultConfigSyncOutboxRetention {
		t.Errorf("OutboxRetention = %v, want %v", cs.OutboxRetention, defaultConfigSyncOutboxRetention)
	}
	if cs.OutboxMaxRows != defaultConfigSyncOutboxMaxRows {
		t.Errorf("OutboxMaxRows = %d, want %d", cs.OutboxMaxRows, defaultConfigSyncOutboxMaxRows)
	}
	if cs.TLSInsecure {
		t.Errorf("TLSInsecure default = true, want false")
	}
}

func TestLoadConfig_AdminLKGDefaultsAndOverrides(t *testing.T) {
	minimumEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.ConfigSync.AdminLKGEnabled {
		t.Errorf("AdminLKGEnabled default = false, want true")
	}
	if cfg.ConfigSync.AdminLKGMaxAge != 7*24*time.Hour {
		t.Errorf("AdminLKGMaxAge default = %v, want 168h", cfg.ConfigSync.AdminLKGMaxAge)
	}

	t.Setenv("CONFIG_SYNC_ADMIN_LKG_ENABLED", "false")
	t.Setenv("CONFIG_SYNC_ADMIN_LKG_MAX_AGE", "36h")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ConfigSync.AdminLKGEnabled {
		t.Errorf("AdminLKGEnabled = true, want false")
	}
	if cfg.ConfigSync.AdminLKGMaxAge != 36*time.Hour {
		t.Errorf("AdminLKGMaxAge = %v, want 36h", cfg.ConfigSync.AdminLKGMaxAge)
	}
}

func TestValidate_DeployedRejectsConfigSyncTLSInsecure(t *testing.T) {
	cfg := dbLessValid()
	cfg.AppEnv = "production"
	cfg.ConfigSync.TLSInsecure = true

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for CONFIG_SYNC_TLS_INSECURE in a deployed environment")
	}
	if !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Errorf("error %v is not ErrInvalidConfig", err)
	}
}

func TestValidate_DeployedAllowsSecureConfigSync(t *testing.T) {
	cfg := dbLessValid()
	cfg.AppEnv = "production"
	cfg.ConfigSync.TLSInsecure = false

	if err := cfg.Validate(); err != nil {
		t.Fatalf("deployed data plane with TLS enabled should validate: %v", err)
	}
}

func TestValidate_LocalAllowsConfigSyncTLSInsecure(t *testing.T) {
	cfg := dbLessValid()
	cfg.AppEnv = "dev"
	cfg.ConfigSync.TLSInsecure = true

	if err := cfg.Validate(); err != nil {
		t.Fatalf("local data plane should allow CONFIG_SYNC_TLS_INSECURE: %v", err)
	}
}

func TestGetAdminM2MConfig_TokenTTLCeiling(t *testing.T) {
	t.Run("defaults to 24h", func(t *testing.T) {
		if got := getAdminM2MConfig().MaxTokenTTL; got != 24*time.Hour {
			t.Errorf("MaxTokenTTL default = %v, want 24h", got)
		}
	})

	t.Run("shortens the revocation window when set", func(t *testing.T) {
		t.Setenv("ADMIN_M2M_MAX_TOKEN_TTL", "5m")
		if got := getAdminM2MConfig().MaxTokenTTL; got != 5*time.Minute {
			t.Errorf("MaxTokenTTL = %v, want 5m", got)
		}
	})
}

func TestGetServerConfig_AdminTokenMaxTTL(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want time.Duration
	}{
		{name: "defaults to 1h", want: time.Hour},
		{name: "shorter override", env: "10m", want: 10 * time.Minute},
		{name: "capped at 24h", env: "720h", want: 24 * time.Hour},
		{name: "invalid falls back", env: "-5m", want: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ADMIN_TOKEN_MAX_TTL", tt.env)
			if got := getServerConfig().AdminTokenMaxTTL; got != tt.want {
				t.Errorf("AdminTokenMaxTTL = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseAdminM2MPublicKeys(t *testing.T) {
	const pemKey = "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----"
	b64 := base64.StdEncoding.EncodeToString([]byte(pemKey))

	tests := []struct {
		name string
		raw  string
		want []AdminM2MPublicKey
	}{
		{
			name: "bare base64 key needs no kid",
			raw:  b64,
			want: []AdminM2MPublicKey{{PEM: b64}},
		},
		{
			name: "bare pem with escaped newlines",
			raw:  strings.ReplaceAll(pemKey, "\n", `\n`),
			want: []AdminM2MPublicKey{{PEM: pemKey}},
		},
		{
			name: "json array keeps kids for rotation",
			raw:  `[{"kid":"a","pem":"` + b64 + `"},{"kid":"b","pem":"` + b64 + `"}]`,
			want: []AdminM2MPublicKey{{KID: "a", PEM: b64}, {KID: "b", PEM: b64}},
		},
		{
			name: "empty disables service tokens",
			raw:  "   ",
			want: nil,
		},
		{
			name: "malformed json disables service tokens",
			raw:  `[{"kid":`,
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseAdminM2MPublicKeys(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d keys, want %d", len(got), len(tc.want))
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("key %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestLoadConfig_RateLimitSyncDefaults(t *testing.T) {
	minimumEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	rl := cfg.RateLimit
	if !rl.Enabled || rl.SyncInterval != time.Second || rl.SyncTimeout != 200*time.Millisecond ||
		rl.ColdReadTimeout != time.Second || rl.FailedRetention != 30*time.Second {
		t.Fatalf("rate limit defaults = %+v", rl)
	}
}

func TestLoadConfig_RateLimitSyncConfigured(t *testing.T) {
	minimumEnv(t)
	t.Setenv("RATE_LIMIT_SYNC_INTERVAL", "2s")
	t.Setenv("RATE_LIMIT_SYNC_TIMEOUT", "500ms")
	t.Setenv("RATE_LIMIT_COLD_READ_TIMEOUT", "750ms")
	t.Setenv("RATE_LIMIT_FAILED_RETENTION", "45s")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	rl := cfg.RateLimit
	if rl.SyncInterval != 2*time.Second || rl.SyncTimeout != 500*time.Millisecond ||
		rl.ColdReadTimeout != 750*time.Millisecond || rl.FailedRetention != 45*time.Second {
		t.Fatalf("rate limit = %+v", rl)
	}
}

func TestLoadConfig_RejectsInvalidRateLimitSync(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "malformed interval", key: "RATE_LIMIT_SYNC_INTERVAL", value: "fast"},
		{name: "zero timeout", key: "RATE_LIMIT_SYNC_TIMEOUT", value: "0s"},
		{name: "timeout over the cap", key: "RATE_LIMIT_SYNC_TIMEOUT", value: "6s"},
		{name: "cold read over the cap", key: "RATE_LIMIT_COLD_READ_TIMEOUT", value: "6s"},
		{name: "retention over the cap", key: "RATE_LIMIT_FAILED_RETENTION", value: "11m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			minimumEnv(t)
			t.Setenv(tt.key, tt.value)
			_, err := LoadConfig()
			if !stderrors.Is(err, errors.ErrInvalidConfig) {
				t.Fatalf("error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// A token that expires before the last resend of a retained round would count
// that round twice, so the whole combination is checked, not each value alone.
func TestLoadConfig_RejectsARetentionTheTokenCannotOutlive(t *testing.T) {
	minimumEnv(t)
	t.Setenv("RATE_LIMIT_FAILED_RETENTION", "30s")
	t.Setenv("RATE_LIMIT_SYNC_INTERVAL", "20s")
	t.Setenv("RATE_LIMIT_SYNC_TIMEOUT", "5s")
	if _, err := LoadConfig(); !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Fatalf("error = %v, want ErrInvalidConfig", err)
	}
}

func TestLoadConfig_RateLimitDisabledIgnoresTheSyncTuning(t *testing.T) {
	minimumEnv(t)
	t.Setenv("RATE_LIMIT_ENABLED", "false")
	t.Setenv("RATE_LIMIT_FAILED_RETENTION", "11m")
	if _, err := LoadConfig(); err != nil {
		t.Fatalf("a disabled limiter must not be validated: %v", err)
	}
}

func TestOutboundAllowPrivateNetworks(t *testing.T) {
	tests := []struct {
		name   string
		env    string
		legacy string
		want   bool
	}{
		{"unset defaults to on", "", "", true},
		{"explicit true", "true", "", true},
		{"explicit false", "false", "", false},
		{"legacy false keeps the guard", "", "false", false},
		{"new name wins over legacy", "true", "false", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OUTBOUND_ALLOW_PRIVATE_NETWORKS", tc.env)
			t.Setenv("PROVIDER_ALLOW_PRIVATE_NETWORKS", tc.legacy)
			if got := getOutboundConfig().AllowPrivateNetworks; got != tc.want {
				t.Fatalf("AllowPrivateNetworks = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFirewallComplexityModelRevision(t *testing.T) {
	t.Setenv("FIREWALL_COMPLEXITY_MODEL_REVISION", "")
	if got := getFirewallComplexityConfig().ModelRevision; got != defaultFirewallComplexityModelRevision {
		t.Fatalf("default revision = %q", got)
	}
	t.Setenv("FIREWALL_COMPLEXITY_MODEL_REVISION", "configured-immutable-revision")
	if got := getFirewallComplexityConfig().ModelRevision; got != "configured-immutable-revision" {
		t.Fatalf("configured revision = %q", got)
	}
}

func TestValidate_AdminListener(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		cert, key string
		wantErr   bool
		wantAddr  string
	}{
		{name: "every interface by default", wantAddr: ":8080"},
		{name: "loopback", host: "127.0.0.1", wantAddr: "127.0.0.1:8080"},
		{name: "ipv6 loopback", host: "::1", wantAddr: "[::1]:8080"},
		{name: "host name", host: "admin.internal", wantAddr: "admin.internal:8080"},
		{name: "host with a port", host: "127.0.0.1:9000", wantErr: true},
		{name: "url", host: "http://127.0.0.1", wantErr: true},
		{name: "tls pair", cert: "/tls/tls.crt", key: "/tls/tls.key", wantAddr: ":8080"},
		{name: "certificate without key", cert: "/tls/tls.crt", wantErr: true},
		{name: "key without certificate", key: "/tls/tls.key", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := postgresValid()
			cfg.AppEnv = "prod"
			cfg.Server.AdminPort = 8080
			cfg.Server.AdminHost, cfg.Server.AdminTLSCertFile, cfg.Server.AdminTLSKeyFile = tc.host, tc.cert, tc.key
			err := cfg.Validate()
			if tc.wantErr {
				if !stderrors.Is(err, errors.ErrInvalidConfig) {
					t.Fatalf("expected ErrInvalidConfig, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			if got := cfg.Server.AdminAddr(); got != tc.wantAddr {
				t.Errorf("AdminAddr = %q, want %q", got, tc.wantAddr)
			}
			if got := cfg.Server.AdminTLS(); got != (tc.cert != "") {
				t.Errorf("AdminTLS = %v", got)
			}
		})
	}
}

func TestGetServerConfig_AdminListener(t *testing.T) {
	t.Setenv("SERVER_ADMIN_HOST", " 127.0.0.1 ")
	t.Setenv("SERVER_ADMIN_TLS_CERT_FILE", "/tls/tls.crt")
	t.Setenv("SERVER_ADMIN_TLS_KEY_FILE", "/tls/tls.key")
	got := getServerConfig()
	if got.AdminHost != "127.0.0.1" || got.AdminTLSCertFile != "/tls/tls.crt" || got.AdminTLSKeyFile != "/tls/tls.key" {
		t.Fatalf("admin listener settings not read: %+v", got)
	}
}

func TestLoadConfig_RegistrationQuota(t *testing.T) {
	minimumEnv(t)
	t.Setenv("MCP_OAUTH_REGISTRATION_MAX_CLIENTS", "")
	t.Setenv("MCP_OAUTH_REGISTRATION_QUOTA_ENFORCED", "")
	cfg, err := LoadConfig()
	if err != nil || cfg.RegistrationQuota != (MCPOAuthRegistrationQuotaConfig{MaxClients: DefaultOAuthRegistrationMaxClients}) {
		t.Fatalf("default registration quota: cfg=%v err=%v", cfg != nil, err)
	}
	t.Setenv("MCP_OAUTH_REGISTRATION_MAX_CLIENTS", "64")
	t.Setenv("MCP_OAUTH_REGISTRATION_QUOTA_ENFORCED", "true")
	cfg, err = LoadConfig()
	if err != nil || cfg.RegistrationQuota != (MCPOAuthRegistrationQuotaConfig{MaxClients: 64, Enforced: true}) {
		t.Fatalf("configured registration quota: cfg=%v err=%v", cfg != nil, err)
	}
	t.Setenv("MCP_OAUTH_REGISTRATION_MAX_CLIENTS", "0")
	_, err = LoadConfig()
	if !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Fatalf("invalid registration quota limit: %v", err)
	}
}

func TestGetUserTokenConfig(t *testing.T) {
	// Isolate from the process environment; each subtest sets what it needs.
	for _, key := range []string{"USER_TOKEN_ISSUER", "USER_TOKEN_JWKS_URL", "USER_TOKEN_AUDIENCE"} {
		t.Setenv(key, "")
	}
	t.Run("off and audience defaults", func(t *testing.T) {
		cfg := getUserTokenConfig()
		if cfg.Enabled() || cfg.Audience != "trustgate" || cfg.JWKSTimeout != 2*time.Second {
			t.Errorf("got %+v, want disabled with audience trustgate and a 2s jwks timeout", cfg)
		}
		if err := cfg.validate(); err != nil {
			t.Errorf("empty config must validate: %v", err)
		}
	})
	t.Run("enabled", func(t *testing.T) {
		t.Setenv("USER_TOKEN_ISSUER", "https://auth.test")
		t.Setenv("USER_TOKEN_JWKS_URL", "https://auth.test/jwks")
		t.Setenv("USER_TOKEN_AUDIENCE", "custom")
		cfg := getUserTokenConfig()
		if !cfg.Enabled() || cfg.Audience != "custom" || cfg.validate() != nil {
			t.Errorf("got %+v, want enabled", cfg)
		}
	})
	t.Run("jwks url must be absolute http(s)", func(t *testing.T) {
		t.Setenv("USER_TOKEN_ISSUER", "https://auth.test")
		t.Setenv("USER_TOKEN_JWKS_URL", "auth.test/jwks")
		if err := getUserTokenConfig().validate(); err == nil {
			t.Error("a relative jwks url must fail validation")
		}
	})
	t.Run("jwks url alone is refused", func(t *testing.T) {
		t.Setenv("USER_TOKEN_JWKS_URL", "https://auth.test/jwks")
		if err := getUserTokenConfig().validate(); err == nil {
			t.Error("jwks url without issuer must fail validation")
		}
	})
	t.Run("half configured is refused", func(t *testing.T) {
		t.Setenv("USER_TOKEN_ISSUER", "https://auth.test")
		if err := getUserTokenConfig().validate(); err == nil {
			t.Error("issuer without jwks url must fail validation")
		}
	})
}

func TestProxyBodyBudget(t *testing.T) {
	tests := []struct {
		name    string
		env     string
		want    int64
		wantErr bool
	}{
		{name: "unset uses the default", want: 256 << 20},
		{name: "zero uses the default", env: "0", want: 256 << 20},
		{name: "explicit", env: "1024", want: 1024 << 20},
		{name: "unparsable falls back to the default", env: "lots", want: 256 << 20},
		{name: "negative falls back to the default", env: "-5", want: 256 << 20},
		{name: "below the raw and decoded largest body", env: "255", want: 255 << 20, wantErr: true},
		{name: "at the maximum", env: "1048576", want: 1 << 40},
		{name: "past the maximum", env: "1048577", wantErr: true},
		{name: "absurdly large", env: "9223372036854775807", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SERVER_PROXY_BODY_BUDGET_MIB", tc.env)
			cfg := postgresValid()
			cfg.Server.ProxyBodyBudgetMiB = getServerConfig().ProxyBodyBudgetMiB
			err := cfg.Validate()
			if tc.wantErr {
				if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), "SERVER_PROXY_BODY_BUDGET_MIB") {
					t.Fatalf("expected ErrInvalidConfig naming SERVER_PROXY_BODY_BUDGET_MIB, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			if got := cfg.Server.ProxyBodyBudgetBytes(); got != tc.want {
				t.Fatalf("ProxyBodyBudgetBytes() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestProxyBodyLimit(t *testing.T) {
	tests := []struct {
		name, limit, budget string
		want                int
		wantErr             string
	}{
		{name: "unset is 128 MiB", want: 128 << 20},
		{name: "zero is 128 MiB", limit: "0", want: 128 << 20},
		{name: "back to the old limit", limit: "8", want: 8 << 20},
		{name: "in between", limit: "32", want: 32 << 20},
		{name: "spaces around it are fine", limit: " 8 ", want: 8 << 20},
		{name: "unparsable is refused, not read as 128", limit: "8MiB", wantErr: `SERVER_PROXY_BODY_LIMIT_MIB must be a whole number of MiB between 8 and 128, got "8MiB"`},
		{name: "negative is refused", limit: "-1", wantErr: "SERVER_PROXY_BODY_LIMIT_MIB"},
		{name: "below 8", limit: "7", wantErr: "SERVER_PROXY_BODY_LIMIT_MIB"},
		{name: "past 128", limit: "129", wantErr: "SERVER_PROXY_BODY_LIMIT_MIB"},
		{name: "a lower limit lowers the least budget", limit: "8", budget: "16", want: 8 << 20},
		{name: "the budget must hold the largest body twice", limit: "32", budget: "63", wantErr: "SERVER_PROXY_BODY_BUDGET_MIB"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SERVER_PROXY_BODY_LIMIT_MIB", tc.limit)
			t.Setenv("SERVER_PROXY_BODY_BUDGET_MIB", tc.budget)
			cfg := postgresValid()
			server := getServerConfig()
			cfg.Server.ProxyBodyLimitMiB, cfg.Server.ProxyBodyBudgetMiB = server.ProxyBodyLimitMiB, server.ProxyBodyBudgetMiB
			err := cfg.Validate()
			if tc.wantErr != "" {
				if !stderrors.Is(err, errors.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected ErrInvalidConfig naming %s, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			if got := cfg.Server.ProxyBodyLimitBytes(); got != tc.want {
				t.Fatalf("ProxyBodyLimitBytes() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestProxyBodyBudget_NegativeSetInCodeIsRefused(t *testing.T) {
	cfg := postgresValid()
	cfg.Server.ProxyBodyBudgetMiB = -1
	if err := cfg.Validate(); !stderrors.Is(err, errors.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for a negative budget, got %v", err)
	}
}
