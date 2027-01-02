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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/common/keyscope"
	"github.com/NeuralTrust/TrustGate/pkg/domain/dataplane"
	ratelimitdomain "github.com/NeuralTrust/TrustGate/pkg/domain/ratelimit"
)

const (
	defaultAppEnv         = "dev"
	serverSecretKeyMinLen = 32

	defaultServerAdminPort    = 8080
	defaultServerProxyPort    = 8081
	defaultServerMCPPort      = 8082
	defaultServerAgentPort    = 8084
	defaultServerReadTimeout  = 60 * time.Second
	defaultServerWriteTimeout = 60 * time.Second
	defaultServerIdleTimeout  = 120 * time.Second
	defaultProxyBodyBudgetMiB = 256
	maxProxyBodyBudgetMiB     = 1 << 20
	minProxyBodyLimitMiB      = 8
	defaultGatewayBaseDomain  = "llm.neuraltrust.ai"
	defaultMCPBaseDomain      = "mcp.neuraltrust.ai"
	// defaultStoredSecretsEncryptionEnabled stores MCP and auth credentials
	// encrypted from the first boot of this version.
	defaultStoredSecretsEncryptionEnabled = true
	// defaultReservedGatewayDomains keeps NeuralTrust's own hosts out of reach
	// of a tenant's gateway domain.
	defaultReservedGatewayDomains = "neuraltrust.ai"

	defaultDBHost                    = "localhost"
	defaultDBPort                    = 5432
	defaultDBUser                    = "trustgate"
	defaultDBPassword                = "postgres" // #nosec G101 -- dev default, override via env
	defaultDBName                    = "trustgate"
	defaultDBSSLMode                 = "disable"
	defaultDBMinConns          int32 = 1
	defaultDBMaxConns          int32 = 10
	defaultDBMaxConnLifetime         = time.Hour
	defaultDBMaxConnIdleTime         = 30 * time.Minute
	defaultDBHealthCheckPeriod       = time.Minute
	defaultDBConnectTimeout          = 5 * time.Second

	redisLoginDefault = "default"
	redisLoginAWS     = "aws"
	redisLoginGCP     = "gcp"

	defaultRedisHost = "localhost"
	defaultRedisPort = 6379
	defaultRedisDB   = 3
	defaultRedisTLS  = false

	defaultCacheLocalTTL = 5 * time.Minute

	defaultSessionStoreEnabled = true
	defaultSessionStoreTTL     = time.Hour

	defaultTelemetryEnabled             = true
	defaultTelemetryEnableRequestTraces = true
	defaultTelemetryEnablePluginTraces  = true
	defaultTelemetryExportersFile       = "config/telemetry.yaml"
	defaultOpsMetricsEnabled            = false
	defaultOpsTracesEnabled             = false
	defaultOpsTracesSamplingRatio       = 1.0
	defaultOpsTracesProbeSamplingRatio  = 0.01

	defaultMetricsEnabled       = true
	defaultUsageRecordsEnabled  = false
	defaultUsageRecordsQueue    = 65536
	maxUsageRecordsQueue        = 1 << 20
	defaultMetricsQueueSize     = 1000
	defaultMetricsWorkerCount   = 1
	defaultMetricsFlushInterval = 5 * time.Second

	defaultTrafficLabelsIntakeQueueSize    = 1000
	defaultTrafficLabelsIntakeWorkers      = 2
	defaultTrafficLabelsIntakeMaxBodyBytes = 512 << 10
	defaultTrafficLabelsIntakeMaxBuffer    = 64 << 20
	defaultTrafficLabelsEnqueueTimeout     = 500 * time.Millisecond
	defaultTrafficLabelsTimeout            = 15 * time.Second
	defaultTrafficLabelsMaxTokens          = 4096
	defaultTrafficLabelsCacheTTL           = time.Hour
	defaultTrafficLabelsConversationTTL    = time.Hour
	defaultTrafficLabelsStreamMaxLen       = 100_000
	defaultTrafficLabelsStreamRetention    = time.Hour
	defaultTrafficLabelsGatewayQuota       = 100
	defaultTrafficLabelsConcurrency        = 8
	defaultTrafficLabelsBatchMaxTexts      = 8
	defaultTrafficLabelsClaimMinIdle       = time.Minute
	defaultTrafficLabelsMaxAttempts        = 3

	defaultPlaygroundTraceStoreEnabled = true
	defaultPlaygroundTraceStoreTTL     = 10 * time.Minute

	defaultUpstreamTimeout          = 60 * time.Second
	defaultUpstreamErrorPassthrough = true

	defaultProviderRequestTimeout = 60 * time.Second
	// defaultProviderMaxRetries is how many more times a failed provider call
	// is sent to the same backend. Zero: every retry is a request the provider
	// may bill, and the SDKs callers use already retry on their own (two times
	// by default for OpenAI's and Anthropic's), so a gateway retry multiplies
	// theirs. Failover to another backend is the consumer's fallback, opt-in.
	defaultProviderMaxRetries = 0

	defaultCORSAllowOrigins     = "*"
	defaultCORSAllowMethods     = "GET,POST,PUT,PATCH,DELETE,OPTIONS"
	defaultCORSAllowHeaders     = "Content-Type,Authorization,X-AG-Trace-Id"
	defaultCORSExposeHeaders    = "X-AG-Trace-Id"
	defaultCORSAllowCredentials = false
	defaultCORSMaxAge           = "600"

	defaultLogLevel       = "INFO"
	defaultLogFormat      = "json"
	defaultLogFileEnabled = false

	defaultSemanticCacheVectorStore        = "redis"
	defaultClusterSemanticCacheVectorStore = "in_memory"

	defaultTrustGuardTimeout = 30 * time.Second

	defaultFirewallComplexityTimeout       = 30 * time.Second
	defaultFirewallComplexityModelRevision = "9619f81d9db28141fc1cc0a3833c8446260ce603"

	defaultOpenAIModerationTimeout = 15 * time.Second

	defaultModelArmorTimeout = 15 * time.Second

	defaultConfigSyncDataPlaneEnabled  = false
	defaultConfigSyncLKGPath           = "/var/lib/trustgate/snapshot.lkg"
	defaultConfigSyncPollInterval      = 5 * time.Minute
	defaultConfigSyncRecompileDebounce = 250 * time.Millisecond
	defaultConfigSyncRecompileBackstop = 5 * time.Minute

	defaultRateLimitEnabled = true

	defaultRateLimitSyncInterval    = time.Second
	defaultRateLimitSyncTimeout     = 200 * time.Millisecond
	defaultRateLimitColdReadTimeout = time.Second
	defaultRateLimitRetention       = 30 * time.Second

	defaultMCPConnectRateLimitEnabled  = true
	defaultMCPConnectRateLimitSource   = 10
	defaultMCPConnectRateLimitConsumer = 100
	defaultMCPConnectRateLimitWindow   = time.Minute

	defaultConfigSyncGRPCListenAddr       = ":8083"
	defaultConfigSyncGRPCKeepaliveTime    = 30 * time.Second
	defaultConfigSyncGRPCKeepaliveTimeout = 10 * time.Second
	// defaultGRPCMaxMessageBytes is both the control plane's default UsageSync
	// message limit and the data plane's default Sync receive limit: the usage
	// list goes from one to the other in a single message.
	defaultGRPCMaxMessageBytes                     = 64 << 20
	defaultConfigSyncGRPCMinBackoff                = 1 * time.Second
	defaultConfigSyncGRPCMaxBackoff                = 30 * time.Second
	defaultConfigSyncOutboxRetention               = 24 * time.Hour
	defaultConfigSyncOutboxMaxRows           int64 = 10000
	defaultConfigSyncOutboxGapExpiry               = 30 * time.Second
	defaultConfigSyncAdminLKGMaxAge                = 7 * 24 * time.Hour
	defaultConfigSyncAdminLKGPersistInterval       = 30 * time.Second
	defaultConfigSyncTokenRevocationMode           = ConfigSyncTokenRevocationShadow
	defaultConfigSyncTokenRevocationRefresh        = 30 * time.Second
	minConfigSyncTokenRevocationRefresh            = time.Second
	defaultConfigSyncHeartbeatInterval             = 30 * time.Second
	minConfigSyncHeartbeatInterval                 = time.Second
	defaultInstanceDeploymentType                  = InstanceDeploymentSelfHosted

	configSyncKeyBytes = 32

	defaultAdminM2MAudience           = "trustgate-admin"
	defaultAdminM2MMaxTokenTTL        = 24 * time.Hour
	defaultAdminPlatformClaimRequired = true
	defaultUserTokenAudience          = "trustgate"
	defaultUserTokenJWKSTimeout       = 2 * time.Second
	maxAdminTokenMaxTTL               = 24 * time.Hour
)

type Config struct {
	ClientIP            ClientIPConfig
	AppEnv              string
	Server              ServerConfig
	Database            DatabaseConfig
	Redis               RedisConfig
	Cache               CacheConfig
	SemanticCache       SemanticCacheConfig
	SessionStore        SessionStoreConfig
	Telemetry           TelemetryConfig
	Kubernetes          KubernetesResource
	Metrics             MetricsConfig
	UsageRecords        UsageRecordsConfig
	TrafficLabels       TrafficLabelsConfig
	Playground          PlaygroundConfig
	Upstream            UpstreamConfig
	Provider            ProviderConfig
	BedrockNative       BedrockNativeConfig
	Outbound            OutboundConfig
	Catalog             CatalogConfig
	CORS                CORSConfig
	Logger              LoggerConfig
	TrustGuard          TrustGuardConfig
	FirewallComplexity  FirewallComplexityConfig
	OpenAIModeration    OpenAIModerationConfig
	ModelArmor          ModelArmorConfig
	ConfigSync          ConfigSyncConfig
	RateLimit           RateLimitConfig
	MCPConnectRateLimit MCPConnectRateLimitConfig
	RegistrationQuota   MCPOAuthRegistrationQuotaConfig
	AdminM2M            AdminM2MConfig
	UserToken           UserTokenConfig
	Usage               UsageConfig
	ManagedRegistries   ManagedRegistriesConfig
	SecretStores        SecretStoresConfig
}

// ManagedRegistriesConfig holds NeuralTrust's own provider credentials, which
// managed registries (the built-in OpenAI registry every new organization
// gets) send their requests with. They never reach the database, a config
// snapshot or an API response. Empty means managed registries of that provider
// send no credentials.
type ManagedRegistriesConfig struct {
	// OpenAIAPIKey is MANAGED_OPENAI_API_KEY.
	OpenAIAPIKey string
}

// UsageConfig controls Usage System enforcement. It is off by default, and off
// means today's behaviour: no usage states reach the data planes, nothing is
// blocked for usage and readiness does not wait for a usage list. Only the
// admin and run planes read it; DB-less data planes follow the flag in the
// snapshot.
type UsageConfig struct {
	// Enabled is USAGE_SYSTEM_ENABLED.
	Enabled bool
	// ReadyTimeout is USAGE_READY_TIMEOUT: how long a plane stays not ready
	// while it has no usage list before it serves without one and logs.
	ReadyTimeout time.Duration
	// GRPCAddr is USAGE_SYSTEM_GRPC_ADDR, the host:port of Usage System's
	// UsageSync service. Empty means the control plane only serves the states
	// cached in Redis.
	GRPCAddr string
	// GRPCInsecure is USAGE_SYSTEM_GRPC_INSECURE: plaintext for the in-cluster
	// service instead of TLS.
	GRPCInsecure bool
	// GRPCToken is USAGE_SYSTEM_GRPC_TOKEN, sent as a bearer token on the stream.
	GRPCToken string
	// GRPCKeepaliveTime is USAGE_SYSTEM_GRPC_KEEPALIVE_TIME, at least
	// minUsageGRPCKeepaliveTime: gRPC raises anything shorter to that floor,
	// which is also Usage System's keepalive enforcement MinTime.
	GRPCKeepaliveTime time.Duration
	// GRPCKeepaliveTimeout is USAGE_SYSTEM_GRPC_KEEPALIVE_TIMEOUT.
	GRPCKeepaliveTimeout time.Duration
	// GRPCMaxMessageBytes is USAGE_SYSTEM_GRPC_MAX_MESSAGE_BYTES. A snapshot
	// lists every exhausted tenant in one message, so it must fit.
	GRPCMaxMessageBytes int
	// ReconnectMinBackoff and ReconnectMaxBackoff are
	// USAGE_SYSTEM_RECONNECT_MIN_BACKOFF and USAGE_SYSTEM_RECONNECT_MAX_BACKOFF,
	// the jittered wait between UsageSync reconnects.
	ReconnectMinBackoff time.Duration
	ReconnectMaxBackoff time.Duration
	// CacheRestoreInterval and CacheRestoreMaxBackoff are
	// USAGE_CACHE_RESTORE_INTERVAL and USAGE_CACHE_RESTORE_MAX_BACKOFF, the wait
	// between attempts to load the Redis cache at boot.
	CacheRestoreInterval   time.Duration
	CacheRestoreMaxBackoff time.Duration
	// CacheWriteTimeout is USAGE_CACHE_WRITE_TIMEOUT, the bound on one chunk of
	// Redis writes.
	CacheWriteTimeout time.Duration
	// CacheRetryInterval is USAGE_CACHE_RETRY_INTERVAL, how often states a
	// failed Redis write left behind are written again.
	CacheRetryInterval time.Duration
	// CacheResyncInterval is USAGE_CACHE_RESYNC_INTERVAL, how often every held
	// state is written again, so a cache flushed while the plane runs refills.
	CacheResyncInterval time.Duration
}

// Validate checks the settings the admin and run planes use when Usage System
// is enabled. It is not part of Config.Validate: the variables may be shared
// with data planes that never read them, and those must not fail to boot over
// them.
func (u UsageConfig) Validate() error {
	if !u.Enabled {
		return nil
	}
	if u.GRPCAddr != "" {
		if host, port, err := net.SplitHostPort(u.GRPCAddr); err != nil || host == "" || port == "" {
			return fmt.Errorf("%w: USAGE_SYSTEM_GRPC_ADDR must be a well-formed host:port", errors.ErrInvalidConfig)
		}
	}
	for _, d := range []struct {
		key   string
		value time.Duration
	}{
		{"USAGE_READY_TIMEOUT", u.ReadyTimeout},
		{"USAGE_SYSTEM_GRPC_KEEPALIVE_TIME", u.GRPCKeepaliveTime},
		{"USAGE_SYSTEM_GRPC_KEEPALIVE_TIMEOUT", u.GRPCKeepaliveTimeout},
		{"USAGE_SYSTEM_RECONNECT_MIN_BACKOFF", u.ReconnectMinBackoff},
		{"USAGE_SYSTEM_RECONNECT_MAX_BACKOFF", u.ReconnectMaxBackoff},
		{"USAGE_CACHE_RESTORE_INTERVAL", u.CacheRestoreInterval},
		{"USAGE_CACHE_RESTORE_MAX_BACKOFF", u.CacheRestoreMaxBackoff},
		{"USAGE_CACHE_WRITE_TIMEOUT", u.CacheWriteTimeout},
		{"USAGE_CACHE_RETRY_INTERVAL", u.CacheRetryInterval},
		{"USAGE_CACHE_RESYNC_INTERVAL", u.CacheResyncInterval},
	} {
		if d.value <= 0 {
			return fmt.Errorf("%w: %s must be a positive duration", errors.ErrInvalidConfig, d.key)
		}
	}
	if u.GRPCKeepaliveTime < minUsageGRPCKeepaliveTime {
		return fmt.Errorf("%w: USAGE_SYSTEM_GRPC_KEEPALIVE_TIME must be at least %s", errors.ErrInvalidConfig, minUsageGRPCKeepaliveTime)
	}
	if u.ReconnectMinBackoff > u.ReconnectMaxBackoff {
		return fmt.Errorf("%w: USAGE_SYSTEM_RECONNECT_MIN_BACKOFF must not exceed USAGE_SYSTEM_RECONNECT_MAX_BACKOFF", errors.ErrInvalidConfig)
	}
	if u.CacheRestoreInterval > u.CacheRestoreMaxBackoff {
		return fmt.Errorf("%w: USAGE_CACHE_RESTORE_INTERVAL must not exceed USAGE_CACHE_RESTORE_MAX_BACKOFF", errors.ErrInvalidConfig)
	}
	if u.GRPCMaxMessageBytes <= 0 {
		return fmt.Errorf("%w: USAGE_SYSTEM_GRPC_MAX_MESSAGE_BYTES must be positive", errors.ErrInvalidConfig)
	}
	return nil
}

// AdminM2MPublicKey is one verification key advertised by the credential
// issuer. Two keys may be configured at once so the issuer can rotate without
// downtime: tokens carry the `kid` that selects the key. A single key may be
// configured without a KID, in which case it verifies every token.
type AdminM2MPublicKey struct {
	KID string `json:"kid"`
	PEM string `json:"pem"`
}

// AdminM2MConfig verifies machine-to-machine admin tokens minted by the
// NeuralTrust control plane. The signing key is asymmetric and lives outside
// TrustGate, so a compromised gateway cannot forge admin credentials, and the
// key is deliberately unrelated to ServerConfig.SecretKey (which also derives
// the vault cipher).
type AdminM2MConfig struct {
	Issuer     string
	Audience   string
	PublicKeys []AdminM2MPublicKey
	// MaxTokenTTL rejects service tokens whose own exp-iat span exceeds the
	// agreed ceiling. Verification is offline, so this span is also how long a
	// revoked credential's last token stays usable: lower it to shorten that
	// window.
	MaxTokenTTL time.Duration
	// PlatformClaimRequired turns a missing tenant claim from an implicit
	// platform-admin grant into a rejection unless `platform_admin` is set.
	// On by default: a console token needs tenant_id or an explicit
	// platform_admin claim. Set ADMIN_PLATFORM_CLAIM_REQUIRED=false only for
	// an issuer that still treats a missing tenant_id as platform admin.
	PlatformClaimRequired bool
}

// Enabled reports whether service tokens can be verified at all.
func (c AdminM2MConfig) Enabled() bool {
	return c.Issuer != "" && c.Audience != "" && len(c.PublicKeys) > 0
}

// UserTokenConfig verifies the ES256 user token published through a JWKS. The
// path is off until both Issuer and JWKSURL are set.
type UserTokenConfig struct {
	Issuer   string
	JWKSURL  string
	Audience string
	// JWKSTimeout bounds one JWKS fetch: the issuer runs in-cluster, so a slow answer fails fast.
	JWKSTimeout time.Duration
}

// Enabled reports whether user tokens can be verified at all.
func (c UserTokenConfig) Enabled() bool {
	return c.Issuer != "" && c.JWKSURL != ""
}

func (c UserTokenConfig) validate() error {
	if (c.Issuer == "") != (c.JWKSURL == "") {
		return fmt.Errorf("%w: USER_TOKEN_ISSUER and USER_TOKEN_JWKS_URL must be set together", errors.ErrInvalidConfig)
	}
	if !c.Enabled() {
		return nil
	}
	if c.Audience == "" {
		return fmt.Errorf("%w: USER_TOKEN_AUDIENCE must not be empty when user tokens are enabled", errors.ErrInvalidConfig)
	}
	if u, err := url.Parse(c.JWKSURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: USER_TOKEN_JWKS_URL must be an absolute http(s) URL", errors.ErrInvalidConfig)
	}
	return nil
}

const (
	ConfigSyncAuthModeShared    = "shared"
	ConfigSyncAuthModeSigned    = "signed"
	ConfigSyncAuthModeComposite = "composite"

	ConfigSyncPublicObserve = "observe"
	ConfigSyncPublicEnforce = "enforce"
)

// Config-sync token revocation modes. Shadow only reports the tokens enforce
// would reject, so revocations can be measured before anything is refused.
const (
	ConfigSyncTokenRevocationOff     = "off"
	ConfigSyncTokenRevocationShadow  = "shadow"
	ConfigSyncTokenRevocationEnforce = "enforce"
)

// Instance deployment types a data plane reports in its heartbeat.
const (
	InstanceDeploymentSaaS       = dataplane.DeploymentSaaS
	InstanceDeploymentSelfHosted = dataplane.DeploymentSelfHosted
)

// SharedDataPlane reports whether this deployment is the shared SaaS data
// plane, where A2A cloud credentials follow the shared data plane rules.
func (c ConfigSyncConfig) SharedDataPlane() bool {
	return c.DeploymentType == InstanceDeploymentSaaS
}

type ConfigSyncConfig struct {
	DataPlaneEnabled     bool
	Token                string // #nosec G117 -- config struct field, not a hardcoded credential
	TokenPrevious        string // #nosec G117 -- config struct field, not a hardcoded credential
	AuthMode             string
	JWTSecret            string // #nosec G117 -- config struct field, not a hardcoded credential
	JWTSecretPrevious    string // #nosec G117 -- config struct field, not a hardcoded credential
	JWTIssuer            string
	JWTAudience          string
	LKGPath              string
	LKGKey               string // #nosec G117 -- config struct field, not a hardcoded credential
	PollInterval         time.Duration
	RecompileDebounce    time.Duration
	RecompileBackstop    time.Duration
	InstanceID           string
	GRPCEndpoint         string
	GRPCListenAddr       string
	GRPCPublicListenAddr string
	GRPCPublicMode       string
	TLSCAPath            string
	TLSServerName        string
	TLSInsecure          bool
	GRPCTLSCertPath      string
	GRPCTLSKeyPath       string // #nosec G117 -- config struct field, not a hardcoded credential
	GRPCKeepaliveTime    time.Duration
	GRPCKeepaliveTimeout time.Duration
	GRPCMinBackoff       time.Duration
	GRPCMaxBackoff       time.Duration
	// GRPCMaxRecvBytes is CONFIG_SYNC_GRPC_MAX_RECV_BYTES, the largest message a
	// data plane accepts on the Sync stream. The usage list travels in one
	// message, so it must be at least the control plane's
	// USAGE_SYSTEM_GRPC_MAX_MESSAGE_BYTES, and never below its 64 MiB default.
	// Read it through MaxRecvBytes, which applies the default to a zero value.
	GRPCMaxRecvBytes int
	OutboxRetention  time.Duration
	OutboxMaxRows    int64
	// OutboxGapExpiry is how long the dispatcher waits for a missing outbox
	// seq before it stops holding its read position for it. A seq that commits
	// later is still read, through the set of expired gaps checked every cycle.
	OutboxGapExpiry time.Duration
	// IncrementalCompile is CONFIG_SYNC_INCREMENTAL_COMPILE. When set, the
	// control plane recompiles only the gateways the outbox markers name and
	// compiles as soon as a change arrives, with no debounce. Off keeps the
	// full compile on every change, and turning it off is the rollback.
	IncrementalCompile bool
	// LayeredPull is CONFIG_SYNC_LAYERED_PULL, read by the data plane. When set
	// it advertises accepts_layered and pulls snapshots as a manifest plus the
	// fragments it does not hold yet, falling back to the single blob whenever
	// the control plane does not serve a layered snapshot.
	LayeredPull bool
	// AdminLKGEnabled makes the control plane persist its compiled snapshots and
	// serve them after a restart while compiling fails.
	AdminLKGEnabled bool
	// AdminLKGMaxAge refuses a persisted snapshot older than this.
	AdminLKGMaxAge time.Duration
	// AdminLKGPersistInterval is the shortest time between two writes of the
	// persisted snapshot; compiles in between leave the latest one pending.
	AdminLKGPersistInterval time.Duration
	// TokenRevocationMode decides what the control plane does with a revoked
	// config-sync token: off, shadow or enforce.
	TokenRevocationMode string
	// TokenRevocationRefreshInterval is how often each control replica reloads
	// the stored revocations.
	TokenRevocationRefreshInterval time.Duration
	// HeartbeatInterval is how often a data plane sends its heartbeat on the
	// Sync stream, and how often the control plane refreshes last_seen for the
	// streams it holds.
	HeartbeatInterval time.Duration
	// Region is INSTANCE_REGION, the region a data plane reports in its
	// heartbeat. Informational: nothing routes on it.
	Region string
	// DeploymentType is INSTANCE_DEPLOYMENT_TYPE, saas or self-hosted, as a data
	// plane reports it in its heartbeat.
	DeploymentType string
	// SealingKey is CONFIG_SYNC_SEALING_KEY, the control plane's base64 key
	// that seals credentials in compiled snapshots. Unset serves them in clear.
	SealingKey           string // #nosec G117 -- config struct field, not a hardcoded credential
	SealingKeyID         string
	SealingKeyPrevious   string // #nosec G117 -- config struct field, not a hardcoded credential
	SealingKeyPreviousID string
}

// ConfigSyncSealingKey is a decoded snapshot sealing key and its id.
type ConfigSyncSealingKey struct {
	ID       string
	Material []byte
}

// ProxyRequestBodyLimit is the largest request body, after decoding, the LLM
// proxy listener can be set to accept (SERVER_PROXY_BODY_LIMIT_MIB), and the
// one it accepts by default.
const ProxyRequestBodyLimit = 128 << 20

type ServerConfig struct {
	AdminPort int
	// AdminHost is SERVER_ADMIN_HOST, the address the admin API listens on.
	// Empty listens on every interface, as before; 127.0.0.1 keeps the
	// management API off the network for a deployment that only reaches it
	// from the host or a sidecar.
	AdminHost string
	// AdminTLSCertFile and AdminTLSKeyFile (SERVER_ADMIN_TLS_CERT_FILE,
	// SERVER_ADMIN_TLS_KEY_FILE) are a PEM certificate chain and key the admin
	// API serves HTTPS with (TLS 1.2 or later). Both or neither: without them it
	// answers plain HTTP, for a deployment that terminates TLS in front of it.
	AdminTLSCertFile string
	AdminTLSKeyFile  string
	ProxyPort        int
	MCPPort          int
	AgentPort        int
	ReadTimeout      time.Duration
	WriteTimeout     time.Duration
	IdleTimeout      time.Duration
	// ProxyBodyBudgetMiB (SERVER_PROXY_BODY_BUDGET_MIB) bounds the memory the
	// proxy listener holds at once for request bodies past their first 8 MiB,
	// raw and decoded, until their response is written. Zero uses the default.
	// A body that does not fit in time is answered 503 with Retry-After.
	ProxyBodyBudgetMiB int64
	// ProxyBodyLimitMiB (SERVER_PROXY_BODY_LIMIT_MIB) is the largest request
	// body, after decoding, the proxy listener accepts: 8 to 128. Zero uses
	// 128; a value that is not a whole number fails validation.
	ProxyBodyLimitMiB int64
	SecretKey         string
	GatewayBaseDomain string
	MCPBaseDomain     string
	// MCPExtraBaseDomains lists further host suffixes this deployment answers
	// on, beyond MCPBaseDomain. A gateway keeps publishing its URL under
	// MCPBaseDomain; these only widen what the request router recognises, for
	// when the same cluster is also reachable under a second domain.
	MCPExtraBaseDomains []string
	// AgentBaseDomain is the suffix a gateway's A2A agent plane is published
	// under. Empty means this environment offers no agents.
	AgentBaseDomain string
	// ReservedGatewayDomains are host suffixes no tenant may claim as a
	// gateway's own domain, on top of the base domains this deployment routes
	// gateways on. GATEWAY_RESERVED_DOMAINS, comma separated.
	ReservedGatewayDomains []string
	// MCPOAuthPublicBaseURL is an optional fixed origin used as the OAuth
	// redirect_uri base for upstream MCP connect (authorize + code exchange +
	// DCR). Empty keeps the request Host (per-gateway subdomain). Set in cloud
	// so a single Google/Entra app can allowlist one host across tenants.
	// Example: https://oauth.mcp.neuraltrust.ai
	MCPOAuthPublicBaseURL string
	// MCPOAuthClientName is the client_name the gateway registers with upstream
	// MCP authorization servers through dynamic client registration — the app
	// name a user sees on the upstream's consent screen and the admin sees in
	// its third-party application list. Give each environment its own name so
	// a dev gateway never collides with the prod app registered at the same
	// upstream. Defaults to "TrustGate MCP Gateway".
	MCPOAuthClientName string
	STSIssuer          string
	STSSigningKey      string
	TrustXFCCFrom      []string
	MCPDefaultIdP      MCPDefaultIdPConfig
	GoogleWorkspaceMCP GoogleWorkspaceMCPConfig
	// ServeHybridGateways marks a proxy deployment as allowed to serve gateways
	// whose entitlements say data_plane=hybrid or dedicated. Defaults to true only on
	// config-sync data planes (the customer-run deployment those gateways belong
	// to); the hosted SaaS proxy refuses them so payloads never leave the
	// customer boundary through it. PROXY_SERVE_HYBRID_GATEWAYS overrides for
	// non-dbless customer data planes.
	ServeHybridGateways bool
	// AdminTokenMaxTTL is the furthest a console token's exp may sit in the
	// future. Tokens without exp, or beyond this horizon, are rejected.
	AdminTokenMaxTTL time.Duration
	// OAuthInsecureCookies lets the MCP OAuth flow cookies drop the Secure
	// attribute on plain-http hosts other than loopback (local DNS, on-prem over
	// http). Leave it off wherever the MCP plane is served over https.
	OAuthInsecureCookies bool
	// StoredSecretsEncryptionEnabled makes the registry and auth repositories
	// store credentials encrypted (enc:v1) and runs the startup backfill that
	// encrypts rows written before, on the admin and run planes. Every read
	// path decrypts enc:v1 values whatever its value. A version older than the
	// one that introduced it cannot read those values, so upgrade every plane
	// in one deploy and do not roll back past it.
	// STORED_SECRETS_ENCRYPTION_ENABLED, default true.
	StoredSecretsEncryptionEnabled bool
	// StoredSecretsKey encrypts stored credentials in place of SecretKey, so the
	// key that signs tokens can be replaced without losing them
	// (STORED_SECRETS_KEY, at least 32 bytes). Empty uses SecretKey.
	StoredSecretsKey string // #nosec G117 -- config struct field, not a hardcoded credential
	// StoredSecretsReadKeys only decrypt: a new key every replica must read
	// before any writes with it, or a replaced one that stored values may still
	// be under (STORED_SECRETS_READ_KEYS, comma-separated, no spaces).
	StoredSecretsReadKeys []string
	// ConsoleEventsURL is where the control plane tells the console about a
	// personal key the MCP Store's page created, rotated or revoked, so the
	// console audits it and links the key to its models as it does for the
	// Portal's (CONSOLE_EVENTS_URL, e.g.
	// https://app.neuraltrust.ai/api/internal/trustgate/personal-key-events).
	// Signed with SecretKey, the secret the console already shares. Empty: the
	// console is not told, and a new key reaches its models on the console's
	// next reconcile. The proxy planes post key_group_budget_reached here too,
	// the first time a group budget's limit is reached in a month, so set it
	// on every plane that serves /store/v1 for the console to hear of them.
	ConsoleEventsURL string
	// ConsoleModelRequestsURL is where the MCP Store's request tool asks the
	// console about a request for a provider's models, and files it once the
	// person sends their reason, so Access → Approvals decides it as it does the
	// Portal's (CONSOLE_MODEL_REQUESTS_URL, e.g.
	// https://app.neuraltrust.ai/api/internal/trustgate/llm-access-requests).
	// Signed with SecretKey, like ConsoleEventsURL. Empty: the Store offers no
	// request tool, and users ask from the Portal.
	ConsoleModelRequestsURL string
}

// DefaultAdminTokenMaxTTL is the AdminTokenMaxTTL used when the setting is
// absent or invalid.
const DefaultAdminTokenMaxTTL = time.Hour

const (
	// defaultUsageReadyTimeout bounds how long a plane waits for its first
	// usage list before it reports ready without one.
	defaultUsageReadyTimeout = 30 * time.Second

	defaultUsageGRPCKeepaliveTime      = 30 * time.Second
	defaultUsageGRPCKeepaliveTimeout   = 10 * time.Second
	defaultUsageGRPCMaxMessageBytes    = defaultGRPCMaxMessageBytes
	defaultUsageReconnectMinBackoff    = time.Second
	defaultUsageReconnectMaxBackoff    = 30 * time.Second
	defaultUsageCacheRestoreInterval   = 2 * time.Second
	defaultUsageCacheRestoreMaxBackoff = time.Minute
	defaultUsageCacheWriteTimeout      = 3 * time.Second
	defaultUsageCacheRetryInterval     = 10 * time.Second
	defaultUsageCacheResyncInterval    = 5 * time.Minute

	// minUsageGRPCKeepaliveTime is gRPC's floor for client keepalive pings.
	minUsageGRPCKeepaliveTime = 10 * time.Second
)

type MCPDefaultIdPConfig struct {
	Issuer       string
	AuthorizeURL string
	TokenURL     string
	JWKSURL      string
	ClientID     string
	ClientSecret string // #nosec G117 -- config struct field, not a hardcoded credential
	Audiences    []string
	Scopes       []string
	// SessionMaxAge is the absolute lifetime of an MCP session brokered through
	// the built-in identity provider. Refreshing past it forces a new platform
	// login so org, groups and store_access are re-derived. Zero (the default)
	// sets none: a session lasts while its client keeps refreshing it.
	SessionMaxAge time.Duration
}

type GoogleWorkspaceMCPConfig struct {
	ClientID     string
	ClientSecret string // #nosec G117 -- config struct field, not a hardcoded credential
}

type DatabaseConfig struct {
	Login             PostgresLogin
	AzureScope        string
	Host              string
	Port              int
	User              string
	Password          string // #nosec G117 -- config struct field, not a hardcoded credential
	Name              string
	SSLMode           string
	SSLRootCert       string
	MinConns          int32
	MaxConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	ConnectTimeout    time.Duration
	// Role is the PostgreSQL role every session on the service database runs
	// as (the "role" startup parameter), in the main pool and in the telemetry
	// fallback pool, so the objects they create belong to it rather than to the
	// login principal. Empty keeps the login's own role.
	Role string
}

type RedisConfig struct {
	Login             string
	Host              string
	Port              int
	Password          string
	DB                int
	TLSEnabled        bool
	TLSInsecureVerify bool
	Username          string
	CacheName         string
	AWSServerless     bool
	// Cluster selects a Redis Cluster client seeded with Host:Port. A cluster
	// has a single database, so DB must be 0.
	Cluster bool
	// TLSCAFile is a PEM bundle that replaces the system roots when verifying
	// the Redis server certificate.
	TLSCAFile string
	// KeyScope namespaces the keys and channels global to this plane, for
	// planes that share one Redis database. Empty keeps the unscoped names.
	KeyScope string
}

type CacheConfig struct {
	LocalTTL time.Duration
}

type SemanticCacheConfig struct {
	VectorStore string
}

type SessionStoreConfig struct {
	Enabled bool
	TTL     time.Duration
}

type TelemetryConfig struct {
	Enabled                bool
	ExportersFile          string
	ExportersMetadata      string
	ExportersRaw           string
	EnableRequestTraces    bool
	EnablePluginTraces     bool
	OpsMetricsEnabled      bool
	OpsTracesEnabled       bool
	OpsTracesSamplingRatio float64
	// OpsTracesProbeSamplingRatio governs health and readiness routes only.
	// Unlike OpsTracesSamplingRatio, 0 is a meaningful value here: it drops
	// probe spans entirely while leaving request traces untouched.
	OpsTracesProbeSamplingRatio float64
	OTLP                        OTLPConfig
}

// OTLPConfig holds the process-level OTEL_EXPORTER_OTLP_* settings. Endpoint
// carries the product-event log path (/v1/logs), so the operational signals get
// their own endpoints rather than deriving one from it.
type OTLPConfig struct {
	Endpoint        string
	TracesEndpoint  string
	MetricsEndpoint string
	Headers         map[string]string
	Protocol        string
	Timeout         time.Duration
	Insecure        bool
	Compression     string
}

// UsageRecordsConfig drives the usage metering records. OTLP holds only the
// USAGE_RECORDS_OTLP_* values; without an endpoint of its own the pipeline uses
// the operator's OTEL_EXPORTER_OTLP_* collector, headers and transport.
type UsageRecordsConfig struct {
	Enabled   bool
	QueueSize int
	OTLP      OTLPConfig
}

type MetricsConfig struct {
	Enabled       bool
	QueueSize     int
	WorkerCount   int
	FlushInterval time.Duration
}

type TrafficLabelsConfig struct {
	IntakeQueueSize       int
	IntakeWorkers         int
	IntakeMaxBodyBytes    int
	IntakeMaxBufferBytes  int64
	EnqueueTimeout        time.Duration
	ClassifierTimeout     time.Duration
	MaxTokens             int
	CacheTTL              time.Duration
	ConversationTTL       time.Duration
	StreamMaxLen          int64
	StreamRetention       time.Duration
	GatewayQuotaPerSecond int64
	Concurrency           int
	BatchMaxTexts         int
	ClaimMinIdle          time.Duration
	MaxAttempts           int
}

type PlaygroundConfig struct {
	TraceStoreEnabled bool
	TraceStoreTTL     time.Duration
	// TokenPublicKeys verify RS256 playground tokens minted by the control
	// plane (PLAYGROUND_TOKEN_PUBLIC_KEYS, same format as
	// ADMIN_M2M_PUBLIC_KEYS, which it falls back to when unset). Data planes
	// also pick keys up from the config-sync snapshot, so hybrid installs can
	// leave this empty. HS256 tokens signed with SERVER_SECRET_KEY keep
	// working either way.
	TokenPublicKeys []AdminM2MPublicKey
}

type UpstreamConfig struct {
	Timeout          time.Duration
	ErrorPassthrough bool
}

type ProviderConfig struct {
	RequestTimeout        time.Duration
	ResponseHeaderTimeout time.Duration
	// MaxRetries (PROVIDER_MAX_RETRIES, default 0) is how many more times a
	// call that failed with a transport error, a 5xx, a 429 or a 408 is sent to
	// the same backend. A timeout is never retried there whatever this says:
	// the provider may still finish the first call and charge for it.
	MaxRetries int
}

// BedrockNativeConfig tunes the relay of native Bedrock Runtime calls. Every limit
// bounds work or memory a client can cause: a negative value is refused at load,
// and a zero one, as in a Config built by hand, means the default.
type BedrockNativeConfig struct {
	// LookupWait is how long a call waits for the model behind an application
	// inference profile ARN to be looked up before it goes on unpriced.
	LookupWait time.Duration
	// ToolHold is how long a streamed tool call is held, from its first frame, so
	// its input can be inspected whole.
	ToolHold time.Duration
	// MaxResponseBytes bounds a buffered Bedrock answer.
	MaxResponseBytes int64
	// ResolverMaxInFlight is the model lookups in flight across every registry,
	// ResolverMaxPerRegistry the ones a single registry can have, and
	// ResolverCacheEntries what is remembered for each registry.
	ResolverMaxInFlight    int
	ResolverMaxPerRegistry int
	ResolverCacheEntries   int
	// ResolverResolvedTTL and ResolverUnresolvedTTL are how long a model and a
	// failed lookup are remembered.
	ResolverResolvedTTL   time.Duration
	ResolverUnresolvedTTL time.Duration
	// ResolverControlPlaneTimeout bounds one control plane call.
	ResolverControlPlaneTimeout time.Duration
}

// OutboundConfig governs every outbound client whose destination a tenant can
// steer: provider base_url, OAuth/OIDC/STS/introspection endpoints, telemetry
// exporters.
type OutboundConfig struct {
	// AllowPrivateNetworks lets those clients dial loopback, RFC1918,
	// link-local and other non-public addresses. On by default: hybrid and
	// self-hosted gateways serve one operator and reach its private model
	// hosts, IdPs and collectors. The destinations are tenant input, so shared
	// gateways turn it off (OUTBOUND_ALLOW_PRIVATE_NETWORKS=false, in
	// testdata/shared-gateway.env).
	AllowPrivateNetworks bool
}

type CatalogConfig struct {
	ModelsDevBaseURL string
}

type CORSConfig struct {
	AllowOrigins     []string
	AllowMethods     []string
	AllowHeaders     []string
	ExposeHeaders    []string
	AllowCredentials bool
	MaxAge           string
}

type LoggerConfig struct {
	Level       slog.Level
	Format      string
	FileEnabled bool
}

type TrustGuardConfig struct {
	BaseURL      string
	Timeout      time.Duration
	ClientID     string
	ClientSecret string
}

// FirewallComplexityConfig configures the scorer and its expected artifact revision.
// When FIREWALL_JWT is set it wins over SecretKey: ClientID and ClientSecret
// hold its OAuth client, or JWTError says why it was rejected.
type FirewallComplexityConfig struct {
	BaseURL       string
	BaseURLSource string
	SecretKey     string // #nosec G117 -- config struct field, not a hardcoded credential
	JWTSet        bool
	JWTError      error
	ClientID      string
	ClientSecret  string // #nosec G117 -- config struct field, not a hardcoded credential
	Timeout       time.Duration
	ModelRevision string
}

type OpenAIModerationConfig struct {
	BaseURL string
	Timeout time.Duration
}

// ModelArmorConfig configures the REST client used by the google_model_armor
// guardrail plugin (pkg/infra/plugins/googlemodelarmor). BaseURL overrides Model
// Armor's regional host — Model Armor has no global endpoint — for tests or
// a private egress proxy; leave it empty in production so each call
// addresses the region its own request names.
//
// AllowAmbientIdentity lets a policy authenticate as the gateway pod's own
// identity (no credentials, or impersonate_service_account, which the pod
// identity performs). That identity is shared by every tenant on the gateway,
// so on a multi-tenant deploy it is a cross-tenant confused deputy. On by
// default for single-operator (hybrid, self-hosted) gateways; shared gateways
// turn it off (MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY=false, in
// testdata/shared-gateway.env).
type ModelArmorConfig struct {
	BaseURL              string
	Timeout              time.Duration
	AllowAmbientIdentity bool
}

type RateLimitConfig struct {
	Enabled bool
	// SyncInterval is how often the in-memory plan counters are reconciled with
	// Redis. Overshoot past a cap is bounded by the tenant's request rate times
	// this interval.
	SyncInterval time.Duration
	// SyncTimeout bounds one round trip to Redis from the sync loop. A request
	// that already has a counter does not wait on it.
	SyncTimeout time.Duration
	// ColdReadTimeout bounds the one Redis read that fills a slot this pod does
	// not have yet. It is longer than SyncTimeout because that read can be the
	// first command on the connection. A hard error still fails open.
	ColdReadTimeout time.Duration
	// FailedRetention is how long usage that could not be synced is kept for
	// resending, from its first failure, before it is dropped and counted.
	FailedRetention time.Duration
}

// DefaultOAuthRegistrationMaxClients is the initial observation threshold for one Redis deployment.
const DefaultOAuthRegistrationMaxClients = 4096

// MCPOAuthRegistrationQuotaConfig controls the regional dynamic registration capacity.
type MCPOAuthRegistrationQuotaConfig struct {
	MaxClients int
	Enforced   bool
}

type MCPConnectRateLimitConfig struct {
	Enabled           bool
	SourceLimit       int
	ConsumerLimit     int
	Window            time.Duration
	TrustedProxyCIDRs []netip.Prefix
}

func LoadConfig() (*Config, error) {
	clientIP, err := getClientIPConfig()
	if err != nil {
		return nil, err
	}
	mcpConnectRateLimit, err := getMCPConnectRateLimitConfig()
	if err != nil {
		return nil, err
	}
	registrationMax, err := parsePositiveIntEnv("MCP_OAUTH_REGISTRATION_MAX_CLIENTS", DefaultOAuthRegistrationMaxClients)
	if err != nil {
		return nil, err
	}
	registrationEnforced, err := parseStrictBoolEnv("MCP_OAUTH_REGISTRATION_QUOTA_ENFORCED", false)
	if err != nil {
		return nil, err
	}
	rateLimit, err := getRateLimitConfig()
	if err != nil {
		return nil, err
	}
	secretStores, err := getSecretStoresConfig()
	if err != nil {
		return nil, err
	}
	redisConfig := getRedisConfig()
	cfg := &Config{
		ClientIP:            clientIP,
		AppEnv:              getEnv("APP_ENV", defaultAppEnv),
		Server:              getServerConfig(),
		Database:            getDatabaseConfig(),
		Redis:               redisConfig,
		Cache:               getCacheConfig(),
		SemanticCache:       getSemanticCacheConfig(redisConfig.Cluster),
		SessionStore:        getSessionStoreConfig(),
		Telemetry:           getTelemetryConfig(),
		Kubernetes:          getKubernetesResource(),
		Metrics:             getMetricsConfig(),
		UsageRecords:        getUsageRecordsConfig(),
		TrafficLabels:       getTrafficLabelsConfig(),
		Playground:          getPlaygroundConfig(),
		Upstream:            getUpstreamConfig(),
		Provider:            getProviderConfig(),
		BedrockNative:       getBedrockNativeConfig(),
		Outbound:            getOutboundConfig(),
		Catalog:             getCatalogConfig(),
		CORS:                getCORSConfig(),
		Logger:              getLoggerConfig(),
		TrustGuard:          getTrustGuardConfig(),
		FirewallComplexity:  getFirewallComplexityConfig(),
		OpenAIModeration:    getOpenAIModerationConfig(),
		ModelArmor:          getModelArmorConfig(),
		ConfigSync:          getConfigSyncConfig(),
		RateLimit:           rateLimit,
		MCPConnectRateLimit: mcpConnectRateLimit,
		RegistrationQuota:   MCPOAuthRegistrationQuotaConfig{MaxClients: registrationMax, Enforced: registrationEnforced},
		AdminM2M:            getAdminM2MConfig(),
		UserToken:           getUserTokenConfig(),
		Usage:               getUsageConfig(),
		ManagedRegistries:   ManagedRegistriesConfig{OpenAIAPIKey: getEnv("MANAGED_OPENAI_API_KEY", "")},
		SecretStores:        secretStores,
	}
	// The playground verifier trusts the admin M2M issuer keys by default, so
	// a SaaS deployment that already mints M2M tokens needs no extra config.
	if len(cfg.Playground.TokenPublicKeys) == 0 {
		cfg.Playground.TokenPublicKeys = cfg.AdminM2M.PublicKeys
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func getServerConfig() ServerConfig {
	return ServerConfig{
		AdminPort:          getEnvInt("SERVER_ADMIN_PORT", defaultServerAdminPort),
		AdminHost:          strings.TrimSpace(getEnv("SERVER_ADMIN_HOST", "")),
		AdminTLSCertFile:   strings.TrimSpace(getEnv("SERVER_ADMIN_TLS_CERT_FILE", "")),
		AdminTLSKeyFile:    strings.TrimSpace(getEnv("SERVER_ADMIN_TLS_KEY_FILE", "")),
		ProxyPort:          getEnvInt("SERVER_PROXY_PORT", defaultServerProxyPort),
		MCPPort:            getEnvInt("SERVER_MCP_PORT", defaultServerMCPPort),
		AgentPort:          getEnvInt("SERVER_AGENT_PORT", defaultServerAgentPort),
		ReadTimeout:        getEnvDuration("SERVER_READ_TIMEOUT", defaultServerReadTimeout),
		WriteTimeout:       getEnvDuration("SERVER_WRITE_TIMEOUT", defaultServerWriteTimeout),
		IdleTimeout:        getEnvDuration("SERVER_IDLE_TIMEOUT", defaultServerIdleTimeout),
		ProxyBodyBudgetMiB: getEnvInt64("SERVER_PROXY_BODY_BUDGET_MIB", defaultProxyBodyBudgetMiB),
		ProxyBodyLimitMiB:  proxyBodyLimitMiBFromEnv(),
		SecretKey:          getEnv("SERVER_SECRET_KEY", ""),
		GatewayBaseDomain: getEnv(
			"GATEWAY_BASE_DOMAIN",
			defaultGatewayBaseDomain,
		),
		MCPBaseDomain: getEnv(
			"MCP_BASE_DOMAIN",
			defaultMCPBaseDomain,
		),
		MCPExtraBaseDomains:            splitCSV(getEnv("MCP_EXTRA_BASE_DOMAINS", "")),
		AgentBaseDomain:                getEnv("AGENT_BASE_DOMAIN", ""),
		ReservedGatewayDomains:         splitCSV(getEnv("GATEWAY_RESERVED_DOMAINS", defaultReservedGatewayDomains)),
		MCPOAuthPublicBaseURL:          strings.TrimSpace(getEnv("MCP_OAUTH_PUBLIC_BASE_URL", "")),
		MCPOAuthClientName:             strings.TrimSpace(getEnv("MCP_OAUTH_CLIENT_NAME", "")),
		STSIssuer:                      getEnv("STS_ISSUER", "trustgate"),
		STSSigningKey:                  getEnv("STS_SIGNING_KEY", ""),
		TrustXFCCFrom:                  splitCSV(getEnv("TRUST_XFCC_FROM", "")),
		ServeHybridGateways:            getEnvBool("PROXY_SERVE_HYBRID_GATEWAYS", DBLessDataPlaneEnabled()),
		AdminTokenMaxTTL:               min(getEnvDuration("ADMIN_TOKEN_MAX_TTL", DefaultAdminTokenMaxTTL), maxAdminTokenMaxTTL),
		OAuthInsecureCookies:           getEnvBool("MCP_OAUTH_INSECURE_COOKIES", false),
		StoredSecretsEncryptionEnabled: getEnvBool("STORED_SECRETS_ENCRYPTION_ENABLED", defaultStoredSecretsEncryptionEnabled),
		StoredSecretsKey:               getEnv("STORED_SECRETS_KEY", ""),
		StoredSecretsReadKeys:          splitKeys(getEnv("STORED_SECRETS_READ_KEYS", "")),
		ConsoleEventsURL:               strings.TrimSpace(getEnv("CONSOLE_EVENTS_URL", "")),
		ConsoleModelRequestsURL:        strings.TrimSpace(getEnv("CONSOLE_MODEL_REQUESTS_URL", "")),
		MCPDefaultIdP: MCPDefaultIdPConfig{
			Issuer:        getEnv("MCP_DEFAULT_IDP_ISSUER", ""),
			AuthorizeURL:  getEnv("MCP_DEFAULT_IDP_AUTHORIZE_URL", ""),
			TokenURL:      getEnv("MCP_DEFAULT_IDP_TOKEN_URL", ""),
			JWKSURL:       getEnv("MCP_DEFAULT_IDP_JWKS_URL", ""),
			ClientID:      getEnv("MCP_DEFAULT_IDP_CLIENT_ID", ""),
			ClientSecret:  getEnv("MCP_DEFAULT_IDP_CLIENT_SECRET", ""),
			Audiences:     splitCSV(getEnv("MCP_DEFAULT_IDP_AUDIENCE", "")),
			Scopes:        splitCSV(getEnv("MCP_DEFAULT_IDP_SCOPES", "")),
			SessionMaxAge: getEnvDuration("MCP_DEFAULT_IDP_SESSION_MAX_AGE", 0),
		},
		GoogleWorkspaceMCP: GoogleWorkspaceMCPConfig{
			ClientID:     getEnv("GOOGLE_WORKSPACE_MCP_CLIENT_ID", ""),
			ClientSecret: getEnv("GOOGLE_WORKSPACE_MCP_CLIENT_SECRET", ""),
		},
	}
}

func getDatabaseConfig() DatabaseConfig {
	login := normalizePostgresLogin(PostgresLogin(os.Getenv("POSTGRES_LOGIN")))
	password := getEnv("DB_PASSWORD", defaultDBPassword)
	if login.UsesTokenAuth() {
		password = ""
	}
	azureScope := strings.TrimSpace(getEnv("DB_AZURE_SCOPE", DefaultAzureScope))
	if azureScope == "" {
		azureScope = DefaultAzureScope
	}

	return DatabaseConfig{
		Login:             login,
		Role:              strings.TrimSpace(os.Getenv("POSTGRES_ROLE")),
		Host:              getEnv("DB_HOST", defaultDBHost),
		Port:              getEnvInt("DB_PORT", defaultDBPort),
		User:              getEnv("DB_USER", defaultDBUser),
		Password:          password,
		Name:              getEnv("DB_NAME", defaultDBName),
		SSLMode:           getEnv("DB_SSL_MODE", defaultDBSSLMode),
		AzureScope:        azureScope,
		SSLRootCert:       getEnv("DB_SSL_ROOT_CERT", ""),
		MinConns:          getEnvInt32("DB_MIN_CONNS", defaultDBMinConns),
		MaxConns:          getEnvInt32("DB_MAX_CONNS", defaultDBMaxConns),
		MaxConnLifetime:   getEnvDuration("DB_MAX_CONN_LIFETIME", defaultDBMaxConnLifetime),
		MaxConnIdleTime:   getEnvDuration("DB_MAX_CONN_IDLE_TIME", defaultDBMaxConnIdleTime),
		HealthCheckPeriod: getEnvDuration("DB_HEALTH_CHECK_PERIOD", defaultDBHealthCheckPeriod),
		ConnectTimeout:    getEnvDuration("DB_CONNECT_TIMEOUT", defaultDBConnectTimeout),
	}
}

func getRedisConfig() RedisConfig {
	login := normalizeRedisLogin(os.Getenv("REDIS_LOGIN"))
	password := getEnv("REDIS_PASSWORD", "")
	if login == redisLoginAWS || login == redisLoginGCP {
		password = ""
	}
	cluster := getEnvBool("REDIS_CLUSTER", false)
	db := defaultRedisDB
	if cluster {
		db = 0
	}

	return RedisConfig{
		Login:             login,
		Host:              getEnv("REDIS_HOST", defaultRedisHost),
		Port:              getEnvInt("REDIS_PORT", defaultRedisPort),
		Password:          password,
		DB:                getEnvInt("REDIS_DB", db),
		TLSEnabled:        getEnvBool("REDIS_TLS_ENABLED", defaultRedisTLS),
		TLSInsecureVerify: getEnvBool("REDIS_TLS_INSECURE_VERIFY", false),
		Username:          strings.TrimSpace(getEnv("REDIS_USERNAME", "")),
		CacheName:         strings.TrimSpace(getEnv("REDIS_CACHE_NAME", "")),
		AWSServerless:     getEnvBool("REDIS_AWS_SERVERLESS", false),
		Cluster:           cluster,
		TLSCAFile:         strings.TrimSpace(getEnv("REDIS_TLS_CA_FILE", "")),
		KeyScope:          strings.TrimSpace(getEnv("REDIS_KEY_SCOPE", "")),
	}
}

func normalizeRedisLogin(login string) string {
	normalized := strings.ToLower(strings.TrimSpace(login))
	if normalized == "" {
		return redisLoginDefault
	}
	return normalized
}

func getCacheConfig() CacheConfig {
	return CacheConfig{
		LocalTTL: getEnvDuration("CACHE_LOCAL_TTL", defaultCacheLocalTTL),
	}
}

// getSemanticCacheConfig defaults the vector store to in_memory on a Redis
// cluster, which cannot be relied on to serve RediSearch (FT.*).
func getSemanticCacheConfig(redisCluster bool) SemanticCacheConfig {
	store := defaultSemanticCacheVectorStore
	if redisCluster {
		store = defaultClusterSemanticCacheVectorStore
	}
	return SemanticCacheConfig{
		VectorStore: strings.ToLower(strings.TrimSpace(getEnv("SEMANTIC_CACHE_VECTOR_STORE", store))),
	}
}

func getSessionStoreConfig() SessionStoreConfig {
	return SessionStoreConfig{
		Enabled: getEnvBool("SESSION_STORE_ENABLED", defaultSessionStoreEnabled),
		TTL:     getEnvDuration("SESSION_STORE_TTL", defaultSessionStoreTTL),
	}
}

func getTelemetryConfig() TelemetryConfig {
	return TelemetryConfig{
		Enabled:             getEnvBool("TELEMETRY_ENABLED", defaultTelemetryEnabled),
		ExportersFile:       getEnvAllowEmpty("TELEMETRY_EXPORTERS_FILE", defaultTelemetryExportersFile),
		ExportersMetadata:   getEnv("TELEMETRY_EXPORTERS_METADATA", ""),
		ExportersRaw:        getEnv("TELEMETRY_EXPORTERS_RAW", ""),
		EnableRequestTraces: getEnvBool("TELEMETRY_ENABLE_REQUEST_TRACES", defaultTelemetryEnableRequestTraces),
		EnablePluginTraces:  getEnvBool("TELEMETRY_ENABLE_PLUGIN_TRACES", defaultTelemetryEnablePluginTraces),
		OpsMetricsEnabled:   getEnvBool("OPS_METRICS_ENABLED", defaultOpsMetricsEnabled),
		OpsTracesEnabled:    getEnvBool("OPS_TRACES_ENABLED", defaultOpsTracesEnabled),
		OpsTracesSamplingRatio: getEnvFloat(
			"OPS_TRACES_SAMPLING_RATIO", defaultOpsTracesSamplingRatio,
		),
		OpsTracesProbeSamplingRatio: getEnvFloat(
			"OPS_TRACES_PROBE_SAMPLING_RATIO", defaultOpsTracesProbeSamplingRatio,
		),
		OTLP: getOTLPConfig(),
	}
}

func getOTLPConfig() OTLPConfig {
	return OTLPConfig{
		Endpoint:        getEnv("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		TracesEndpoint:  getEnv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", ""),
		MetricsEndpoint: getEnv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", ""),
		Headers:         parseOTLPHeaders(getEnv("OTEL_EXPORTER_OTLP_HEADERS", "")),
		Protocol:        getEnv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
		Timeout:         getOTLPTimeout(),
		Insecure:        getEnvBool("OTEL_EXPORTER_OTLP_INSECURE", false),
		Compression:     getEnv("OTEL_EXPORTER_OTLP_COMPRESSION", ""),
	}
}

func getOTLPTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TIMEOUT"))
	if raw == "" {
		return 0
	}
	if ms, err := strconv.Atoi(raw); err == nil {
		if ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
	} else if parsed, perr := time.ParseDuration(raw); perr == nil && parsed > 0 {
		return parsed
	}
	slog.Warn("invalid OTEL_EXPORTER_OTLP_TIMEOUT, falling back to default",
		slog.String("value", sanitizeLogValue(raw)))
	return 0
}

func parseOTLPHeaders(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		key, value, ok := strings.Cut(pair, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			continue
		}
		out[key] = strings.TrimSpace(value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func getTrafficLabelsConfig() TrafficLabelsConfig {
	return TrafficLabelsConfig{
		IntakeQueueSize:      getEnvInt("TRAFFIC_LABELS_INTAKE_QUEUE_SIZE", defaultTrafficLabelsIntakeQueueSize),
		IntakeWorkers:        getEnvInt("TRAFFIC_LABELS_INTAKE_WORKERS", defaultTrafficLabelsIntakeWorkers),
		IntakeMaxBodyBytes:   getEnvInt("TRAFFIC_LABELS_INTAKE_MAX_BODY_BYTES", defaultTrafficLabelsIntakeMaxBodyBytes),
		IntakeMaxBufferBytes: getEnvInt64("TRAFFIC_LABELS_INTAKE_MAX_BUFFER_BYTES", defaultTrafficLabelsIntakeMaxBuffer),
		EnqueueTimeout:       getEnvDuration("TRAFFIC_LABELS_ENQUEUE_TIMEOUT", defaultTrafficLabelsEnqueueTimeout),
		ClassifierTimeout:    getEnvDuration("TRAFFIC_LABELS_TIMEOUT", defaultTrafficLabelsTimeout),
		MaxTokens:            getEnvInt("TRAFFIC_LABELS_MAX_TOKENS", defaultTrafficLabelsMaxTokens),
		CacheTTL:             getEnvDuration("TRAFFIC_LABELS_CACHE_TTL", defaultTrafficLabelsCacheTTL),
		ConversationTTL:      getEnvDuration("TRAFFIC_LABELS_CONVERSATION_TTL", defaultTrafficLabelsConversationTTL),

		StreamMaxLen:          getEnvInt64("TRAFFIC_LABELS_STREAM_MAX_LEN", defaultTrafficLabelsStreamMaxLen),
		StreamRetention:       getEnvDuration("TRAFFIC_LABELS_STREAM_RETENTION", defaultTrafficLabelsStreamRetention),
		GatewayQuotaPerSecond: getEnvInt64("TRAFFIC_LABELS_GATEWAY_QUOTA_PER_SEC", defaultTrafficLabelsGatewayQuota),
		Concurrency:           getEnvInt("TRAFFIC_LABELS_CONCURRENCY", defaultTrafficLabelsConcurrency),
		BatchMaxTexts:         getEnvInt("TRAFFIC_LABELS_BATCH_MAX_TEXTS", defaultTrafficLabelsBatchMaxTexts),
		ClaimMinIdle:          getEnvDuration("TRAFFIC_LABELS_CLAIM_MIN_IDLE", defaultTrafficLabelsClaimMinIdle),
		MaxAttempts:           getEnvInt("TRAFFIC_LABELS_MAX_ATTEMPTS", defaultTrafficLabelsMaxAttempts),
	}
}

func getUsageConfig() UsageConfig {
	return UsageConfig{
		Enabled:                getEnvBool("USAGE_SYSTEM_ENABLED", false),
		ReadyTimeout:           getEnvDuration("USAGE_READY_TIMEOUT", defaultUsageReadyTimeout),
		GRPCAddr:               strings.TrimSpace(getEnv("USAGE_SYSTEM_GRPC_ADDR", "")),
		GRPCInsecure:           getEnvBool("USAGE_SYSTEM_GRPC_INSECURE", false),
		GRPCToken:              getEnv("USAGE_SYSTEM_GRPC_TOKEN", ""),
		GRPCKeepaliveTime:      getEnvDuration("USAGE_SYSTEM_GRPC_KEEPALIVE_TIME", defaultUsageGRPCKeepaliveTime),
		GRPCKeepaliveTimeout:   getEnvDuration("USAGE_SYSTEM_GRPC_KEEPALIVE_TIMEOUT", defaultUsageGRPCKeepaliveTimeout),
		GRPCMaxMessageBytes:    getEnvInt("USAGE_SYSTEM_GRPC_MAX_MESSAGE_BYTES", defaultUsageGRPCMaxMessageBytes),
		ReconnectMinBackoff:    getEnvDuration("USAGE_SYSTEM_RECONNECT_MIN_BACKOFF", defaultUsageReconnectMinBackoff),
		ReconnectMaxBackoff:    getEnvDuration("USAGE_SYSTEM_RECONNECT_MAX_BACKOFF", defaultUsageReconnectMaxBackoff),
		CacheRestoreInterval:   getEnvDuration("USAGE_CACHE_RESTORE_INTERVAL", defaultUsageCacheRestoreInterval),
		CacheRestoreMaxBackoff: getEnvDuration("USAGE_CACHE_RESTORE_MAX_BACKOFF", defaultUsageCacheRestoreMaxBackoff),
		CacheWriteTimeout:      getEnvDuration("USAGE_CACHE_WRITE_TIMEOUT", defaultUsageCacheWriteTimeout),
		CacheRetryInterval:     getEnvDuration("USAGE_CACHE_RETRY_INTERVAL", defaultUsageCacheRetryInterval),
		CacheResyncInterval:    getEnvDuration("USAGE_CACHE_RESYNC_INTERVAL", defaultUsageCacheResyncInterval),
	}
}

func getUsageRecordsConfig() UsageRecordsConfig {
	return UsageRecordsConfig{
		Enabled:   getEnvBool("USAGE_RECORDS_ENABLED", defaultUsageRecordsEnabled),
		QueueSize: getEnvInt("USAGE_RECORDS_QUEUE_SIZE", defaultUsageRecordsQueue),
		OTLP: OTLPConfig{
			Endpoint: getEnv("USAGE_RECORDS_OTLP_ENDPOINT", ""),
			Protocol: getEnv("USAGE_RECORDS_OTLP_PROTOCOL", ""),
			Headers:  parseOTLPHeaders(getEnv("USAGE_RECORDS_OTLP_HEADERS", "")),
			Timeout:  getEnvDuration("USAGE_RECORDS_OTLP_TIMEOUT", 0),
			Insecure: getEnvBool("USAGE_RECORDS_OTLP_INSECURE", false),
		},
	}
}

func getMetricsConfig() MetricsConfig {
	return MetricsConfig{
		Enabled:       getEnvBool("METRICS_ENABLED", defaultMetricsEnabled),
		QueueSize:     getEnvInt("METRICS_QUEUE_SIZE", defaultMetricsQueueSize),
		WorkerCount:   getEnvInt("METRICS_WORKER_COUNT", defaultMetricsWorkerCount),
		FlushInterval: getEnvDuration("METRICS_FLUSH_INTERVAL", defaultMetricsFlushInterval),
	}
}

func getPlaygroundConfig() PlaygroundConfig {
	ttl := getEnvDuration("PLAYGROUND_TRACE_STORE_TTL", defaultPlaygroundTraceStoreTTL)
	if ttl <= 0 {
		ttl = defaultPlaygroundTraceStoreTTL
	}
	return PlaygroundConfig{
		TraceStoreEnabled: getEnvBool("PLAYGROUND_TRACE_STORE_ENABLED", defaultPlaygroundTraceStoreEnabled),
		TraceStoreTTL:     ttl,
		TokenPublicKeys:   parseAdminM2MPublicKeys(getEnv("PLAYGROUND_TOKEN_PUBLIC_KEYS", "")),
	}
}

func getUpstreamConfig() UpstreamConfig {
	return UpstreamConfig{
		Timeout:          getEnvDuration("UPSTREAM_TIMEOUT", defaultUpstreamTimeout),
		ErrorPassthrough: getEnvBool("UPSTREAM_ERROR_PASSTHROUGH", defaultUpstreamErrorPassthrough),
	}
}

func getProviderConfig() ProviderConfig {
	requestTimeout := getEnvDuration("PROVIDER_REQUEST_TIMEOUT", defaultProviderRequestTimeout)
	return ProviderConfig{
		RequestTimeout:        requestTimeout,
		ResponseHeaderTimeout: getEnvDuration("PROVIDER_RESPONSE_HEADER_TIMEOUT", requestTimeout),
		MaxRetries:            getEnvInt("PROVIDER_MAX_RETRIES", defaultProviderMaxRetries),
	}
}

// DefaultBedrockNative is the one place the defaults of the native Bedrock limits
// are written. Zero values of a hand-built Config fall back to it.
func DefaultBedrockNative() BedrockNativeConfig {
	return BedrockNativeConfig{
		LookupWait:                  1500 * time.Millisecond,
		ToolHold:                    30 * time.Second,
		MaxResponseBytes:            32 << 20,
		ResolverMaxInFlight:         8,
		ResolverMaxPerRegistry:      2,
		ResolverCacheEntries:        2048,
		ResolverResolvedTTL:         6 * time.Hour,
		ResolverUnresolvedTTL:       5 * time.Minute,
		ResolverControlPlaneTimeout: 10 * time.Second,
	}
}

func getBedrockNativeConfig() BedrockNativeConfig {
	d := DefaultBedrockNative()
	return BedrockNativeConfig{
		LookupWait:                  getEnvDuration("BEDROCK_NATIVE_LOOKUP_WAIT", d.LookupWait),
		ToolHold:                    getEnvDuration("BEDROCK_NATIVE_TOOL_HOLD", d.ToolHold),
		MaxResponseBytes:            getEnvInt64("BEDROCK_NATIVE_MAX_RESPONSE_BYTES", d.MaxResponseBytes),
		ResolverMaxInFlight:         getEnvInt("BEDROCK_MODEL_RESOLVER_MAX_IN_FLIGHT", d.ResolverMaxInFlight),
		ResolverMaxPerRegistry:      getEnvInt("BEDROCK_MODEL_RESOLVER_MAX_PER_REGISTRY", d.ResolverMaxPerRegistry),
		ResolverCacheEntries:        getEnvInt("BEDROCK_MODEL_RESOLVER_CACHE_ENTRIES", d.ResolverCacheEntries),
		ResolverResolvedTTL:         getEnvDuration("BEDROCK_MODEL_RESOLVER_RESOLVED_TTL", d.ResolverResolvedTTL),
		ResolverUnresolvedTTL:       getEnvDuration("BEDROCK_MODEL_RESOLVER_UNRESOLVED_TTL", d.ResolverUnresolvedTTL),
		ResolverControlPlaneTimeout: getEnvDuration("BEDROCK_MODEL_RESOLVER_TIMEOUT", d.ResolverControlPlaneTimeout),
	}
}

func (c BedrockNativeConfig) validate() error {
	for name, n := range map[string]int64{
		"BEDROCK_NATIVE_MAX_RESPONSE_BYTES":       c.MaxResponseBytes,
		"BEDROCK_MODEL_RESOLVER_MAX_IN_FLIGHT":    int64(c.ResolverMaxInFlight),
		"BEDROCK_MODEL_RESOLVER_MAX_PER_REGISTRY": int64(c.ResolverMaxPerRegistry),
		"BEDROCK_MODEL_RESOLVER_CACHE_ENTRIES":    int64(c.ResolverCacheEntries),
		"BEDROCK_NATIVE_LOOKUP_WAIT":              int64(c.LookupWait),
		"BEDROCK_NATIVE_TOOL_HOLD":                int64(c.ToolHold),
		"BEDROCK_MODEL_RESOLVER_RESOLVED_TTL":     int64(c.ResolverResolvedTTL),
		"BEDROCK_MODEL_RESOLVER_UNRESOLVED_TTL":   int64(c.ResolverUnresolvedTTL),
		"BEDROCK_MODEL_RESOLVER_TIMEOUT":          int64(c.ResolverControlPlaneTimeout),
	} {
		if n < 0 {
			return fmt.Errorf("%w: %s must not be negative", errors.ErrInvalidConfig, name)
		}
	}
	return nil
}

func getOutboundConfig() OutboundConfig {
	return OutboundConfig{
		// PROVIDER_ALLOW_PRIVATE_NETWORKS is the pre-rename name: an operator who
		// set it false keeps the guard until they move to the new name.
		AllowPrivateNetworks: getEnvBool("OUTBOUND_ALLOW_PRIVATE_NETWORKS",
			getEnvBool("PROVIDER_ALLOW_PRIVATE_NETWORKS", true)),
	}
}

func getCatalogConfig() CatalogConfig {
	return CatalogConfig{
		ModelsDevBaseURL: getEnv("MODELS_DEV_BASE_URL", ""),
	}
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func getCORSConfig() CORSConfig {
	return CORSConfig{
		AllowOrigins:     splitCSV(getEnv("CORS_ALLOW_ORIGINS", defaultCORSAllowOrigins)),
		AllowMethods:     splitCSV(getEnv("CORS_ALLOW_METHODS", defaultCORSAllowMethods)),
		AllowHeaders:     splitCSV(getEnv("CORS_ALLOW_HEADERS", defaultCORSAllowHeaders)),
		ExposeHeaders:    splitCSV(getEnv("CORS_EXPOSE_HEADERS", defaultCORSExposeHeaders)),
		AllowCredentials: getEnvBool("CORS_ALLOW_CREDENTIALS", defaultCORSAllowCredentials),
		MaxAge:           getEnv("CORS_MAX_AGE", defaultCORSMaxAge),
	}
}

func getLoggerConfig() LoggerConfig {
	return LoggerConfig{
		Level:       getLogLevel(),
		Format:      getEnv("LOG_FORMAT", defaultLogFormat),
		FileEnabled: getEnvBool("LOG_FILE_ENABLED", defaultLogFileEnabled),
	}
}

func getTrustGuardConfig() TrustGuardConfig {
	for _, name := range []string{"TRUSTGUARD_V2_SHADOW", "TRUSTGUARD_V2_GATEWAYS"} {
		if getEnv(name, "") != "" {
			slog.Warn("ignoring removed TrustGuard setting; TrustGuard shadows v1 to v2 itself", slog.String("env", name))
		}
	}
	for _, name := range []string{"TRUSTGUARD_V2_BASE_URL", "TRUSTGUARD_V2_TIMEOUT", "TRUSTGUARD_V2_CLIENT_ID", "TRUSTGUARD_V2_CLIENT_SECRET"} {
		if getEnv(name, "") != "" {
			slog.Warn("ignoring removed TrustGuard setting; every TrustGuard caller uses the TRUSTGUARD_* settings", slog.String("env", name))
		}
	}
	return TrustGuardConfig{
		BaseURL:      getEnv("TRUSTGUARD_BASE_URL", ""),
		Timeout:      getEnvDuration("TRUSTGUARD_TIMEOUT", defaultTrustGuardTimeout),
		ClientID:     getEnv("TRUSTGUARD_CLIENT_ID", ""),
		ClientSecret: getEnv("TRUSTGUARD_CLIENT_SECRET", ""),
	}
}

func getFirewallComplexityConfig() FirewallComplexityConfig {
	cfg := FirewallComplexityConfig{
		BaseURL:       getEnv(firewallBaseURLEnv, ""),
		SecretKey:     getEnv("FIREWALL_SECRET_KEY", ""),
		Timeout:       defaultFirewallComplexityTimeout,
		ModelRevision: getEnv("FIREWALL_COMPLEXITY_MODEL_REVISION", defaultFirewallComplexityModelRevision),
	}
	if raw := unquoteEnv(getEnv(firewallJWTEnv, "")); raw != "" {
		cfg.applyFirewallJWT(raw)
	}
	return cfg
}

func getOpenAIModerationConfig() OpenAIModerationConfig {
	return OpenAIModerationConfig{
		BaseURL: getEnv("OPENAI_MODERATION_BASE_URL", "https://api.openai.com"),
		Timeout: getEnvDuration("OPENAI_MODERATION_TIMEOUT", defaultOpenAIModerationTimeout),
	}
}

// getModelArmorConfig reads MODEL_ARMOR_BASE_URL/MODEL_ARMOR_TIMEOUT and
// MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY (default true). Unlike
// OpenAIModeration, BaseURL has no default host: Model Armor is regional, so
// an empty value tells the client to derive the host per call from the
// request's own location instead of pinning one region.
func getModelArmorConfig() ModelArmorConfig {
	return ModelArmorConfig{
		BaseURL: getEnv("MODEL_ARMOR_BASE_URL", ""),
		Timeout: getEnvDuration("MODEL_ARMOR_TIMEOUT", defaultModelArmorTimeout),
		// Default true for single-operator gateways; shared ones set false.
		AllowAmbientIdentity: getEnvBool("MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY", true),
	}
}

func getConfigSyncConfig() ConfigSyncConfig {
	return ConfigSyncConfig{
		DataPlaneEnabled:        getEnvBool("CONFIG_SYNC_DATA_PLANE_ENABLED", defaultConfigSyncDataPlaneEnabled),
		Token:                   getEnv("CONFIG_SYNC_TOKEN", ""),
		TokenPrevious:           getEnv("CONFIG_SYNC_TOKEN_PREVIOUS", ""),
		AuthMode:                normalizeConfigSyncAuthMode(getEnv("CONFIG_SYNC_AUTH_MODE", ConfigSyncAuthModeShared)),
		JWTSecret:               getEnv("CONFIG_SYNC_JWT_SECRET", ""),
		JWTSecretPrevious:       getEnv("CONFIG_SYNC_JWT_SECRET_PREVIOUS", ""),
		JWTIssuer:               getEnv("CONFIG_SYNC_JWT_ISSUER", ""),
		JWTAudience:             getEnv("CONFIG_SYNC_JWT_AUDIENCE", ""),
		LKGPath:                 getEnv("CONFIG_SYNC_LKG_PATH", defaultConfigSyncLKGPath),
		LKGKey:                  getEnv("CONFIG_SYNC_LKG_KEY", ""),
		PollInterval:            getEnvDuration("CONFIG_SYNC_POLL_INTERVAL", defaultConfigSyncPollInterval),
		RecompileDebounce:       getEnvDuration("CONFIG_SYNC_RECOMPILE_DEBOUNCE", defaultConfigSyncRecompileDebounce),
		RecompileBackstop:       getEnvDuration("CONFIG_SYNC_RECOMPILE_BACKSTOP", defaultConfigSyncRecompileBackstop),
		InstanceID:              resolveConfigSyncInstanceID(),
		GRPCEndpoint:            getEnv("CONFIG_SYNC_GRPC_ENDPOINT", ""),
		GRPCListenAddr:          getEnv("CONFIG_SYNC_GRPC_LISTEN_ADDR", defaultConfigSyncGRPCListenAddr),
		GRPCPublicListenAddr:    getEnv("CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR", ""),
		GRPCPublicMode:          getEnv("CONFIG_SYNC_GRPC_PUBLIC_MODE", ConfigSyncPublicEnforce),
		TLSCAPath:               getEnv("CONFIG_SYNC_TLS_CA", ""),
		TLSServerName:           getEnv("CONFIG_SYNC_TLS_SERVER_NAME", ""),
		TLSInsecure:             getEnvBool("CONFIG_SYNC_TLS_INSECURE", false),
		GRPCTLSCertPath:         getEnv("CONFIG_SYNC_GRPC_TLS_CERT", ""),
		GRPCTLSKeyPath:          getEnv("CONFIG_SYNC_GRPC_TLS_KEY", ""),
		GRPCKeepaliveTime:       getEnvDuration("CONFIG_SYNC_GRPC_KEEPALIVE_TIME", defaultConfigSyncGRPCKeepaliveTime),
		GRPCKeepaliveTimeout:    getEnvDuration("CONFIG_SYNC_GRPC_KEEPALIVE_TIMEOUT", defaultConfigSyncGRPCKeepaliveTimeout),
		GRPCMinBackoff:          getEnvDuration("CONFIG_SYNC_GRPC_MIN_BACKOFF", defaultConfigSyncGRPCMinBackoff),
		GRPCMaxBackoff:          getEnvDuration("CONFIG_SYNC_GRPC_MAX_BACKOFF", defaultConfigSyncGRPCMaxBackoff),
		GRPCMaxRecvBytes:        getEnvInt("CONFIG_SYNC_GRPC_MAX_RECV_BYTES", defaultGRPCMaxMessageBytes),
		OutboxRetention:         getEnvDuration("CONFIG_SYNC_OUTBOX_RETENTION", defaultConfigSyncOutboxRetention),
		OutboxMaxRows:           getEnvInt64("CONFIG_SYNC_OUTBOX_MAX_ROWS", defaultConfigSyncOutboxMaxRows),
		OutboxGapExpiry:         getEnvDuration("CONFIG_SYNC_OUTBOX_GAP_EXPIRY", defaultConfigSyncOutboxGapExpiry),
		IncrementalCompile:      getEnvBool("CONFIG_SYNC_INCREMENTAL_COMPILE", false),
		LayeredPull:             getEnvBool("CONFIG_SYNC_LAYERED_PULL", false),
		AdminLKGEnabled:         getEnvBool("CONFIG_SYNC_ADMIN_LKG_ENABLED", true),
		AdminLKGMaxAge:          getEnvDuration("CONFIG_SYNC_ADMIN_LKG_MAX_AGE", defaultConfigSyncAdminLKGMaxAge),
		AdminLKGPersistInterval: getEnvDuration("CONFIG_SYNC_ADMIN_LKG_PERSIST_INTERVAL", defaultConfigSyncAdminLKGPersistInterval),
		TokenRevocationMode: strings.ToLower(strings.TrimSpace(
			getEnv("CONFIG_SYNC_TOKEN_REVOCATION_MODE", defaultConfigSyncTokenRevocationMode))),
		TokenRevocationRefreshInterval: getEnvDuration("CONFIG_SYNC_TOKEN_REVOCATION_REFRESH_INTERVAL", defaultConfigSyncTokenRevocationRefresh),
		HeartbeatInterval:              getEnvDuration("CONFIG_SYNC_HEARTBEAT_INTERVAL", defaultConfigSyncHeartbeatInterval),
		Region:                         strings.TrimSpace(getEnv("INSTANCE_REGION", "")),
		DeploymentType: strings.ToLower(strings.TrimSpace(
			getEnv("INSTANCE_DEPLOYMENT_TYPE", defaultInstanceDeploymentType))),
		SealingKey:           strings.TrimSpace(getEnv("CONFIG_SYNC_SEALING_KEY", "")),
		SealingKeyID:         strings.TrimSpace(getEnv("CONFIG_SYNC_SEALING_KEY_ID", "")),
		SealingKeyPrevious:   strings.TrimSpace(getEnv("CONFIG_SYNC_SEALING_KEY_PREVIOUS", "")),
		SealingKeyPreviousID: strings.TrimSpace(getEnv("CONFIG_SYNC_SEALING_KEY_PREVIOUS_ID", "")),
	}
}

func getRateLimitConfig() (RateLimitConfig, error) {
	syncInterval, err := parsePositiveDurationEnv("RATE_LIMIT_SYNC_INTERVAL", defaultRateLimitSyncInterval)
	if err != nil {
		return RateLimitConfig{}, err
	}
	syncTimeout, err := parsePositiveDurationEnv("RATE_LIMIT_SYNC_TIMEOUT", defaultRateLimitSyncTimeout)
	if err != nil {
		return RateLimitConfig{}, err
	}
	coldReadTimeout, err := parsePositiveDurationEnv("RATE_LIMIT_COLD_READ_TIMEOUT", defaultRateLimitColdReadTimeout)
	if err != nil {
		return RateLimitConfig{}, err
	}
	retention, err := parsePositiveDurationEnv("RATE_LIMIT_FAILED_RETENTION", defaultRateLimitRetention)
	if err != nil {
		return RateLimitConfig{}, err
	}
	return RateLimitConfig{
		Enabled:         getEnvBool("RATE_LIMIT_ENABLED", defaultRateLimitEnabled),
		SyncInterval:    syncInterval,
		SyncTimeout:     syncTimeout,
		ColdReadTimeout: coldReadTimeout,
		FailedRetention: retention,
	}, nil
}

// Validate rejects a rate-limit configuration the sync loop cannot honour. With
// the limiter off nothing runs, so nothing is checked.
func (c RateLimitConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.ColdReadTimeout > ratelimitdomain.MaxSyncTimeout {
		return fmt.Errorf("%w: RATE_LIMIT_COLD_READ_TIMEOUT: %s exceeds the maximum of %s",
			errors.ErrInvalidConfig, c.ColdReadTimeout, ratelimitdomain.MaxSyncTimeout)
	}
	if err := ratelimitdomain.ValidateRetention(c.FailedRetention, c.SyncInterval, c.SyncTimeout); err != nil {
		return fmt.Errorf("%w: RATE_LIMIT_FAILED_RETENTION: %v", errors.ErrInvalidConfig, err)
	}
	return nil
}

func getUserTokenConfig() UserTokenConfig {
	return UserTokenConfig{
		Issuer:      strings.TrimSpace(getEnv("USER_TOKEN_ISSUER", "")),
		JWKSURL:     strings.TrimSpace(getEnv("USER_TOKEN_JWKS_URL", "")),
		Audience:    strings.TrimSpace(getEnv("USER_TOKEN_AUDIENCE", defaultUserTokenAudience)),
		JWKSTimeout: defaultUserTokenJWKSTimeout,
	}
}

func getAdminM2MConfig() AdminM2MConfig {
	return AdminM2MConfig{
		Issuer:                getEnv("ADMIN_M2M_ISSUER", ""),
		Audience:              getEnv("ADMIN_M2M_AUDIENCE", defaultAdminM2MAudience),
		PublicKeys:            parseAdminM2MPublicKeys(getEnv("ADMIN_M2M_PUBLIC_KEYS", "")),
		MaxTokenTTL:           getEnvDuration("ADMIN_M2M_MAX_TOKEN_TTL", defaultAdminM2MMaxTokenTTL),
		PlatformClaimRequired: getEnvBool("ADMIN_PLATFORM_CLAIM_REQUIRED", defaultAdminPlatformClaimRequired),
	}
}

// parseAdminM2MPublicKeys reads either a bare public key (PEM or its base64
// form, which keeps the whole value on one line) or a JSON array of {kid, pem}
// entries for rotation. Env values commonly carry PEM newlines escaped as "\n",
// so those are restored before the key is parsed. Malformed input yields no
// keys, which disables service tokens rather than silently trusting a partial
// key set.
func parseAdminM2MPublicKeys(raw string) []AdminM2MPublicKey {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if !strings.HasPrefix(raw, "[") {
		return []AdminM2MPublicKey{{PEM: strings.ReplaceAll(raw, `\n`, "\n")}}
	}
	var entries []AdminM2MPublicKey
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		slog.Warn("invalid ADMIN_M2M_PUBLIC_KEYS, service tokens disabled", slog.String("error", err.Error()))
		return nil
	}
	out := make([]AdminM2MPublicKey, 0, len(entries))
	for _, entry := range entries {
		kid := strings.TrimSpace(entry.KID)
		pem := strings.ReplaceAll(strings.TrimSpace(entry.PEM), `\n`, "\n")
		if kid == "" || pem == "" {
			slog.Warn("skipping ADMIN_M2M_PUBLIC_KEYS entry without kid or pem")
			continue
		}
		out = append(out, AdminM2MPublicKey{KID: kid, PEM: pem})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func getMCPConnectRateLimitConfig() (MCPConnectRateLimitConfig, error) {
	enabled, err := parseStrictBoolEnv("MCP_CONNECT_RATE_LIMIT_ENABLED", defaultMCPConnectRateLimitEnabled)
	if err != nil {
		return MCPConnectRateLimitConfig{}, err
	}
	sourceLimit, err := parsePositiveIntEnv("MCP_CONNECT_RATE_LIMIT_SOURCE", defaultMCPConnectRateLimitSource)
	if err != nil {
		return MCPConnectRateLimitConfig{}, err
	}
	consumerLimit, err := parsePositiveIntEnv("MCP_CONNECT_RATE_LIMIT_CONSUMER", defaultMCPConnectRateLimitConsumer)
	if err != nil {
		return MCPConnectRateLimitConfig{}, err
	}
	window, err := parsePositiveDurationEnv("MCP_CONNECT_RATE_LIMIT_WINDOW", defaultMCPConnectRateLimitWindow)
	if err != nil {
		return MCPConnectRateLimitConfig{}, err
	}
	trustedProxyCIDRs, err := parsePrefixListEnv("MCP_CONNECT_TRUSTED_PROXY_CIDRS")
	if err != nil {
		return MCPConnectRateLimitConfig{}, err
	}
	return MCPConnectRateLimitConfig{
		Enabled:           enabled,
		SourceLimit:       sourceLimit,
		ConsumerLimit:     consumerLimit,
		Window:            window,
		TrustedProxyCIDRs: trustedProxyCIDRs,
	}, nil
}

func parseStrictBoolEnv(key string, defaultValue bool) (bool, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return defaultValue, nil
	}
	switch strings.ToLower(value) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%w: %s must be true or false", errors.ErrInvalidConfig, key)
	}
}

func parsePositiveIntEnv(key string, defaultValue int) (int, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return defaultValue, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("%w: %s must be a positive integer", errors.ErrInvalidConfig, key)
	}
	return parsed, nil
}

func parsePositiveDurationEnv(key string, defaultValue time.Duration) (time.Duration, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return defaultValue, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("%w: %s must be a positive duration", errors.ErrInvalidConfig, key)
	}
	return parsed, nil
}

func parsePrefixListEnv(key string) ([]netip.Prefix, error) {
	values := splitCSV(os.Getenv(key))
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("%w: %s must contain valid CIDR prefixes", errors.ErrInvalidConfig, key)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%w: %s must not trust all addresses", errors.ErrInvalidConfig, key)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func normalizeConfigSyncAuthMode(mode string) string {
	return strings.ToLower(strings.TrimSpace(mode))
}

func resolveConfigSyncInstanceID() string {
	if id := getEnv("CONFIG_SYNC_INSTANCE_ID", ""); id != "" {
		return id
	}
	if host := os.Getenv("HOSTNAME"); host != "" {
		return host
	}
	if host, err := os.Hostname(); err == nil {
		return host
	}
	return ""
}

func DBLessDataPlaneEnabled() bool {
	return getEnvBool("CONFIG_SYNC_DATA_PLANE_ENABLED", defaultConfigSyncDataPlaneEnabled)
}

// MaxRecvBytes is the data plane's Sync receive limit, the default when unset.
func (cs ConfigSyncConfig) MaxRecvBytes() int {
	if cs.GRPCMaxRecvBytes == 0 {
		return defaultGRPCMaxMessageBytes
	}
	return cs.GRPCMaxRecvBytes
}

func (cs ConfigSyncConfig) Validate() error {
	if !cs.DataPlaneEnabled {
		return nil
	}
	if cs.Token == "" {
		return fmt.Errorf("%w: CONFIG_SYNC_TOKEN is required when CONFIG_SYNC_DATA_PLANE_ENABLED is true", errors.ErrInvalidConfig)
	}
	if cs.GRPCEndpoint == "" {
		return fmt.Errorf("%w: CONFIG_SYNC_GRPC_ENDPOINT is required when CONFIG_SYNC_DATA_PLANE_ENABLED is true", errors.ErrInvalidConfig)
	}
	if host, port, err := net.SplitHostPort(cs.GRPCEndpoint); err != nil || host == "" || port == "" {
		return fmt.Errorf("%w: CONFIG_SYNC_GRPC_ENDPOINT must be a well-formed host:port", errors.ErrInvalidConfig)
	}
	if cs.LKGPath == "" {
		return fmt.Errorf("%w: CONFIG_SYNC_LKG_PATH is required when CONFIG_SYNC_DATA_PLANE_ENABLED is true", errors.ErrInvalidConfig)
	}
	key, err := base64.StdEncoding.DecodeString(cs.LKGKey)
	if err != nil || len(key) != configSyncKeyBytes {
		return fmt.Errorf("%w: CONFIG_SYNC_LKG_KEY must be base64 that decodes to exactly 32 bytes (AES-256)", errors.ErrInvalidConfig)
	}
	if cs.PollInterval <= 0 {
		return fmt.Errorf("%w: CONFIG_SYNC_POLL_INTERVAL must be a positive duration", errors.ErrInvalidConfig)
	}
	if cs.GRPCMaxRecvBytes != 0 && cs.GRPCMaxRecvBytes < defaultGRPCMaxMessageBytes {
		return fmt.Errorf("%w: CONFIG_SYNC_GRPC_MAX_RECV_BYTES must be at least %d, the control plane's default usage message limit", errors.ErrInvalidConfig, defaultGRPCMaxMessageBytes)
	}
	return nil
}

func (c *Config) Validate() error {
	login, err := ParsePostgresLogin(c.Database.Login)
	if err != nil {
		return err
	}
	c.Database.Login = login
	if strings.Trim(strings.ToLower(strings.TrimSpace(c.Server.GatewayBaseDomain)), ".") == "" {
		return fmt.Errorf("%w: GATEWAY_BASE_DOMAIN is required", errors.ErrInvalidConfig)
	}
	if err := validateMCPOAuthPublicBaseURL(&c.Server.MCPOAuthPublicBaseURL); err != nil {
		return err
	}
	if err := c.Server.validateAdminListener(); err != nil {
		return err
	}
	if err := c.Server.validateProxyBodyBudget(); err != nil {
		return err
	}
	if err := c.validateServerSecretKey(); err != nil {
		return err
	}
	if err := c.validateStoredSecretsKeys(); err != nil {
		return err
	}
	if !c.ConfigSync.DataPlaneEnabled {
		if c.Database.Host == "" {
			return fmt.Errorf("%w: DB_HOST is required", errors.ErrInvalidConfig)
		}
		if c.Database.User == "" {
			return fmt.Errorf("%w: DB_USER is required", errors.ErrInvalidConfig)
		}
		if c.Database.Name == "" {
			return fmt.Errorf("%w: DB_NAME is required", errors.ErrInvalidConfig)
		}
		if len(c.Database.Role) > maxPostgresIdentifierBytes {
			return fmt.Errorf("%w: POSTGRES_ROLE must be at most %d bytes", errors.ErrInvalidConfig, maxPostgresIdentifierBytes)
		}
		if c.Database.Role == postgresRoleNone {
			return fmt.Errorf("%w: POSTGRES_ROLE must name a role; %q keeps the login's own role, leave it empty instead", errors.ErrInvalidConfig, postgresRoleNone)
		}
		if c.Database.Login.UsesTokenAuth() {
			c.Database.SSLMode = strings.ToLower(strings.TrimSpace(c.Database.SSLMode))
			if c.Database.SSLMode != "require" && c.Database.SSLMode != "verify-ca" && c.Database.SSLMode != "verify-full" {
				return fmt.Errorf("%w: DB_SSL_MODE must be %q, %q or %q when POSTGRES_LOGIN=%q", errors.ErrInvalidConfig, "require", "verify-ca", "verify-full", c.Database.Login)
			}
		}
		// Cloud SQL and AlloyDB name an IAM service-account user by its email with
		// this suffix removed; the full email is rejected at login.
		if c.Database.Login == PostgresLoginGCP && strings.HasSuffix(strings.ToLower(c.Database.User), gcpServiceAccountSuffix) {
			return fmt.Errorf("%w: DB_USER must drop the %q suffix when POSTGRES_LOGIN=%q (e.g. name@project.iam)", errors.ErrInvalidConfig, gcpServiceAccountSuffix, PostgresLoginGCP)
		}
	}
	if err := c.validateRedis(); err != nil {
		return err
	}
	if c.Metrics.Enabled && c.Metrics.QueueSize <= 0 {
		return fmt.Errorf("%w: METRICS_QUEUE_SIZE must be greater than zero", errors.ErrInvalidConfig)
	}
	if c.Metrics.Enabled && c.Metrics.WorkerCount <= 0 {
		return fmt.Errorf("%w: METRICS_WORKER_COUNT must be greater than zero", errors.ErrInvalidConfig)
	}
	if err := c.validateUsageRecords(); err != nil {
		return err
	}
	if c.Provider.MaxRetries < 0 {
		return fmt.Errorf("%w: PROVIDER_MAX_RETRIES must be zero or greater", errors.ErrInvalidConfig)
	}
	if err := c.BedrockNative.validate(); err != nil {
		return err
	}
	if err := c.MCPConnectRateLimit.Validate(); err != nil {
		return err
	}
	if err := c.RateLimit.Validate(); err != nil {
		return err
	}
	if c.isDeployed() && c.ConfigSync.DataPlaneEnabled && c.ConfigSync.TLSInsecure {
		return fmt.Errorf("%w: CONFIG_SYNC_TLS_INSECURE must not be true in deployed environments so the config-sync channel is not sent in cleartext", errors.ErrInvalidConfig)
	}
	if err := c.ConfigSync.validateAuthMode(); err != nil {
		return err
	}
	if err := c.ConfigSync.validateTokenRevocation(); err != nil {
		return err
	}
	if err := c.ConfigSync.validateHeartbeat(); err != nil {
		return err
	}
	if _, _, err := c.ConfigSync.SealingKeys(); err != nil {
		return err
	}
	if err := c.ConfigSync.Validate(); err != nil {
		return err
	}
	if err := c.validateSecretStores(); err != nil {
		return err
	}
	if err := c.UserToken.validate(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateUsageRecords() error {
	if !c.UsageRecords.Enabled {
		return nil
	}
	if c.UsageRecords.QueueSize <= 0 || c.UsageRecords.QueueSize > maxUsageRecordsQueue {
		return fmt.Errorf("%w: USAGE_RECORDS_QUEUE_SIZE must be between 1 and %d", errors.ErrInvalidConfig, maxUsageRecordsQueue)
	}
	if strings.TrimSpace(c.UsageRecords.OTLP.Endpoint) == "" && strings.TrimSpace(c.Telemetry.OTLP.Endpoint) == "" {
		return fmt.Errorf("%w: USAGE_RECORDS_ENABLED requires USAGE_RECORDS_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_ENDPOINT", errors.ErrInvalidConfig)
	}
	return nil
}

func (c MCPConnectRateLimitConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.SourceLimit <= 0 {
		return fmt.Errorf("%w: MCP_CONNECT_RATE_LIMIT_SOURCE must be a positive integer", errors.ErrInvalidConfig)
	}
	if c.ConsumerLimit <= 0 {
		return fmt.Errorf("%w: MCP_CONNECT_RATE_LIMIT_CONSUMER must be a positive integer", errors.ErrInvalidConfig)
	}
	if c.Window <= 0 {
		return fmt.Errorf("%w: MCP_CONNECT_RATE_LIMIT_WINDOW must be a positive duration", errors.ErrInvalidConfig)
	}
	for _, prefix := range c.TrustedProxyCIDRs {
		if !prefix.IsValid() {
			return fmt.Errorf("%w: MCP_CONNECT_TRUSTED_PROXY_CIDRS must contain valid CIDR prefixes", errors.ErrInvalidConfig)
		}
	}
	return nil
}

func (cs ConfigSyncConfig) validateAuthMode() error {
	switch cs.AuthMode {
	case "", ConfigSyncAuthModeShared:
		return nil
	case ConfigSyncAuthModeSigned:
		return cs.validateSignedJWTParams()
	case ConfigSyncAuthModeComposite:
		if cs.Token == "" {
			return fmt.Errorf("%w: CONFIG_SYNC_AUTH_MODE=composite requires CONFIG_SYNC_TOKEN for the in-cluster data plane that pulls the global snapshot", errors.ErrInvalidConfig)
		}
		return cs.validateSignedJWTParams()
	default:
		return fmt.Errorf("%w: CONFIG_SYNC_AUTH_MODE must be %q, %q or %q", errors.ErrInvalidConfig, ConfigSyncAuthModeShared, ConfigSyncAuthModeSigned, ConfigSyncAuthModeComposite)
	}
}

// AcceptsSignedTokens reports whether the config-sync channel verifies signed
// per-instance JWTs, which are the only tokens revocation applies to.
func (cs ConfigSyncConfig) AcceptsSignedTokens() bool {
	return cs.AuthMode == ConfigSyncAuthModeSigned || cs.AuthMode == ConfigSyncAuthModeComposite
}

// RevocationMode returns the token revocation mode, shadow when unset.
func (cs ConfigSyncConfig) RevocationMode() string {
	if cs.TokenRevocationMode == "" {
		return defaultConfigSyncTokenRevocationMode
	}
	return cs.TokenRevocationMode
}

// RevocationRefreshInterval returns how often revocations are reloaded, the
// default when unset.
func (cs ConfigSyncConfig) RevocationRefreshInterval() time.Duration {
	if cs.TokenRevocationRefreshInterval == 0 {
		return defaultConfigSyncTokenRevocationRefresh
	}
	return cs.TokenRevocationRefreshInterval
}

// HeartbeatEvery returns the heartbeat interval, the default when unset.
func (cs ConfigSyncConfig) HeartbeatEvery() time.Duration {
	if cs.HeartbeatInterval == 0 {
		return defaultConfigSyncHeartbeatInterval
	}
	return cs.HeartbeatInterval
}

func (cs ConfigSyncConfig) validateHeartbeat() error {
	if cs.HeartbeatEvery() < minConfigSyncHeartbeatInterval {
		return fmt.Errorf("%w: CONFIG_SYNC_HEARTBEAT_INTERVAL must be at least %s", errors.ErrInvalidConfig, minConfigSyncHeartbeatInterval)
	}
	switch cs.DeploymentType {
	case "", InstanceDeploymentSaaS, InstanceDeploymentSelfHosted:
		return nil
	default:
		return fmt.Errorf("%w: INSTANCE_DEPLOYMENT_TYPE must be %q or %q", errors.ErrInvalidConfig, InstanceDeploymentSaaS, InstanceDeploymentSelfHosted)
	}
}

// SealingKeys decodes the snapshot sealing keys. current is nil when no key is
// configured, which leaves snapshot credentials in clear; previous is nil
// unless a rotation is in progress.
func (cs ConfigSyncConfig) SealingKeys() (current, previous *ConfigSyncSealingKey, err error) {
	if cs.SealingKey == "" {
		if cs.SealingKeyID != "" || cs.SealingKeyPrevious != "" || cs.SealingKeyPreviousID != "" {
			return nil, nil, fmt.Errorf("%w: CONFIG_SYNC_SEALING_KEY_ID and CONFIG_SYNC_SEALING_KEY_PREVIOUS* require CONFIG_SYNC_SEALING_KEY", errors.ErrInvalidConfig)
		}
		return nil, nil, nil
	}
	if current, err = decodeConfigSyncSealingKey("CONFIG_SYNC_SEALING_KEY", cs.SealingKey, cs.SealingKeyID); err != nil {
		return nil, nil, err
	}
	if cs.SealingKeyPrevious == "" && cs.SealingKeyPreviousID == "" {
		return current, nil, nil
	}
	if cs.SealingKeyPrevious == "" || cs.SealingKeyPreviousID == "" {
		return nil, nil, fmt.Errorf("%w: CONFIG_SYNC_SEALING_KEY_PREVIOUS and CONFIG_SYNC_SEALING_KEY_PREVIOUS_ID must be set together", errors.ErrInvalidConfig)
	}
	if previous, err = decodeConfigSyncSealingKey("CONFIG_SYNC_SEALING_KEY_PREVIOUS", cs.SealingKeyPrevious, cs.SealingKeyPreviousID); err != nil {
		return nil, nil, err
	}
	if previous.ID == current.ID {
		return nil, nil, fmt.Errorf("%w: CONFIG_SYNC_SEALING_KEY_ID and CONFIG_SYNC_SEALING_KEY_PREVIOUS_ID must differ", errors.ErrInvalidConfig)
	}
	return current, previous, nil
}

func decodeConfigSyncSealingKey(name, value, id string) (*ConfigSyncSealingKey, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: %s_ID is required with %s", errors.ErrInvalidConfig, name, name)
	}
	material, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(material) != configSyncKeyBytes {
		return nil, fmt.Errorf("%w: %s must be base64 that decodes to exactly 32 bytes (AES-256)", errors.ErrInvalidConfig, name)
	}
	return &ConfigSyncSealingKey{ID: id, Material: material}, nil
}

func (cs ConfigSyncConfig) validateTokenRevocation() error {
	switch cs.RevocationMode() {
	case ConfigSyncTokenRevocationOff, ConfigSyncTokenRevocationShadow, ConfigSyncTokenRevocationEnforce:
	default:
		return fmt.Errorf("%w: CONFIG_SYNC_TOKEN_REVOCATION_MODE must be %q, %q or %q", errors.ErrInvalidConfig,
			ConfigSyncTokenRevocationOff, ConfigSyncTokenRevocationShadow, ConfigSyncTokenRevocationEnforce)
	}
	if cs.RevocationRefreshInterval() < minConfigSyncTokenRevocationRefresh {
		return fmt.Errorf("%w: CONFIG_SYNC_TOKEN_REVOCATION_REFRESH_INTERVAL must be at least %s, since each reload gets one interval to finish", errors.ErrInvalidConfig, minConfigSyncTokenRevocationRefresh)
	}
	return nil
}

func (cs ConfigSyncConfig) validateSignedJWTParams() error {
	if cs.JWTSecret == "" {
		return fmt.Errorf("%w: CONFIG_SYNC_AUTH_MODE=%s requires CONFIG_SYNC_JWT_SECRET", errors.ErrInvalidConfig, cs.AuthMode)
	}
	if cs.JWTIssuer == "" || cs.JWTAudience == "" {
		return fmt.Errorf("%w: CONFIG_SYNC_AUTH_MODE=%s requires CONFIG_SYNC_JWT_ISSUER and CONFIG_SYNC_JWT_AUDIENCE", errors.ErrInvalidConfig, cs.AuthMode)
	}
	return nil
}

func (c *Config) IsDeployed() bool {
	return c.isDeployed()
}

// WarnAgentHostWithoutSaaS logs when AGENT_BASE_DOMAIN is set and
// INSTANCE_DEPLOYMENT_TYPE is not saas, so the shared data plane checks on
// A2A cloud credentials are off. An empty INSTANCE_DEPLOYMENT_TYPE loads as
// self-hosted. It does not stop the process: a self-hosted or customer data
// plane sets that domain to publish its own agent host.
func (c *Config) WarnAgentHostWithoutSaaS(logger *slog.Logger) {
	if c == nil || logger == nil || strings.TrimSpace(c.Server.AgentBaseDomain) == "" {
		return
	}
	if c.ConfigSync.SharedDataPlane() {
		return
	}
	logger.Warn("AGENT_BASE_DOMAIN is set and INSTANCE_DEPLOYMENT_TYPE is not saas: A2A cloud credentials are not checked against the shared data plane rules. Set INSTANCE_DEPLOYMENT_TYPE=saas on the shared data plane; a self-hosted or customer data plane that publishes its own agent host can ignore this",
		slog.String("instance_deployment_type", c.ConfigSync.DeploymentType),
		slog.String("agent_base_domain", c.Server.AgentBaseDomain),
	)
}

func (c *Config) validateRedis() error {
	c.Redis.Login = normalizeRedisLogin(c.Redis.Login)
	switch c.Redis.Login {
	case redisLoginDefault, redisLoginAWS, redisLoginGCP:
	default:
		return fmt.Errorf("%w: REDIS_LOGIN must be %q, %q or %q", errors.ErrInvalidConfig, redisLoginDefault, redisLoginAWS, redisLoginGCP)
	}
	if c.Redis.Host == "" {
		return fmt.Errorf("%w: REDIS_HOST is required", errors.ErrInvalidConfig)
	}
	if c.Redis.Login == redisLoginAWS || c.Redis.Login == redisLoginGCP {
		c.Redis.Password = ""
		if !c.Redis.TLSEnabled {
			return fmt.Errorf("%w: REDIS_TLS_ENABLED must be true when REDIS_LOGIN=%q", errors.ErrInvalidConfig, c.Redis.Login)
		}
	}
	if c.Redis.Login == redisLoginAWS {
		if c.Redis.CacheName == "" {
			return fmt.Errorf("%w: REDIS_CACHE_NAME is required when REDIS_LOGIN=%q", errors.ErrInvalidConfig, redisLoginAWS)
		}
		if c.Redis.Username == "" {
			return fmt.Errorf("%w: REDIS_USERNAME is required when REDIS_LOGIN=%q", errors.ErrInvalidConfig, redisLoginAWS)
		}
	}
	// Memorystore IAM authentication sends the token with no username, so a
	// configured one would be dropped without notice.
	if c.Redis.Login == redisLoginGCP && c.Redis.Username != "" {
		return fmt.Errorf("%w: REDIS_USERNAME must be empty when REDIS_LOGIN=%q", errors.ErrInvalidConfig, redisLoginGCP)
	}
	if c.Redis.TLSCAFile != "" {
		if !c.Redis.TLSEnabled {
			return fmt.Errorf("%w: REDIS_TLS_CA_FILE requires REDIS_TLS_ENABLED=true", errors.ErrInvalidConfig)
		}
		if c.Redis.TLSInsecureVerify {
			return fmt.Errorf("%w: REDIS_TLS_CA_FILE and REDIS_TLS_INSECURE_VERIFY are mutually exclusive", errors.ErrInvalidConfig)
		}
	}
	if err := keyscope.Validate(c.Redis.KeyScope); err != nil {
		return fmt.Errorf("%w: REDIS_KEY_SCOPE: %w", errors.ErrInvalidConfig, err)
	}
	if c.Redis.Cluster {
		if c.Redis.DB != 0 {
			return fmt.Errorf("%w: REDIS_DB must be 0 when REDIS_CLUSTER=true (a cluster has a single database)", errors.ErrInvalidConfig)
		}
		c.SemanticCache.VectorStore = strings.ToLower(strings.TrimSpace(c.SemanticCache.VectorStore))
		if c.SemanticCache.VectorStore == "" {
			c.SemanticCache.VectorStore = defaultClusterSemanticCacheVectorStore
		}
		if c.SemanticCache.VectorStore == defaultSemanticCacheVectorStore {
			return fmt.Errorf("%w: SEMANTIC_CACHE_VECTOR_STORE=%q is not supported when REDIS_CLUSTER=true (a Redis cluster cannot be relied on to serve RediSearch); use %q or %q",
				errors.ErrInvalidConfig, defaultSemanticCacheVectorStore, "pgvector", defaultClusterSemanticCacheVectorStore)
		}
	}
	return nil
}

// StoredSecretsKeys returns the key stored credentials are encrypted with and
// the other keys they may still be read under. SecretKey is always one of them:
// it encrypted every value written before StoredSecretsKey was set. Call it
// once SecretKey is resolved, since prod may provision that one at boot.
func (s ServerConfig) StoredSecretsKeys() (write string, read []string) {
	write = s.StoredSecretsKey
	if write == "" {
		write = s.SecretKey
	}
	candidates := slices.Clone(s.StoredSecretsReadKeys)
	if len(s.SecretKey) >= serverSecretKeyMinLen {
		candidates = append(candidates, s.SecretKey)
	}
	for _, key := range candidates {
		if key != write && !slices.Contains(read, key) {
			read = append(read, key)
		}
	}
	return write, read
}

// splitKeys does not trim the keys: one that came with a trailing newline
// encrypted values under that exact text and must be read back the same.
func splitKeys(raw string) []string {
	var keys []string
	for key := range strings.SplitSeq(raw, ",") {
		if strings.TrimSpace(key) != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

func (c *Config) validateStoredSecretsKeys() error {
	const hint = "must be at least %d bytes of random data; generate one with: openssl rand -base64 32"
	if key := c.Server.StoredSecretsKey; key != "" && len(strings.TrimSpace(key)) < serverSecretKeyMinLen {
		return fmt.Errorf("%w: STORED_SECRETS_KEY "+hint, errors.ErrInvalidConfig, serverSecretKeyMinLen)
	}
	for _, key := range c.Server.StoredSecretsReadKeys {
		if len(strings.TrimSpace(key)) < serverSecretKeyMinLen {
			return fmt.Errorf("%w: every key in STORED_SECRETS_READ_KEYS "+hint, errors.ErrInvalidConfig, serverSecretKeyMinLen)
		}
	}
	return nil
}

func (c *Config) validateServerSecretKey() error {
	env := strings.ToLower(strings.TrimSpace(c.AppEnv))
	if env == "prod" || env == "production" {
		return nil
	}
	if len(strings.TrimSpace(c.Server.SecretKey)) < serverSecretKeyMinLen {
		return fmt.Errorf(
			"%w: SERVER_SECRET_KEY must be at least %d bytes of random data; generate one with: openssl rand -base64 32",
			errors.ErrInvalidConfig,
			serverSecretKeyMinLen,
		)
	}
	return nil
}

func (c *Config) isDeployed() bool {
	return isDeployedEnv(c.AppEnv)
}

func isDeployedEnv(appEnv string) bool {
	switch strings.ToLower(strings.TrimSpace(appEnv)) {
	case "prod", "production", "staging", "stage":
		return true
	default:
		return false
	}
}

// validateMCPOAuthPublicBaseURL normalizes an optional absolute http(s) origin
// used as the MCP connect OAuth redirect base. Path, query, and fragment are
// rejected so redirect_uri is always {base}/oauth/callback/{provider}.
func validateMCPOAuthPublicBaseURL(raw *string) error {
	v := strings.TrimSpace(*raw)
	if v == "" {
		*raw = ""
		return nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return fmt.Errorf("%w: MCP_OAUTH_PUBLIC_BASE_URL is not a valid URL", errors.ErrInvalidConfig)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: MCP_OAUTH_PUBLIC_BASE_URL must use http or https", errors.ErrInvalidConfig)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: MCP_OAUTH_PUBLIC_BASE_URL must include a host", errors.ErrInvalidConfig)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: MCP_OAUTH_PUBLIC_BASE_URL must be an origin only (no userinfo, query, or fragment)", errors.ErrInvalidConfig)
	}
	if path := strings.Trim(u.Path, "/"); path != "" {
		return fmt.Errorf("%w: MCP_OAUTH_PUBLIC_BASE_URL must not include a path (got %q)", errors.ErrInvalidConfig, u.Path)
	}
	*raw = strings.TrimRight(u.Scheme+"://"+u.Host, "/")
	return nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAllowEmpty(key, defaultValue string) string {
	value, ok := os.LookupEnv(key)
	if !ok {
		return defaultValue
	}
	return value
}

func getEnvInt(key string, defaultValue int) int {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		slog.Warn("invalid integer environment variable, falling back to default",
			slog.String("key", key), slog.String("value", sanitizeLogValue(value)))
		return defaultValue
	}
	return parsed
}

func getEnvInt32(key string, defaultValue int32) int32 {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := strconv.ParseInt(value, 10, 32)
	if err != nil || parsed < 0 {
		slog.Warn("invalid int32 environment variable, falling back to default",
			slog.String("key", key), slog.String("value", sanitizeLogValue(value)))
		return defaultValue
	}
	return int32(parsed)
}

func getEnvInt64(key string, defaultValue int64) int64 {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 0 {
		slog.Warn("invalid int64 environment variable, falling back to default",
			slog.String("key", key), slog.String("value", sanitizeLogValue(value)))
		return defaultValue
	}
	return parsed
}

func getEnvFloat(key string, defaultValue float64) float64 {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil {
		slog.Warn("invalid float environment variable, falling back to default",
			slog.String("key", key), slog.String("value", sanitizeLogValue(value)))
		return defaultValue
	}
	return parsed
}

func getEnvBool(key string, defaultValue bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		slog.Warn("invalid bool environment variable, falling back to default",
			slog.String("key", key), slog.String("value", sanitizeLogValue(value)))
		return defaultValue
	}
}

func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		slog.Warn("invalid duration environment variable, falling back to default",
			slog.String("key", key), slog.String("value", sanitizeLogValue(value)))
		return defaultValue
	}
	return parsed
}

func getLogLevel() slog.Level {
	levelStr := getEnv("LOG_LEVEL", defaultLogLevel)
	var level slog.Level
	if err := level.UnmarshalText([]byte(levelStr)); err != nil {
		slog.Warn("invalid LOG_LEVEL, falling back to INFO",
			slog.String("value", sanitizeLogValue(levelStr)))
		return slog.LevelInfo
	}
	return level
}

func sanitizeLogValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
}

// validateAdminListener refuses an admin bind address that is not a host, and
// a TLS certificate without its key or the other way round: either would
// start an admin API on an address or a scheme nobody asked for.
func (s ServerConfig) validateAdminListener() error {
	if s.AdminHost != "" {
		if strings.ContainsAny(s.AdminHost, " /") || (strings.Contains(s.AdminHost, ":") && net.ParseIP(s.AdminHost) == nil) {
			return fmt.Errorf("%w: SERVER_ADMIN_HOST must be an IP address or a host name without a port, got %q", errors.ErrInvalidConfig, s.AdminHost)
		}
	}
	if (s.AdminTLSCertFile == "") != (s.AdminTLSKeyFile == "") {
		return fmt.Errorf("%w: SERVER_ADMIN_TLS_CERT_FILE and SERVER_ADMIN_TLS_KEY_FILE must be set together", errors.ErrInvalidConfig)
	}
	return nil
}

func (s ServerConfig) validateProxyBodyBudget() error {
	if s.ProxyBodyLimitMiB != 0 && (s.ProxyBodyLimitMiB < minProxyBodyLimitMiB || s.ProxyBodyLimitMiB > ProxyRequestBodyLimit>>20) {
		got := strconv.FormatInt(s.ProxyBodyLimitMiB, 10)
		if raw, ok := os.LookupEnv("SERVER_PROXY_BODY_LIMIT_MIB"); ok && s.ProxyBodyLimitMiB < 0 {
			got = strconv.Quote(sanitizeLogValue(raw))
		}
		return fmt.Errorf("%w: SERVER_PROXY_BODY_LIMIT_MIB must be a whole number of MiB between %d and %d, got %s",
			errors.ErrInvalidConfig, minProxyBodyLimitMiB, ProxyRequestBodyLimit>>20, got)
	}
	if s.ProxyBodyBudgetMiB == 0 {
		return nil
	}
	minBudget := 2 * int64(s.ProxyBodyLimitBytes()>>20)
	if s.ProxyBodyBudgetMiB < minBudget || s.ProxyBodyBudgetMiB > maxProxyBodyBudgetMiB {
		return fmt.Errorf("%w: SERVER_PROXY_BODY_BUDGET_MIB must be between %d (twice SERVER_PROXY_BODY_LIMIT_MIB: the largest request body while it is put together) and %d, got %d",
			errors.ErrInvalidConfig, minBudget, maxProxyBodyBudgetMiB, s.ProxyBodyBudgetMiB)
	}
	return nil
}

// proxyBodyLimitMiBFromEnv reads SERVER_PROXY_BODY_LIMIT_MIB. A value that is
// not a whole number reads as -1, which Validate refuses: the setting exists to
// lower the limit, and falling back to the largest one would undo that.
func proxyBodyLimitMiBFromEnv() int64 {
	value := strings.TrimSpace(os.Getenv("SERVER_PROXY_BODY_LIMIT_MIB"))
	if value == "" {
		return ProxyRequestBodyLimit >> 20
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return -1
	}
	return parsed
}

// ProxyBodyLimitBytes is ProxyBodyLimitMiB in bytes, or ProxyRequestBodyLimit
// when it is unset.
func (s ServerConfig) ProxyBodyLimitBytes() int {
	if s.ProxyBodyLimitMiB <= 0 || s.ProxyBodyLimitMiB > int64(ProxyRequestBodyLimit>>20) {
		return ProxyRequestBodyLimit
	}
	return int(s.ProxyBodyLimitMiB) << 20
}

// ProxyBodyBudgetBytes is ProxyBodyBudgetMiB in bytes, or the default when it
// is unset.
func (s ServerConfig) ProxyBodyBudgetBytes() int64 {
	if s.ProxyBodyBudgetMiB <= 0 {
		return defaultProxyBodyBudgetMiB << 20
	}
	return s.ProxyBodyBudgetMiB << 20
}

// AdminAddr is the host:port the admin API listens on.
func (s ServerConfig) AdminAddr() string {
	return net.JoinHostPort(s.AdminHost, strconv.Itoa(s.AdminPort))
}

// AdminTLS reports whether the admin API serves HTTPS itself.
func (s ServerConfig) AdminTLS() bool {
	return s.AdminTLSCertFile != "" && s.AdminTLSKeyFile != ""
}
