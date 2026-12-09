//go:build functional

// Package functional_test boots the admin server as a real process
// against a dedicated Postgres database and exercises it through HTTP.
// Each test file in this package is a black-box smoke test of the
// run-281 admin CRUD surface; nothing here imports app/domain code.
package functional_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/joho/godotenv"
	"github.com/redis/go-redis/v9"
)

var (
	GlobalConfig      *config.Config
	redisDB           *redis.Client
	adminCmd          *exec.Cmd
	proxyCmd          *exec.Cmd
	mcpCmd            *exec.Cmd
	agentCmd          *exec.Cmd
	gatewayBinaryPath string
	// serverEnv is the environment every plane above boots with, kept so a
	// test can start one more process of the same binary with a setting of
	// its own (startExtraServer).
	serverEnv []string

	AdminURL   = getEnv("ADMIN_URL", "")
	ProxyURL   = getEnv("PROXY_URL", "")
	MCPURL     = getEnv("MCP_URL", "")
	AgentURL   = getEnv("AGENT_URL", "")
	BaseDomain = getEnv("BASE_DOMAIN", "")

	// AdminToken is a JWT signed with the same secret the admin server boots
	// with, so the suite can authenticate against the admin-plane auth middleware.
	AdminToken string
)

var (
	dbName                   = "trustgate_functional"
	serverConfigSyncGRPCPort = 8083
	functionalSTSSigningKey  string
)

func generateSTSSigningKey() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("failed to generate the STS signing key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

func TestMain(m *testing.M) {
	fmt.Println("Creating Test Environment...")
	setupTestEnvironment()

	GlobalReporter = NewTestReporter()

	code := m.Run()

	if GlobalReporter != nil {
		GlobalReporter.PrintReportWithExitCode(code)
	}

	teardownTestEnvironment()
	os.Exit(code)
}

func getEnv(key, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}

// buildCmdEnv returns the env the gateway binary will see, pinning
// ENV_FILE so it loads the same .env.functional as TestMain.
func buildCmdEnv(trustGuardBaseURL, firewallComplexityBaseURL, consoleModelRequestsURL string) []string {
	env := os.Environ()
	env = append(env, "ENV_FILE=../../.env.functional")
	env = append(env, "AWS_ENDPOINT_URL_BEDROCK_RUNTIME="+bedrockGuardrailEndpoint)
	env = append(env, "AWS_ENDPOINT_URL_SAGEMAKER_RUNTIME="+sageMakerRuntimeEndpoint)
	env = append(env, "MODEL_ARMOR_BASE_URL="+modelArmorEndpoint)
	env = append(env, "GOOGLE_APPLICATION_CREDENTIALS="+writeModelArmorFakeCredentials())
	// The functional policies carry no credentials block, so they authenticate as
	// the pod identity (the fake ADC above); the gateway refuses that by default.
	env = append(env, "MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY=true")
	// Upstream stubs in the functional suite listen on loopback.
	env = append(env, "OUTBOUND_ALLOW_PRIVATE_NETWORKS=true")
	// Hybrid data planes started by the tests present gateway-scoped signed
	// tokens; the in-cluster planes keep the shared token.
	env = append(env, "CONFIG_SYNC_AUTH_MODE=composite")
	env = append(env, "CONFIG_SYNC_JWT_SECRET="+functionalConfigSyncJWTSecret)
	env = append(env, "CONFIG_SYNC_JWT_ISSUER="+functionalConfigSyncJWTIssuer)
	env = append(env, "CONFIG_SYNC_JWT_AUDIENCE="+functionalConfigSyncJWTAudience)
	// One signing key for every plane, as in production: the agent plane
	// refuses delegation with an ephemeral key.
	env = append(env, "STS_SIGNING_KEY="+functionalSTSSigningKey)
	env = append(env, "TRUSTGUARD_CLIENT_ID="+getEnv("FUNCTIONAL_TRUSTGUARD_CLIENT_ID", trustGuardFunctionalClientID))
	env = append(env, "TRUSTGUARD_CLIENT_SECRET="+getEnv("FUNCTIONAL_TRUSTGUARD_CLIENT_SECRET", trustGuardFunctionalClientSecret))
	if trustGuardBaseURL != "" {
		env = append(env, "TRUSTGUARD_BASE_URL="+trustGuardBaseURL)
	}
	if firewallComplexityBaseURL != "" {
		env = append(env, "FIREWALL_BASE_URL="+firewallComplexityBaseURL)
		env = append(env, "FIREWALL_SECRET_KEY="+firewallComplexityFunctionalSecret)
	}
	if consoleModelRequestsURL != "" {
		env = append(env, "CONSOLE_MODEL_REQUESTS_URL="+consoleModelRequestsURL)
	}
	return env
}

func setupTestEnvironment() {
	if err := godotenv.Overload("../../.env.functional"); err != nil {
		log.Printf("no .env.functional found, relying on system env: %v", err)
	}

	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	GlobalConfig = cfg
	dbName = getEnv("FUNCTIONAL_DB_NAME", "trustgate_functional")
	if cfg.Database.Name != dbName {
		log.Fatalf("DB_NAME must match the disposable FUNCTIONAL_DB_NAME %q", dbName)
	}
	serverConfigSyncGRPCPort, err = strconv.Atoi(getEnv("FUNCTIONAL_CONFIG_SYNC_GRPC_PORT", "8083"))
	if err != nil || serverConfigSyncGRPCPort < 1 || serverConfigSyncGRPCPort > 65535 {
		log.Fatal("invalid FUNCTIONAL_CONFIG_SYNC_GRPC_PORT")
	}

	AdminURL = getEnv("ADMIN_URL", fmt.Sprintf("http://localhost:%d", cfg.Server.AdminPort))
	ProxyURL = getEnv("PROXY_URL", fmt.Sprintf("http://localhost:%d", cfg.Server.ProxyPort))
	MCPURL = getEnv("MCP_URL", fmt.Sprintf("http://localhost:%d", cfg.Server.MCPPort))
	AgentURL = getEnv("AGENT_URL", fmt.Sprintf("http://localhost:%d", cfg.Server.AgentPort))
	BaseDomain = getEnv("BASE_DOMAIN", "example.com")

	token, err := jwt.NewJwtManager(&cfg.Server).CreateToken()
	if err != nil {
		log.Fatalf("failed to mint admin token: %v", err)
	}
	AdminToken = token

	requireFreePorts([]int{cfg.Server.AdminPort, cfg.Server.ProxyPort, cfg.Server.MCPPort, cfg.Server.AgentPort, serverConfigSyncGRPCPort})

	dropTestDB(dbName)
	createTestDB(dbName)

	redisDB = redis.NewClient(&redis.Options{Addr: net.JoinHostPort(cfg.Redis.Host, strconv.Itoa(cfg.Redis.Port)), DB: cfg.Redis.DB, Username: cfg.Redis.Username, Password: cfg.Redis.Password})
	_ = redisDB.FlushDB(context.Background()).Err()

	// Set on the test process so every plane any test spawns from os.Environ()
	// (throwaway admins, store proxies) syncs the fixture, never live models.dev.
	_ = os.Setenv("MODELS_DEV_BASE_URL", StartModelsDevStub())
	_ = os.Setenv("CONFIG_SYNC_TOKEN", dblessConfigSyncToken)
	_ = os.Setenv("CONFIG_SYNC_RECOMPILE_DEBOUNCE", "500ms")
	_ = os.Setenv("CONFIG_SYNC_GRPC_LISTEN_ADDR", fmt.Sprintf(":%d", serverConfigSyncGRPCPort))

	functionalSTSSigningKey = generateSTSSigningKey()

	trustGuardStubURL := getEnv("FUNCTIONAL_TRUSTGUARD_BASE_URL", "")
	if trustGuardStubURL == "" {
		trustGuardStubURL = StartTrustGuardFunctionalStub()
	}
	firewallComplexityStubURL := StartFirewallComplexityStub()
	consoleModelRequestsURL := StartConsoleModelRequestsStub()
	cmdEnv := buildCmdEnv(trustGuardStubURL, firewallComplexityStubURL, consoleModelRequestsURL)
	serverEnv = cmdEnv
	gatewayBinaryPath = buildGatewayBinary(cmdEnv)

	// The admin plane runs the migrations on boot; wait for it to be ready before
	// starting the proxy so the two boots do not race on the (idempotent) schema.
	adminCmd = startServer("ADMIN", "admin", cmdEnv)
	waitForServerReady(fmt.Sprintf("%s/healthz", AdminURL), "admin server", cfg.Server.AdminPort)
	seedStoreCatalog()

	// The proxy plane serves the E2E forwarding tests; it shares the same DB and
	// Redis as the admin plane.
	proxyCmd = startServer("PROXY", "proxy", cmdEnv)
	waitForServerReady(fmt.Sprintf("%s/healthz", ProxyURL), "proxy server", cfg.Server.ProxyPort)

	mcpCmd = startServer("MCP", "mcp", cmdEnv)
	waitForServerReady(fmt.Sprintf("%s/healthz", MCPURL), "mcp server", cfg.Server.MCPPort)

	agentCmd = startServer("AGENT", "agent", cmdEnv)
	waitForServerReady(fmt.Sprintf("%s/healthz", AgentURL), "agent server", cfg.Server.AgentPort)

	fmt.Println("Test Environment Ready")
}

func teardownTestEnvironment() {
	StopTrustGuardFunctionalStub()
	StopFirewallComplexityStub()
	StopConsoleModelRequestsStub()
	StopModelsDevStub()
	if agentCmd != nil && agentCmd.Process != nil {
		if err := syscall.Kill(-agentCmd.Process.Pid, syscall.SIGKILL); err != nil {
			log.Printf("error killing agent server: %v", err)
		}
	}
	if mcpCmd != nil && mcpCmd.Process != nil {
		if err := syscall.Kill(-mcpCmd.Process.Pid, syscall.SIGKILL); err != nil {
			log.Printf("error killing mcp server: %v", err)
		}
	}
	if proxyCmd != nil && proxyCmd.Process != nil {
		if err := syscall.Kill(-proxyCmd.Process.Pid, syscall.SIGKILL); err != nil {
			log.Printf("error killing proxy server: %v", err)
		}
	}
	if adminCmd != nil && adminCmd.Process != nil {
		if err := syscall.Kill(-adminCmd.Process.Pid, syscall.SIGKILL); err != nil {
			log.Printf("error killing admin server: %v", err)
		}
	}
	if gatewayBinaryPath != "" && os.Getenv("FUNCTIONAL_SERVER_BINARY") == "" {
		_ = os.RemoveAll(filepath.Dir(gatewayBinaryPath))
	}
	if redisDB != nil {
		_ = redisDB.FlushDB(context.Background()).Err()
		_ = redisDB.Close()
	}
	dropTestDB(dbName)
	fmt.Println("Test Environment Torn Down")
}

func buildGatewayBinary(env []string) string {
	if path := os.Getenv("FUNCTIONAL_SERVER_BINARY"); path != "" {
		absolute, err := filepath.Abs(path)
		if err != nil {
			log.Fatalf("invalid FUNCTIONAL_SERVER_BINARY: %v", err)
		}
		if info, err := os.Stat(absolute); err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			log.Fatal("FUNCTIONAL_SERVER_BINARY must be an existing executable")
		}
		return absolute
	}
	tmpDir, err := os.MkdirTemp("", "trustgate-test-*")
	if err != nil {
		log.Fatalf("failed to create temp dir for gateway binary: %v", err)
	}
	binaryPath := filepath.Join(tmpDir, "trustgate")

	fmt.Println("Pre-building trustgate binary...")
	start := time.Now()
	cmd := exec.Command("go", "build", "-o", binaryPath, "../../cmd/trustgate") //nolint:gosec // controlled paths
	cmd.Env = env
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatalf("failed to build trustgate binary: %v", err)
	}
	fmt.Printf("Built trustgate binary in %s\n", time.Since(start).Round(time.Millisecond))
	return binaryPath
}

type prefixWriter struct {
	prefix string
	w      io.Writer
	buf    []byte
}

func (pw *prefixWriter) Write(p []byte) (int, error) {
	pw.buf = append(pw.buf, p...)
	for {
		idx := bytes.IndexByte(pw.buf, '\n')
		if idx < 0 {
			break
		}
		_, _ = fmt.Fprintf(pw.w, "%s%s\n", pw.prefix, string(pw.buf[:idx]))
		pw.buf = pw.buf[idx+1:]
	}
	return len(p), nil
}

func (pw *prefixWriter) Flush() {
	if len(pw.buf) > 0 {
		_, _ = fmt.Fprintf(pw.w, "%s%s\n", pw.prefix, string(pw.buf))
		pw.buf = nil
	}
}

func startServer(label, mode string, env []string) *exec.Cmd {
	cmd := exec.Command(gatewayBinaryPath, mode) //nolint:gosec // controlled binary path
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout := &prefixWriter{prefix: fmt.Sprintf("[%s] ", label), w: os.Stdout}
	stderr := &prefixWriter{prefix: fmt.Sprintf("[%s ERR] ", label), w: os.Stderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	fmt.Printf("Starting %s server: %s %s\n", label, gatewayBinaryPath, mode)
	if err := cmd.Start(); err != nil {
		log.Fatalf("failed to start %s: %v", label, err)
	}
	fmt.Printf("  %s pid=%d\n", label, cmd.Process.Pid)

	exitCh := make(chan struct{}, 1)
	go func() {
		if err := cmd.Wait(); err != nil {
			fmt.Printf("[%s EXIT] %v\n", label, err)
		}
		stdout.Flush()
		stderr.Flush()
		close(exitCh)
	}()

	select {
	case <-exitCh:
		log.Fatalf("%s server exited immediately; check logs above", label)
	case <-time.After(3 * time.Second):
	}
	return cmd
}

func waitForServerReady(url, name string, port int) {
	const maxRetries = 30
	for i := 0; i < maxRetries; i++ {
		resp, err := http.Get(url) //nolint:gosec // controlled URL
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 500 {
				fmt.Printf("%s ready\n", name)
				return
			}
		}
		if i == maxRetries-1 {
			checkPortListening(port, name)
			log.Fatalf("%s never became ready after %ds: %v", name, maxRetries, err)
		}
		time.Sleep(time.Second)
	}
}

// pgxAdminConn opens a one-shot connection to the default "postgres"
// database; required because you cannot CREATE/DROP the database you
// are currently connected to.
func pgxAdminConn(ctx context.Context) (*pgx.Conn, error) {
	return pgxConnect(ctx, "postgres")
}

func pgxConnect(ctx context.Context, database string) (*pgx.Conn, error) {
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
		GlobalConfig.Database.User, GlobalConfig.Database.Password, GlobalConfig.Database.Host, strconv.Itoa(GlobalConfig.Database.Port), database)
	return pgx.Connect(ctx, dsn)
}

const catalogSeedSource = "functional"

func seedStoreCatalog() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := seedCatalogModels(ctx, "anthropic", "Anthropic", storeAnthropicModels); err != nil {
		log.Fatalf("failed to seed the store catalog: %v", err)
	}
}

func seedCatalogModels(ctx context.Context, provider, displayName string, slugs []string) ([]string, error) {
	conn, err := pgxConnect(ctx, dbName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(ctx) }()
	const seed = `
		WITH provider AS (
			INSERT INTO providers_catalog (id, code, display_name, wire_format, created_at, updated_at)
			VALUES (gen_random_uuid(), $1, $2, $1, now(), now())
			ON CONFLICT (code) DO UPDATE SET code = EXCLUDED.code
			RETURNING id
		)
		INSERT INTO models_catalog (id, provider_id, slug, external_id, display_name, source, created_at, updated_at)
		SELECT gen_random_uuid(), provider.id, slug, slug, slug, $4, now(), now()
		  FROM provider, unnest($3::text[]) AS slug
		ON CONFLICT (provider_id, slug) DO NOTHING
		RETURNING id::text`
	rows, err := conn.Query(ctx, seed, provider, displayName, slugs, catalogSeedSource)
	if err != nil {
		return nil, fmt.Errorf("seed the %s catalog: %w", provider, err)
	}
	seeded, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read the seeded %s models: %w", provider, err)
	}
	if err := markCatalogChanged(ctx, conn); err != nil {
		return nil, err
	}
	return seeded, nil
}

// markCatalogChanged leaves the change marker the catalog repository writes
// with every catalog write. The seed bypasses the repository, and without the
// marker an incremental compile has no reason to re-read the catalog.
func markCatalogChanged(ctx context.Context, conn *pgx.Conn) error {
	if _, err := conn.Exec(ctx, `INSERT INTO config_snapshot_outbox (kind) VALUES ('catalog')`); err != nil {
		return fmt.Errorf("mark the catalog changed: %w", err)
	}
	return nil
}

func unseedCatalogModels(ctx context.Context, modelIDs []string) error {
	conn, err := pgxConnect(ctx, dbName)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `DELETE FROM models_catalog WHERE id = ANY($1::uuid[]) AND source = $2`, modelIDs, catalogSeedSource); err != nil {
		return fmt.Errorf("remove the seeded models: %w", err)
	}
	return markCatalogChanged(ctx, conn)
}

func createTestDB(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgxAdminConn(ctx)
	if err != nil {
		log.Fatalf("cannot connect to postgres: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	if _, err := conn.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s;", pgx.Identifier{name}.Sanitize())); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			return
		}
		log.Fatalf("error creating database %s: %v", name, err)
	}
	fmt.Printf("Database %s created\n", name)
}

func dropTestDB(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgxAdminConn(ctx)
	if err != nil {
		log.Printf("cannot connect to postgres for drop: %v", err)
		return
	}
	defer func() { _ = conn.Close(ctx) }()

	if _, err := conn.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE);", pgx.Identifier{name}.Sanitize())); err != nil {
		log.Printf("error dropping database %s: %v", name, err)
		return
	}
	fmt.Printf("Database %s dropped\n", name)
}

func checkPortListening(port int, name string) {
	cmd := exec.Command("lsof", "-ti", fmt.Sprintf(":%d", port)) //nolint:gosec // hardcoded callsite
	out, err := cmd.Output()
	if err != nil {
		fmt.Printf("port %d is NOT listening for %s\n", port, name)
		return
	}
	if pids := strings.TrimSpace(string(out)); pids != "" {
		fmt.Printf("port %d listening pids=%s for %s\n", port, pids, name)
	}
}

func requireFreePorts(ports []int) {
	for _, port := range ports {
		listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			log.Fatalf("functional server port %d is unavailable: %v", port, err)
		}
		if err := listener.Close(); err != nil {
			log.Fatal(err)
		}
	}
}
