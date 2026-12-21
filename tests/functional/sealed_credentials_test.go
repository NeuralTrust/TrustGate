//go:build functional

package functional_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"testing"
	"time"

	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

var sealedValuePattern = regexp.MustCompile(`tgsealed1:[A-Za-z0-9._-]+:[A-Za-z0-9_-]+`)

type sealingKEK struct{ id, material string }

func newSealingKEK(id string) sealingKEK {
	return sealingKEK{id: id, material: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte(id[:1]), 32))}
}

// startSealingAdmin runs an extra admin plane that seals snapshot credentials,
// on its own ports against the suite's database, with the suite's composite
// config-sync auth so gateway-scoped tokens are accepted.
func startSealingAdmin(t *testing.T, httpPort, grpcPort int, current sealingKEK, previous *sealingKEK) *adminPlane {
	t.Helper()
	requireFreePorts([]int{httpPort, grpcPort})
	env := append(append([]string(nil), serverEnv...),
		"SERVER_ADMIN_PORT="+strconv.Itoa(httpPort),
		fmt.Sprintf("CONFIG_SYNC_GRPC_LISTEN_ADDR=:%d", grpcPort),
		"CONFIG_SYNC_SEALING_KEY="+current.material,
		"CONFIG_SYNC_SEALING_KEY_ID="+current.id,
		"LOG_LEVEL=INFO",
	)
	if previous != nil {
		env = append(env,
			"CONFIG_SYNC_SEALING_KEY_PREVIOUS="+previous.material,
			"CONFIG_SYNC_SEALING_KEY_PREVIOUS_ID="+previous.id)
	}
	logs := &syncBuffer{}
	cmd := exec.Command(gatewayBinaryPath, "admin") //nolint:gosec // controlled binary path
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	prefix := fmt.Sprintf("[ADMIN-SEALED:%d] ", httpPort)
	cmd.Stdout = io.MultiWriter(&prefixWriter{prefix: prefix, w: os.Stdout}, logs)
	cmd.Stderr = io.MultiWriter(&prefixWriter{prefix: prefix + "ERR ", w: os.Stderr}, logs)
	require.NoError(t, cmd.Start(), "start sealing admin")
	plane := &adminPlane{cmd: cmd, logs: logs, grpc: grpcPort}
	t.Cleanup(plane.stop)
	waitForDBLessLiveness(t, fmt.Sprintf("http://localhost:%d", httpPort))
	return plane
}

// mintInstanceScopedToken signs the token a hybrid data plane of gatewayID
// presents today: the gateway in instance_id, bound to TrustGate.
func mintInstanceScopedToken(t *testing.T, gatewayID string) string {
	t.Helper()
	token, err := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, golangjwt.MapClaims{
		"instance_id": gatewayID,
		"product":     "trustgate",
		"iss":         functionalConfigSyncJWTIssuer,
		"aud":         functionalConfigSyncJWTAudience,
		"jti":         uuid.NewString(),
		"iat":         time.Now().Unix(),
		"exp":         time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte(functionalConfigSyncJWTSecret))
	require.NoError(t, err)
	return token
}

func configSyncClient(t *testing.T, grpcPort int) snapshotpb.ConfigSyncClient {
	t.Helper()
	conn, err := grpc.NewClient(fmt.Sprintf("localhost:%d", grpcPort), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return snapshotpb.NewConfigSyncClient(conn)
}

func withBearer(token string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+token)
}

// pullWireSnapshot returns the snapshot bytes exactly as they cross the wire.
func pullWireSnapshot(t *testing.T, client snapshotpb.ConfigSyncClient, token string, sealed bool) []byte {
	t.Helper()
	stream, err := client.GetSnapshot(withBearer(token), &snapshotpb.GetSnapshotRequest{
		InstanceId:               uniqueName("wire"),
		AcceptsSecretRefs:        true,
		AcceptsSealedCredentials: sealed,
	})
	require.NoError(t, err)
	var raw bytes.Buffer
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return raw.Bytes()
		}
		require.NoError(t, err)
		raw.Write(chunk.GetData())
	}
}

func decryptLKGFile(t *testing.T, path string) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(dblessLKGKey())
	require.NoError(t, err)
	c, err := configsync.NewAESGCMCrypto(key)
	require.NoError(t, err)
	ciphertext, err := os.ReadFile(path) //nolint:gosec // test temp path
	require.NoError(t, err)
	raw, err := c.Decrypt(ciphertext)
	require.NoError(t, err)
	return raw
}

func sealedGatewayPayload(exporterSecret string) map[string]any {
	plan := functionalSuitePlan()
	plan["data_plane"] = "hybrid"
	return map[string]any{
		"slug":         uniqueName("sealed-gw"),
		"entitlements": plan,
		"telemetry": map[string]any{"exporters": []map[string]any{{
			"name": "sealed-collector", "type": "otlp",
			"settings": map[string]any{
				"endpoint": "http://127.0.0.1:9", "protocol": "http/protobuf", "insecure": true, "compression": "none",
				"headers": map[string]any{"Authorization": "Bearer " + exporterSecret},
			},
		}}},
	}
}

// TestSealedCredentials_E2E walks the sealed-credentials contract against a
// real admin and data plane: no credential crosses the wire or rests in the
// LKG in clear for a plane that opens them, another gateway's keys cannot open
// them, a plane without the capability still gets them in clear, a restart
// with the admin down serves from the sealed LKG, and a key rotation never
// fails a request.
func TestSealedCredentials_E2E(t *testing.T) {
	defer Track(t, "SealedCredentials")()

	secretA := "sk-sealed-a-" + uuid.NewString()
	secretB := "sk-sealed-b-" + uuid.NewString()
	exporterSecret := "otlp-sealed-" + uuid.NewString()
	upstream := newKeyedUpstream(t, secretA, "sealed-credentials-marker")

	gatewayA := CreateGateway(t, sealedGatewayPayload(exporterSecret))
	registryA := CreateRegistry(t, gatewayA, dblessBackendPayload(uniqueName("be"), upstream.server.URL, secretA))
	consumerA := CreateConsumer(t, gatewayA, map[string]any{"name": uniqueName("cons")})
	AttachRegistry(t, gatewayA, consumerA, registryA)
	apiKey := createAndAttachAPIKey(t, gatewayA, consumerA)
	path := chatCompletionsPath(t, consumerA)
	policySecret := "sk-sealed-policy-" + uuid.NewString()
	CreatePolicy(t, gatewayA, map[string]any{
		"name": uniqueName("sealed-cache"), "slug": "semantic_cache", "enabled": true, "priority": 0,
		"settings": map[string]any{
			"similarity_threshold": 0.85,
			"ttl":                  "10m",
			"embedding":            map[string]any{"provider": "openai", "model": "text-embedding-3-small", "api_key": policySecret},
		},
	})

	gatewayB := CreateGateway(t, sealedGatewayPayload("otlp-sealed-b-"+uuid.NewString()))
	CreateRegistry(t, gatewayB, dblessBackendPayload(uniqueName("be"), upstream.server.URL, secretB))

	k1, k2 := newSealingKEK("k1"), newSealingKEK("k2")
	httpPort, grpcPort := freeLocalPort(t), freeLocalPort(t)
	admin := startSealingAdmin(t, httpPort, grpcPort, k1, nil)
	waitForLog(t, admin.logs, "published config snapshot", 30*time.Second)
	client := configSyncClient(t, grpcPort)
	tokenA, tokenB := mintInstanceScopedToken(t, gatewayA), mintInstanceScopedToken(t, gatewayB)

	t.Run("a plane that opens sealed credentials gets none in clear on the wire", func(t *testing.T) {
		var raw []byte
		require.Eventually(t, func() bool {
			raw = pullWireSnapshot(t, client, tokenA, true)
			return bytes.Contains(raw, []byte(registryA))
		}, 30*time.Second, 500*time.Millisecond, "the sealing admin never compiled gateway A")
		require.NotContains(t, string(raw), secretA)
		require.NotContains(t, string(raw), exporterSecret)
		require.NotContains(t, string(raw), policySecret)
		require.Contains(t, string(raw), "tgsealed1:k1:")
	})

	t.Run("a plane without the capability gets them in clear", func(t *testing.T) {
		raw := pullWireSnapshot(t, client, tokenA, false)
		require.Contains(t, string(raw), secretA)
		require.Contains(t, string(raw), exporterSecret)
		require.Contains(t, string(raw), policySecret)
		require.NotContains(t, string(raw), "tgsealed1:")
	})

	t.Run("gateway A's keys cannot open gateway B's credentials", func(t *testing.T) {
		resp, err := client.GetSealingKeys(withBearer(tokenA), &snapshotpb.GetSealingKeysRequest{InstanceId: uniqueName("keys")})
		require.NoError(t, err)
		require.NotEmpty(t, resp.GetKeys())
		keys := make([]crypto.SealingKey, 0, len(resp.GetKeys()))
		for _, k := range resp.GetKeys() {
			require.False(t, k.GetRoot(), "a gateway-scoped plane must never get a root key")
			require.Equal(t, gatewayA, k.GetGatewayId())
			keys = append(keys, crypto.SealingKey{KID: k.GetKid(), Key: k.GetKey(), OwnPlane: k.GetOwnPlane(), GatewayID: k.GetGatewayId()})
		}
		set, err := crypto.NewSealingKeySet(keys...)
		require.NoError(t, err)

		rawB := pullWireSnapshot(t, client, tokenB, true)
		require.NotContains(t, string(rawB), secretB)
		valuesB := sealedValuePattern.FindAllString(string(rawB), -1)
		require.NotEmpty(t, valuesB)
		for _, v := range valuesB {
			_, err := set.Open(gatewayB, v)
			require.Error(t, err, "gateway A's keys opened a value of gateway B")
			_, err = set.Open(gatewayA, v)
			require.Error(t, err, "a value of gateway B opened as gateway A's")
		}

		opened, openedPolicy := false, false
		for _, v := range sealedValuePattern.FindAllString(string(pullWireSnapshot(t, client, tokenA, true)), -1) {
			plain, err := set.Open(gatewayA, v)
			require.NoError(t, err, "gateway A's keys failed to open one of its own values")
			if plain == secretA {
				opened = true
			}
			if plain == policySecret {
				openedPolicy = true
			}
		}
		require.True(t, opened, "gateway A's keys never opened its own registry key")
		require.True(t, openedPolicy, "gateway A's keys never opened its policy credential")
	})

	port := GlobalConfig.Server.ProxyPort + 150
	lkgPath := filepath.Join(t.TempDir(), "snapshot.lkg")
	planeEnv := append(dblessOverrides(lkgPath, tokenA, uniqueName("sealed-dp"), port),
		"CONFIG_SYNC_GRPC_ENDPOINT="+fmt.Sprintf("localhost:%d", grpcPort),
		"CONFIG_SYNC_POLL_INTERVAL=1s")
	base, logs := startDBLessProxyPlane(t, port, planeEnv)

	t.Run("the data plane opens them once and the LKG stays sealed", func(t *testing.T) {
		require.True(t, pollProxyServedAt(t, base, apiKey, path, "sealed-credentials-marker", 30*time.Second),
			"the data plane never served gateway A with the opened key")
		require.Contains(t, upstream.keysSeen(), secretA)
		require.Eventually(t, func() bool {
			_, err := os.Stat(lkgPath)
			return err == nil
		}, 15*time.Second, 200*time.Millisecond, "the data plane never persisted its LKG")
		lkg := decryptLKGFile(t, lkgPath)
		require.NotContains(t, string(lkg), secretA)
		require.NotContains(t, string(lkg), policySecret)
		require.NotContains(t, string(lkg), exporterSecret)
		require.Contains(t, string(lkg), "tgsealed1:k1:")
		_, err := os.Stat(lkgPath + ".keys")
		require.NoError(t, err, "the sealing keys must be kept next to the LKG")
		require.NotContains(t, logs.String(), secretA)
	})

	t.Run("a restart with the admin down serves from the sealed LKG", func(t *testing.T) {
		admin.stop()
		restarted, _ := startDBLessProxyPlane(t, port+1, append(append([]string(nil), planeEnv...),
			"SERVER_PROXY_PORT="+strconv.Itoa(port+1)))
		require.True(t, pollDBLessReady(restarted, 30*time.Second), "the plane never restored its LKG")
		code, _, body := proxyPostAt(t, restarted, apiKey, path, chatRequest(false))
		require.Equal(t, http.StatusOK, code, "the restored plane must open the LKG with its persisted keys: %s", body)
		require.Contains(t, string(body), "sealed-credentials-marker")
	})

	t.Run("a key rotation never fails a request", func(t *testing.T) {
		rotated := startSealingAdmin(t, httpPort, grpcPort, k2, &k1)
		waitForLog(t, rotated.logs, "published config snapshot", 30*time.Second)
		deadline := time.Now().Add(45 * time.Second)
		converged := false
		for time.Now().Before(deadline) {
			code, _, body := proxyPostAt(t, base, apiKey, path, chatRequest(false))
			require.Equal(t, http.StatusOK, code, "a request failed during the rotation: %s", body)
			if bytes.Contains(decryptLKGFile(t, lkgPath), []byte("tgsealed1:k2:")) {
				converged = true
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		require.True(t, converged, "the data plane never converged to the rotated key")
		code, _, body := proxyPostAt(t, base, apiKey, path, chatRequest(false))
		require.Equal(t, http.StatusOK, code, "%s", body)
		require.Contains(t, string(body), "sealed-credentials-marker")
		require.NotContains(t, logs.String(), secretA)
	})
}
