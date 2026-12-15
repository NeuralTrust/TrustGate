//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	groupRouteEastARN = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/route-east"
	groupRouteWestARN = "arn:aws:bedrock:us-west-2:123456789012:application-inference-profile/route-west"
	groupRouteSolo    = "amazon.nova-lite-v1:0"
)

// setupGroupRoute wires a lowest-latency Application over two Bedrock
// registries, one per region, whose profiles share a group, plus an ungrouped
// model on the first registry. It returns the proxy credential and the slug.
func setupGroupRoute(t *testing.T) (apiKey, slug string) {
	t.Helper()
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("grp-route-gw")})
	eastID := CreateRegistry(t, gatewayID, bedrockNativeRegistryPayload(uniqueName("grp-east")))
	west := bedrockNativeRegistryPayload(uniqueName("grp-west"))
	west["auth"].(map[string]any)["aws"].(map[string]any)["region"] = "us-west-2"
	westID := CreateRegistry(t, gatewayID, west)
	consumerID := CreateConsumer(t, gatewayID, map[string]any{
		"name": uniqueName("grp-route"),
		"registries": []map[string]any{
			{"id": eastID, "model_policies": map[string]any{"allowed": []string{groupRouteEastARN, groupRouteSolo}}},
			{"id": westID, "model_policies": map[string]any{"allowed": []string{groupRouteWestARN}}},
		},
		"lb_config": map[string]any{
			"enabled":   true,
			"algorithm": "lowest-latency",
			"members": []map[string]any{
				{"registry_id": eastID, "model": groupRouteEastARN, "group": "sonnet"},
				{"registry_id": westID, "model": groupRouteWestARN, "group": "sonnet"},
				{"registry_id": eastID, "model": groupRouteSolo},
			},
		},
	})
	return createAndAttachAPIKey(t, gatewayID, consumerID), ConsumerSlug(t, consumerID)
}

func nativeGroupPath(slug, op string) string {
	return "/" + slug + "/model/" + groupRouteEastARN + "/" + op
}

func countByMember(paths []string) (east, west, other int) {
	for _, p := range paths {
		switch {
		case strings.Contains(p, "route-east"):
			east++
		case strings.Contains(p, "route-west"):
			west++
		default:
			other++
		}
	}
	return east, west, other
}

func TestLBGroups_NativeRequestGoesToTheFasterMember(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	stub := newBedrockRuntimeStub(t)
	stub.delayModel("route-east", 150*time.Millisecond)
	apiKey, slug := setupGroupRoute(t)
	send := func(n int) {
		for range n {
			status, _, raw := proxyRequest(t, http.MethodPost, apiKey, nativeGroupPath(slug, "converse"), nativeHeaders(), []byte(bedrockNativeBody))
			require.Equal(t, http.StatusOK, status, "body: %s", raw)
		}
	}
	// The first calls of each member also pay the gateway's client set-up, so
	// the averages settle before the split is measured.
	send(10)
	stub.reset()
	send(30)
	east, west, other := countByMember(stub.paths())
	assert.Zero(t, other, "every call carries the ARN of a group member: %v", stub.paths())
	assert.Greater(t, west, 3*east,
		"the client always names the east profile, yet the faster west member takes the traffic with its own ARN (east=%d west=%d)", east, west)
}

func TestLBGroups_NativeStreamFailsOverToTheOtherMember(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	stub := newBedrockRuntimeStub(t)
	stub.failModel("route-east", http.StatusServiceUnavailable)
	apiKey, slug := setupGroupRoute(t)

	for range 4 {
		status, _, raw := proxyRequest(t, http.MethodPost, apiKey, nativeGroupPath(slug, "converse-stream"), nativeHeaders(), []byte(bedrockNativeBody))
		require.Equal(t, http.StatusOK, status, "body: %s", raw)
		assert.Len(t, readFrames(t, raw), len(stub.frames))
		assert.Contains(t, stub.last(t).RequestURI, "route-west", "the retry sends the west member's ARN")
	}
}

func TestLBGroups_MessagesRequestSendsTheMemberModel(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	stub := newBedrockRuntimeStub(t)
	stub.delayModel("route-east", 150*time.Millisecond)
	apiKey, slug := setupGroupRoute(t)

	body := fmt.Sprintf(`{"model":%q,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, groupRouteEastARN)
	send := func(n int) {
		for range n {
			status, _, raw := proxyRequest(t, http.MethodPost, apiKey, "/"+slug+"/v1/messages",
				map[string]string{"anthropic-version": "2023-06-01"}, []byte(body))
			require.Equal(t, http.StatusOK, status, "body: %s", raw)
		}
	}
	send(10)
	stub.reset()
	send(20)
	east, west, other := countByMember(stub.paths())
	assert.Zero(t, other, "every translated call names a group member's ARN: %v", stub.paths())
	assert.Greater(t, west, east,
		"the client names the east profile, yet the translated calls to the faster member carry the west ARN (east=%d west=%d)", east, west)
}

func TestLBGroups_UngroupedModelKeepsItsRoute(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	stub := newBedrockRuntimeStub(t)
	apiKey, slug := setupGroupRoute(t)

	status, _, raw := proxyRequest(t, http.MethodPost, apiKey, "/"+slug+"/model/"+groupRouteSolo+"/converse", nativeHeaders(), []byte(bedrockNativeBody))
	require.Equal(t, http.StatusOK, status, "body: %s", raw)
	assert.Equal(t, "/model/amazon.nova-lite-v1:0/converse", stub.last(t).RequestURI)
}

// setupResponsesGroup wires a lowest-latency Application over two OpenAI
// registries whose models share a group: failing answers 500 and serving
// answers in the Responses format.
func setupResponsesGroup(t *testing.T, failing, serving *fakeUpstream) (apiKey, path string) {
	t.Helper()
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("grp-resp-gw")})
	failingID := CreateRegistry(t, gatewayID, openaiBackendPayload(uniqueName("grp-resp-failing"), failing.URL()))
	servingID := CreateRegistry(t, gatewayID, openaiBackendPayload(uniqueName("grp-resp-serving"), serving.URL()))
	consumerID := CreateConsumer(t, gatewayID, map[string]any{
		"name": uniqueName("grp-resp"),
		"registries": []map[string]any{
			{"id": failingID, "model_policies": map[string]any{"allowed": []string{firstPoolModel}}},
			{"id": servingID, "model_policies": map[string]any{"allowed": []string{secondPoolModel}}},
		},
		"lb_config": map[string]any{
			"enabled":   true,
			"algorithm": "lowest-latency",
			"members": []map[string]any{
				{"registry_id": failingID, "model": firstPoolModel, "group": "family"},
				{"registry_id": servingID, "model": secondPoolModel, "group": "family"},
			},
		},
	})
	return createAndAttachAPIKey(t, gatewayID, consumerID), "/" + ConsumerSlug(t, consumerID) + "/v1/responses"
}

// A Responses call is given a session id by the gateway even when it names
// no conversation. That id must not pin it: with store false it is routed
// within the group like a chat call.
func TestLBGroups_StatelessResponsesCallUsesTheGroup(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	failing := newFlakyUpstream(t, "failing-served", upstreamServerError)
	serving := newResponsesUpstream(t, uniqueName("grp-resp"))
	apiKey, path := setupResponsesGroup(t, failing.fakeUpstream, serving)

	for i := range 5 {
		status, headers, body := proxyPost(t, apiKey, path, map[string]any{"model": firstPoolModel, "input": "hi", "store": false})
		require.Equal(t, http.StatusOK, status, "request %d body: %s", i, body)
		assert.NotEmpty(t, headers.Get(sessionHeader), "the generated session id is still returned")
	}
	assert.Equal(t, 5, serving.Hits(), "every call reaches the member that serves")
	assert.Contains(t, string(serving.LastBody()), `"model":"`+secondPoolModel+`"`, "the serving member gets its own model")
}

func TestLBGroups_ResponsesCallInANamedSessionKeepsItsRoute(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	failing := newFlakyUpstream(t, "failing-served", upstreamServerError)
	serving := newResponsesUpstream(t, uniqueName("grp-resp"))
	apiKey, path := setupResponsesGroup(t, failing.fakeUpstream, serving)

	status, _, body := proxyRequest(t, http.MethodPost, apiKey, path,
		map[string]string{"X-Session-Id": uniqueName("session") + "-0123456789"},
		[]byte(`{"model":"`+firstPoolModel+`","input":"hi","store":false}`))
	assert.NotEqual(t, http.StatusOK, status, "body: %s", body)
	assert.Zero(t, serving.Hits(), "a conversation the client named stays on the registry of the model it named")
}
