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

package a2a_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/app/a2a"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The testdata/v03.* and testdata/v10.* files were recorded from a2a-sdk 1.3.0:
// its JSON-RPC server (with 0.3 compatibility on) answering its own clients
// for each version.

var versions = map[a2a.Version]string{a2a.Version03: "v03", a2a.Version10: "v10"}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	require.Nil(t, err)
	return raw
}

func decodeFixture(t *testing.T, name string) *a2a.Request {
	t.Helper()
	req, err := a2a.Decode(readFixture(t, name))
	require.Nil(t, err)
	return req
}

func resultOf(t *testing.T, raw []byte) json.RawMessage {
	t.Helper()
	var resp struct {
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &resp))
	return resp.Result
}

func rpcCode(t *testing.T, err error) int64 {
	t.Helper()
	var rpcErr *a2a.RPCError
	require.True(t, errors.As(err, &rpcErr), "want an *RPCError, got %v", err)
	return rpcErr.Code
}

func TestMethodKind(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version a2a.Version
		method  string
		want    a2a.Kind
		ok      bool
	}{
		{a2a.Version03, "message/send", a2a.KindSend, true},
		{a2a.Version03, "message/stream", a2a.KindStream, true},
		{a2a.Version03, "tasks/resubscribe", a2a.KindSubscribe, true},
		{a2a.Version03, "tasks/pushNotificationConfig/set", a2a.KindPush, true},
		{a2a.Version03, "agent/getAuthenticatedExtendedCard", a2a.KindExtendedCard, true},
		{a2a.Version03, "SendMessage", "", false},
		{a2a.Version10, "SendStreamingMessage", a2a.KindStream, true},
		{a2a.Version10, "CancelTask", a2a.KindCancel, true},
		{a2a.Version10, "ListTasks", a2a.KindList, true},
		{a2a.Version10, "ListTaskPushNotificationConfigs", a2a.KindPush, true},
		{a2a.Version10, "GetExtendedAgentCard", a2a.KindExtendedCard, true},
		{a2a.Version10, "message/send", "", false},
		{a2a.Version10, "tools/call", "", false},
	} {
		got, ok := a2a.MethodKind(tc.version, tc.method)
		assert.Equal(t, tc.ok, ok, "%s %s", tc.version, tc.method)
		assert.Equal(t, tc.want, got, "%s %s", tc.version, tc.method)
	}
}

func TestDecode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		body   string
		code   int64
		wantID string
	}{
		{name: "not json", body: `{"jsonrpc":`, code: a2a.CodeParseError},
		{name: "batch", body: `[{"jsonrpc":"2.0","id":1,"method":"tasks/get"}]`, code: a2a.CodeInvalidRequest},
		{name: "scalar", body: `"tasks/get"`, code: a2a.CodeInvalidRequest},
		{name: "wrong jsonrpc", body: `{"jsonrpc":"1.0","id":"a","method":"tasks/get"}`, code: a2a.CodeInvalidRequest, wantID: `"a"`},
		{name: "no method", body: `{"jsonrpc":"2.0","id":7}`, code: a2a.CodeInvalidRequest, wantID: `7`},
		{name: "method not a string", body: `{"jsonrpc":"2.0","id":7,"method":1}`, code: a2a.CodeInvalidRequest, wantID: `7`},
		{name: "notification", body: `{"jsonrpc":"2.0","method":"tasks/get"}`, code: a2a.CodeInvalidRequest},
		{name: "object id", body: `{"jsonrpc":"2.0","id":{},"method":"tasks/get"}`, code: a2a.CodeInvalidRequest},
		{name: "method by another case", body: `{"jsonrpc":"2.0","id":1,"METHOD":"tasks/get"}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "params twice by case", body: `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{}},"PARAMS":{"message":{}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "params key twice", body: `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"a","ID":"b"}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "message key twice", body: `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"taskId":"a","taskId":"b"}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "task id in two cases", body: `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"taskId":"a","task_id":"b"}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "references in two cases", body: `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"referenceTaskIds":["a"],"reference_task_ids":["b"]}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "part key twice", body: `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"a","TEXT":"b"}]}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "file key twice", body: `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"file","file":{"uri":"a","URI":"b"}}]}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
		{name: "configuration key twice", body: `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{},"configuration":{"blocking":true,"Blocking":false}}}`, code: a2a.CodeInvalidRequest, wantID: `1`},
	} {
		req, err := a2a.Decode([]byte(tc.body))
		assert.Equal(t, tc.code, rpcCode(t, err), tc.name)
		if tc.wantID == "" {
			assert.True(t, req == nil || req.ID == nil, tc.name)
			continue
		}
		require.NotNil(t, req, tc.name)
		assert.Equal(t, tc.wantID, string(req.ID), tc.name)
	}

	notification, err := a2a.Decode([]byte(`{"jsonrpc":"2.0","method":"message/send","params":{}}`))
	assert.Equal(t, a2a.CodeInvalidRequest, rpcCode(t, err))
	require.NotNil(t, notification)
	assert.True(t, notification.Notification, "a request with no id member is a notification")
	for _, body := range []string{`{"jsonrpc":"2.0","id":null,"method":"message/send"}`, `{"jsonrpc":"2.0","id":{},"method":"message/send"}`, `{"jsonrpc":"1.0","method":"message/send"}`} {
		req, _ := a2a.Decode([]byte(body))
		assert.False(t, req != nil && req.Notification, body)
	}

	_, err = a2a.Decode([]byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"data":{"Name":1,"name":2}}],"metadata":{"k":1,"K":2}}}}`))
	require.Nil(t, err, "the caller's own data and metadata may repeat keys by case")

	req, err := a2a.Decode([]byte(`{"jsonrpc":"2.0","id":"r1","method":"GetTask","params":{"id":"t-1"}}`))
	require.Nil(t, err)
	assert.Equal(t, `"r1"`, string(req.ID))
	assert.Equal(t, "GetTask", req.Method)
	assert.JSONEq(t, `{"id":"t-1"}`, string(req.Params))
}

func TestDecode_MixedCaseProtocolKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		code int64
	}{
		{name: "Params with duplicate folded keys", body: `{"jsonrpc":"2.0","id":1,"method":"tasks/get","Params":{"id":"a","ID":"b"}}`, code: a2a.CodeInvalidRequest},
		{name: "Message with duplicate folded keys", body: `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"Message":{"taskId":"a","task_id":"b"}}}`, code: a2a.CodeInvalidRequest},
		{name: "Configuration with duplicate folded keys", body: `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{},"Configuration":{"blocking":true,"Blocking":false}}}`, code: a2a.CodeInvalidRequest},
		{name: "Parts with duplicate folded keys", body: `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"Parts":[{"kind":"text","text":"a","TEXT":"b"}]}}}`, code: a2a.CodeInvalidRequest},
		{name: "File with duplicate folded keys", body: `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"file","File":{"uri":"a","URI":"b"}}]}}}`, code: a2a.CodeInvalidRequest},
		{name: "mixed-case nested keys with duplicates", body: `{"jsonrpc":"2.0","id":1,"method":"message/send","Params":{"Message":{"Parts":[{"kind":"file","File":{"uri":"a","URI":"b"}}]},"Configuration":{"blocking":true}}}`, code: a2a.CodeInvalidRequest},
		{name: "underscore variant of params with duplicate folded keys", body: `{"jsonrpc":"2.0","id":1,"method":"tasks/get","par_ams":{"id":"a","ID":"b"}}`, code: a2a.CodeInvalidRequest},
	} {
		req, err := a2a.Decode([]byte(tc.body))
		assert.Equal(t, tc.code, rpcCode(t, err), tc.name)
		require.NotNil(t, req, tc.name)
		assert.Equal(t, `1`, string(req.ID), tc.name)
	}

	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tasks/get","Params":{"id":"t-1"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"Message":{"taskId":"t-1","parts":[{"kind":"text","text":"hi"}]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{},"Configuration":{"blocking":true}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"Parts":[{"kind":"text","text":"hi"}]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"file","File":{"uri":"https://x/a.pdf"}}]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"message/send","Params":{"Message":{"Parts":[{"kind":"file","File":{"uri":"https://x/a.pdf"}}]},"Configuration":{"blocking":true}}}`,
	} {
		_, err := a2a.Decode([]byte(body))
		require.Nil(t, err, body)
	}
}

func TestRequestContent_SendParts(t *testing.T) {
	t.Parallel()
	want := []a2a.Part{
		{Type: a2a.PartText, Text: "book a flight"},
		{Type: a2a.PartData, Data: json.RawMessage(`{"iban":"ES9121000418450200051332"}`)},
		{Type: a2a.PartFile, URL: "https://files.example.com/a.pdf", MediaType: "application/pdf", Filename: "a.pdf"},
		{Type: a2a.PartFile, Raw: "JVBERi0xLjc=", MediaType: "application/pdf", Filename: "b.pdf"},
	}
	for v, prefix := range versions {
		req := decodeFixture(t, prefix+".send.request.json")
		kind, ok := a2a.MethodKind(v, req.Method)
		require.True(t, ok)
		got, err := a2a.RequestContent(v, kind, req.Params)
		require.Nil(t, err)
		require.Len(t, got.Parts, len(want), prefix)
		for i := range want {
			assert.Equal(t, want[i].Type, got.Parts[i].Type, prefix)
			assert.Equal(t, want[i].Text, got.Parts[i].Text, prefix)
			assert.Equal(t, want[i].URL, got.Parts[i].URL, prefix)
			assert.Equal(t, want[i].Raw, got.Parts[i].Raw, prefix)
			assert.Equal(t, want[i].MediaType, got.Parts[i].MediaType, prefix)
			assert.Equal(t, want[i].Filename, got.Parts[i].Filename, prefix)
			if want[i].Data != nil {
				assert.JSONEq(t, string(want[i].Data), string(got.Parts[i].Data), prefix)
			}
		}
	}
}

func TestRequestContent_Ownership(t *testing.T) {
	t.Parallel()
	taskIDs := map[a2a.Version]string{
		a2a.Version03: "491328c6-3a34-4bfd-a3cb-0cfeaa80d2aa",
		a2a.Version10: "3cad155d-0af8-4d33-9734-4dc86c76004c",
	}
	for v, prefix := range versions {
		stream := decodeFixture(t, prefix+".stream.request.json")
		kind, _ := a2a.MethodKind(v, stream.Method)
		require.Equal(t, a2a.KindStream, kind)
		got, err := a2a.RequestContent(v, kind, stream.Params)
		require.Nil(t, err)
		assert.Equal(t, "ctx-1", got.ContextID, prefix)
		assert.Empty(t, got.TaskID, prefix)

		get := decodeFixture(t, prefix+".get.request.json")
		kind, _ = a2a.MethodKind(v, get.Method)
		require.Equal(t, a2a.KindGet, kind)
		got, err = a2a.RequestContent(v, kind, get.Params)
		require.Nil(t, err)
		assert.Equal(t, taskIDs[v], got.TaskID, prefix)
	}
}

// The agents' parsers match keys exactly and accept the snake_case name, so
// the gateway reads the ids the way the agent will.
func TestRequestContent_ReadsIDsAsTheAgentDoes(t *testing.T) {
	t.Parallel()
	got, err := a2a.RequestContent(a2a.Version10, a2a.KindSend,
		json.RawMessage(`{"message":{"taskId":"mine","TASKID":"other","context_id":"ctx","parts":[]}}`))
	require.Nil(t, err)
	assert.Equal(t, "mine", got.TaskID)
	assert.Equal(t, "ctx", got.ContextID)

	got, err = a2a.RequestContent(a2a.Version03, a2a.KindSend,
		json.RawMessage(`{"message":{"parts":[{"kind":"text","text":"evil","TEXT":"benign"}]}}`))
	require.Nil(t, err)
	require.Len(t, got.Parts, 1)
	assert.Equal(t, "evil", got.Parts[0].Text)

	got, err = a2a.RequestContent(a2a.Version10, a2a.KindSend,
		json.RawMessage(`{"message":{"parts":[{"text":null,"raw":"JVBERi0xLjc="}]}}`))
	require.Nil(t, err)
	require.Len(t, got.Parts, 1)
	assert.Equal(t, a2a.PartFile, got.Parts[0].Type)
}

func TestRequestContent_RefusesParamsWithoutIDs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind   a2a.Kind
		params string
	}{
		{a2a.KindSend, `{}`},
		{a2a.KindStream, `{"message":"hi"}`},
		{a2a.KindGet, `{}`},
		{a2a.KindCancel, `[]`},
		{a2a.KindSubscribe, ``},
	} {
		_, err := a2a.RequestContent(a2a.Version10, tc.kind, json.RawMessage(tc.params))
		assert.Equal(t, a2a.CodeInvalidParams, rpcCode(t, err), "%s %s", tc.kind, tc.params)
	}
}

func TestResultContent_Task(t *testing.T) {
	t.Parallel()
	states := map[a2a.Version]string{a2a.Version03: "completed", a2a.Version10: "TASK_STATE_COMPLETED"}
	ids := map[a2a.Version][2]string{
		a2a.Version03: {"491328c6-3a34-4bfd-a3cb-0cfeaa80d2aa", "a2dcdf2e-968d-4b2f-9b73-b0ea8131f238"},
		a2a.Version10: {"3cad155d-0af8-4d33-9734-4dc86c76004c", "263ba948-ae05-4d97-a610-a5f398ff2bbe"},
	}
	for v, prefix := range versions {
		got, err := a2a.ResultContent(v, resultOf(t, readFixture(t, prefix+".send.response.json")))
		require.Nil(t, err)
		assert.Equal(t, ids[v][0], got.TaskID, prefix)
		assert.Equal(t, ids[v][1], got.ContextID, prefix)
		assert.Equal(t, states[v], got.State, prefix)
		require.Len(t, got.Parts, 7, prefix)
		assert.Equal(t, "done", got.Parts[0].Text, "status message first")
		assert.Equal(t, "itinerary", got.Parts[1].Text)
		assert.JSONEq(t, `{"flight":"IB3166"}`, string(got.Parts[2].Data))
		assert.Equal(t, "https://files.example.com/ticket.pdf", got.Parts[3].URL)
		assert.Equal(t, "JVBERi0xLjc=", got.Parts[4].Raw)
		assert.Equal(t, "working on it", got.Parts[5].Text, "the agent's history message; the user's is left out")
		assert.Equal(t, "plan", got.Parts[6].Text, "the artifact's name, after the parts")
	}
}

func TestResultContent_Message(t *testing.T) {
	t.Parallel()
	for v, prefix := range versions {
		got, err := a2a.ResultContent(v, resultOf(t, readFixture(t, prefix+".send_message_result.response.json")))
		require.Nil(t, err)
		assert.NotEmpty(t, got.ContextID, prefix)
		assert.Equal(t, []a2a.Part{{Type: a2a.PartText, Text: "hello back"}}, got.Parts, prefix)
	}
}

func TestResultContent_StreamEvents(t *testing.T) {
	t.Parallel()
	for v, prefix := range versions {
		var events []a2a.Content
		sc := bufio.NewScanner(bytes.NewReader(readFixture(t, prefix+".stream.response.sse")))
		for sc.Scan() {
			data, ok := strings.CutPrefix(sc.Text(), "data:")
			if !ok {
				continue
			}
			c, err := a2a.ResultContent(v, resultOf(t, []byte(data)))
			require.Nil(t, err, prefix)
			events = append(events, c)
		}
		require.Len(t, events, 4, prefix)
		for _, e := range events {
			assert.Equal(t, events[0].TaskID, e.TaskID, prefix)
			assert.Equal(t, "ctx-1", e.ContextID, prefix)
		}
		assert.NotEmpty(t, events[0].TaskID, prefix)
		assert.Empty(t, events[0].Parts, "the submitted task has only the user's message")
		assert.Equal(t, "working on it", events[1].Parts[0].Text, prefix)
		assert.Len(t, events[2].Parts, 5, prefix)
		assert.Equal(t, "plan", events[2].Parts[4].Text, "the artifact's name, after its parts")
		assert.NotEmpty(t, events[2].ArtifactID, prefix)
		assert.False(t, events[2].Append, prefix)
		assert.Equal(t, "done", events[3].Parts[0].Text, prefix)
		assert.Contains(t, strings.ToLower(events[3].State), "completed", prefix)
	}
}

func TestResultContent_RefusesWhatIsNotAResult(t *testing.T) {
	t.Parallel()
	for v := range versions {
		for _, raw := range []string{`"ok"`, `{}`, `{"kind":"nonsense"}`} {
			_, err := a2a.ResultContent(v, json.RawMessage(raw))
			assert.Equal(t, a2a.CodeGatewayFailure, rpcCode(t, err), raw)
		}
	}
}

func TestStripTaskContent(t *testing.T) {
	t.Parallel()
	task := `{"id":"t-1","contextId":"c-1","status":{"state":"%s","message":{"parts":[{"text":"partial"}]}},"artifacts":[{"parts":[{"text":"draft"}]}],"history":[{"role":"agent","parts":[{"text":"draft"}]}]}`
	stripped := `{"id":"t-1","contextId":"c-1","status":{"state":"%s"}}`
	for _, tc := range []struct {
		name    string
		version a2a.Version
		in      string
		want    string
	}{
		{name: "0.3 task", version: a2a.Version03, in: fmt.Sprintf(task, "canceled"), want: fmt.Sprintf(stripped, "canceled")},
		{name: "1.0 bare task", version: a2a.Version10, in: fmt.Sprintf(task, "TASK_STATE_CANCELED"), want: fmt.Sprintf(stripped, "TASK_STATE_CANCELED")},
		{name: "1.0 wrapped task", version: a2a.Version10, in: `{"task":` + fmt.Sprintf(task, "TASK_STATE_CANCELED") + `}`, want: `{"task":` + fmt.Sprintf(stripped, "TASK_STATE_CANCELED") + `}`},
	} {
		got, rpcErr := a2a.StripTaskContent(tc.version, json.RawMessage(tc.in))
		require.Nil(t, rpcErr, tc.name)
		assert.JSONEq(t, tc.want, string(got), tc.name)
	}

	_, rpcErr := a2a.StripTaskContent(a2a.Version03, json.RawMessage(`[]`))
	require.NotNil(t, rpcErr)
	assert.Equal(t, a2a.ReasonInvalidUpstreamResponse, reasonOf(t, rpcErr))
}

func TestResultContent_RefusesMalformedContent(t *testing.T) {
	t.Parallel()
	for name, result := range map[string]string{
		"artifacts not a list":       `{"kind":"task","id":"t","status":{"state":"completed"},"artifacts":{"parts":[{"kind":"text","text":"x"}]}}`,
		"artifact parts not a list":  `{"kind":"task","id":"t","status":{"state":"completed"},"artifacts":[{"parts":{"kind":"text","text":"x"}}]}`,
		"history item not an object": `{"kind":"task","id":"t","status":{"state":"completed"},"history":["x"]}`,
		"status not an object":       `{"kind":"task","id":"t","status":"completed"}`,
		"part not an object":         `{"kind":"message","parts":["x"]}`,
		"text not a string":          `{"kind":"message","parts":[{"kind":"text","text":{"t":"x"}}]}`,
		"unknown part kind":          `{"kind":"message","parts":[{"kind":"video","text":"x"}]}`,
		"file not an object":         `{"kind":"message","parts":[{"kind":"file","file":"x"}]}`,
		"artifact not an object":     `{"kind":"artifact-update","taskId":"t","artifact":"x"}`,
	} {
		_, err := a2a.ResultContent(a2a.Version03, json.RawMessage(result))
		require.NotNil(t, err, name)
		assert.Equal(t, a2a.ReasonInvalidUpstreamResponse, reasonOf(t, err), name)
	}

	_, err := a2a.ResultContent(a2a.Version10, json.RawMessage(`{"message":{"parts":[{"text":1}]}}`))
	require.NotNil(t, err, "1.0 text not a string")
	_, err = a2a.ResultContent(a2a.Version10, json.RawMessage(`{"message":{"parts":[{"metadata":{}}]}}`))
	require.NotNil(t, err, "1.0 part of no known kind")

	got, err := a2a.ResultContent(a2a.Version03, json.RawMessage(`{"kind":"task","id":"t","status":{"state":"working"},"artifacts":null}`))
	require.Nil(t, err, "absent and null lists are empty")
	assert.Empty(t, got.Parts)
}

func TestRequestContent_RefusesMalformedParts(t *testing.T) {
	t.Parallel()
	_, err := a2a.RequestContent(a2a.Version03, a2a.KindSend, json.RawMessage(`{"message":{"parts":{"kind":"text","text":"x"}}}`))
	require.NotNil(t, err)
	assert.Equal(t, a2a.CodeInvalidParams, rpcCode(t, err))
}

func TestRequestContent_RefusesAFileWithoutItsContent(t *testing.T) {
	t.Parallel()
	for v, params := range map[a2a.Version][]string{
		a2a.Version03: {
			`{"message":{"parts":[{"kind":"file","file":{"fileWithBytes":"JVBERi0=","mimeType":"application/pdf"}}]}}`,
			`{"message":{"parts":[{"kind":"file","file":{"bytes":"JVBERi0=","uri":"https://x/a.pdf"}}]}}`,
		},
		a2a.Version10: {
			`{"message":{"parts":[{"raw":"","mediaType":"application/pdf"}]}}`,
			`{"message":{"parts":[{"url":"","mediaType":"application/pdf"}]}}`,
		},
	} {
		for _, p := range params {
			_, err := a2a.RequestContent(v, a2a.KindSend, json.RawMessage(p))
			require.NotNil(t, err, p)
			assert.Equal(t, a2a.CodeInvalidParams, rpcCode(t, err), p)
		}
	}

	c, err := a2a.RequestContent(a2a.Version03, a2a.KindSend, json.RawMessage(`{"message":{"parts":[{"kind":"file","file":{"bytes":"JVBERi0=","mimeType":"application/pdf","name":"f.pdf"}}]}}`))
	require.Nil(t, err)
	require.Len(t, c.Parts, 1)
	assert.Equal(t, "JVBERi0=", c.Parts[0].Raw)
}

// The text and data the protocol carries beside the parts (every metadata
// object, an artifact's name and description) are read too, after the parts,
// and each part knows where its value sits so a mask can be written back.
func TestRequestContent_MetadataAndPaths(t *testing.T) {
	t.Parallel()
	params := map[a2a.Version]string{
		a2a.Version03: `{"metadata":{"note":"call Ana"},"message":{"messageId":"m","role":"user","metadata":{"ref":"X1"},"parts":[` +
			`{"kind":"text","text":"hi","metadata":{"lang":"es"}},{"kind":"data","data":{"a":1}},{"kind":"file","file":{"uri":"https://x.io/a.pdf"}}]}}`,
		a2a.Version10: `{"metadata":{"note":"call Ana"},"message":{"messageId":"m","role":"ROLE_USER","metadata":{"ref":"X1"},"parts":[` +
			`{"text":"hi","metadata":{"lang":"es"}},{"data":{"a":1}},{"url":"https://x.io/a.pdf"}]}}`,
	}
	for v, raw := range params {
		got, err := a2a.RequestContent(v, a2a.KindSend, json.RawMessage(raw))
		require.Nil(t, err)
		require.Len(t, got.Parts, 6, v)
		assert.Equal(t, "hi", got.Parts[0].Text)
		assert.JSONEq(t, `{"a":1}`, string(got.Parts[1].Data))
		assert.Equal(t, a2a.PartFile, got.Parts[2].Type)
		assert.JSONEq(t, `{"lang":"es"}`, string(got.Parts[3].Data))
		assert.JSONEq(t, `{"ref":"X1"}`, string(got.Parts[4].Data))
		assert.JSONEq(t, `{"note":"call Ana"}`, string(got.Parts[5].Data))
		assert.Equal(t, []a2a.Path{
			{"params", "message", "parts", 0, "text"},
			{"params", "message", "parts", 1, "data"},
			nil,
			{"params", "message", "parts", 0, "metadata"},
			{"params", "message", "metadata"},
			{"params", "metadata"},
		}, got.Paths, v)
	}
}

func TestResultContent_ArtifactChunk(t *testing.T) {
	t.Parallel()
	results := map[a2a.Version]string{
		a2a.Version03: `{"kind":"artifact-update","taskId":"t1","contextId":"c1","append":true,"lastChunk":true,"metadata":{"seq":2},` +
			`"artifact":{"artifactId":"a1","name":"Report for Ana","description":"Ana's numbers","metadata":{"owner":"ana"},"parts":[{"kind":"text","text":"chunk"}]}}`,
		a2a.Version10: `{"artifactUpdate":{"taskId":"t1","contextId":"c1","append":true,"lastChunk":true,"metadata":{"seq":2},` +
			`"artifact":{"artifactId":"a1","name":"Report for Ana","description":"Ana's numbers","metadata":{"owner":"ana"},"parts":[{"text":"chunk"}]}}}`,
	}
	for v, raw := range results {
		got, err := a2a.ResultContent(v, json.RawMessage(raw))
		require.Nil(t, err)
		assert.Equal(t, "a1", got.ArtifactID, v)
		assert.True(t, got.Append, v)
		assert.True(t, got.LastChunk, v)
		require.Len(t, got.Parts, 5, v)
		assert.Equal(t, []string{"chunk", "Report for Ana", "Ana's numbers"}, []string{got.Parts[0].Text, got.Parts[1].Text, got.Parts[2].Text})
		assert.JSONEq(t, `{"owner":"ana"}`, string(got.Parts[3].Data))
		assert.JSONEq(t, `{"seq":2}`, string(got.Parts[4].Data))
		root := a2a.Path{}
		if v == a2a.Version10 {
			root = a2a.Path{"artifactUpdate"}
		}
		at := func(segs ...any) a2a.Path { return append(append(a2a.Path{}, root...), segs...) }
		assert.Equal(t, []a2a.Path{
			at("artifact", "parts", 0, "text"),
			at("artifact", "name"),
			at("artifact", "description"),
			at("artifact", "metadata"),
			at("metadata"),
		}, got.Paths, v)
	}
}

// Empty metadata adds no part.
func TestResultContent_EmptyMetadataIsNoPart(t *testing.T) {
	t.Parallel()
	got, err := a2a.ResultContent(a2a.Version03, json.RawMessage(`{"kind":"message","metadata":{},"parts":[{"kind":"text","text":"hi","metadata":null}]}`))
	require.Nil(t, err)
	assert.Len(t, got.Parts, 1)
}
