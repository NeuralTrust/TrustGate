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

package errcode

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestInject(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "flat body gets a top-level code",
			body: `{"status":"block","message":"m","type":"trustguard_blocked"}`,
			want: `{"status":"block","message":"m","type":"trustguard_blocked","code":"trustgate_policy_blocked"}`,
		},
		{
			name: "error object is left as it is; code goes at the top level",
			body: `{"error":{"type":"content_flagged","message":"m"}}`,
			want: `{"error":{"type":"content_flagged","message":"m"},"code":"trustgate_policy_blocked"}`,
		},
		{
			name: "error string keeps its value; code goes at the top level",
			body: `{"error":"rate limit exceeded","reason":"burst"}`,
			want: `{"error":"rate limit exceeded","reason":"burst","code":"trustgate_policy_blocked"}`,
		},
		{
			name: "existing error.code is left as it is",
			body: `{"error":{"message":"m","type":"invalid_request_error","code":"model_not_allowed"}}`,
			want: `{"error":{"message":"m","type":"invalid_request_error","code":"model_not_allowed"},"code":"trustgate_policy_blocked"}`,
		},
		{
			name: "numeric error.code (Gemini) is left as it is",
			body: `{"error":{"code":403,"message":"m","status":"PERMISSION_DENIED"}}`,
			want: `{"error":{"code":403,"message":"m","status":"PERMISSION_DENIED"},"code":"trustgate_policy_blocked"}`,
		},
		{
			name: "existing top-level code is left as it is",
			body: `{"code":"budget_exceeded","error":{"type":"t"}}`,
			want: `{"code":"budget_exceeded","error":{"type":"t"}}`,
		},
		{
			name: "existing escaped top-level code is left as it is",
			body: `{"co\u0064e":"budget_exceeded","error":{"type":"t"}}`,
			want: `{"co\u0064e":"budget_exceeded","error":{"type":"t"}}`,
		},
		{
			name: "empty error object",
			body: `{"error":{}}`,
			want: `{"error":{},"code":"trustgate_policy_blocked"}`,
		},
		{
			name: "empty top-level object",
			body: `{}`,
			want: `{"code":"trustgate_policy_blocked"}`,
		},
		{
			name: "whitespace and nested braces in strings are kept",
			body: "{ \"error\" : { \"message\" : \"a } b\" } , \"x\" : \"{\" }\n",
			want: "{ \"error\" : { \"message\" : \"a } b\" } , \"x\" : \"{\" ,\"code\":\"trustgate_policy_blocked\"}\n",
		},
		{name: "not JSON", body: `upstream request timeout`, want: `upstream request timeout`},
		{name: "JSON array", body: `[1,2]`, want: `[1,2]`},
		{name: "empty", body: ``, want: ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := string(Inject([]byte(tt.body), PolicyBlocked))
			if got != tt.want {
				t.Fatalf("Inject()\n got: %s\nwant: %s", got, tt.want)
			}
			if json.Valid([]byte(tt.body)) && !json.Valid([]byte(got)) {
				t.Fatalf("Inject() produced invalid JSON: %s", got)
			}
		})
	}
}

func TestInjectEmptyCode(t *testing.T) {
	body := []byte(`{"error":"x"}`)
	if got := Inject(body, ""); string(got) != string(body) {
		t.Fatalf("Inject with empty code changed the body: %s", got)
	}
}

func TestInjectEscapesUnknownCode(t *testing.T) {
	body := []byte(`{"error":"x"}`)
	want := `{"error":"x","code":"custom\"code"}`
	if got := Inject(body, `custom"code`); string(got) != want {
		t.Fatalf("Inject()\n got: %s\nwant: %s", got, want)
	}
}

func TestInjectDoesNotMutateInput(t *testing.T) {
	body := []byte(`{"error":{"type":"t"}}`)
	orig := string(body)
	_ = Inject(body[:len(body):len(body)], PolicyBlocked)
	if string(body) != orig {
		t.Fatalf("Inject mutated its input: %s", body)
	}
}

func TestDictionaryIsClosedAndWellFormed(t *testing.T) {
	seen := map[Code]bool{}
	pattern := regexp.MustCompile(`^trustgate_[a-z0-9_]+$`)
	for _, e := range Dictionary() {
		if seen[e.Code] {
			t.Errorf("duplicate code %q", e.Code)
		}
		seen[e.Code] = true
		if !pattern.MatchString(string(e.Code)) {
			t.Errorf("code %q does not match %s", e.Code, pattern)
		}
		if e.Status < 400 || e.Status > 599 || http.StatusText(e.Status) == "" {
			t.Errorf("code %q has status %d", e.Code, e.Status)
		}
		if strings.TrimSpace(e.Description) == "" {
			t.Errorf("code %q has no description", e.Code)
		}
	}
}

// codeConstants are the values of every constant of type Code declared in the
// package's non-test files, wherever and however they are declared.
func codeConstants(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				if ident, ok := vs.Type.(*ast.Ident); !ok || ident.Name != "Code" {
					continue
				}
				for _, v := range vs.Values {
					lit, ok := v.(*ast.BasicLit)
					if !ok {
						t.Fatalf("Code constant with a non-literal value in %s", name)
					}
					s, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					values = append(values, s)
				}
			}
		}
	}
	return values
}

func TestEveryCodeConstantIsInTheDictionary(t *testing.T) {
	values := codeConstants(t)
	if len(values) == 0 {
		t.Fatal("found no Code constants")
	}
	for _, v := range values {
		if !Known(Code(v)) {
			t.Errorf("constant %q has no Dictionary entry", v)
		}
	}
	if len(values) != len(Dictionary()) {
		t.Errorf("%d constants, %d dictionary entries", len(values), len(Dictionary()))
	}
}

// FuzzInject checks, on any valid JSON object, that Inject keeps every member
// the body had and adds the code where it promises to.
func FuzzInject(f *testing.F) {
	for _, seed := range []string{
		`{}`, `{"error":{}}`, `{"error":"x"}`, `{"code":1}`, `{"error":{"code":null}}`,
		`{"a":"}","error":{"m":"{\"code\":1}"},"b":[1,{"c":2}]}`,
		` { "error" : { "x" : [ ] } , "error" : 3 } `, `{"code":"x"}`, `[1]`, `nope`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		out := Inject(body, PolicyBlocked)
		var in map[string]any
		if json.Unmarshal(body, &in) != nil || in == nil {
			if string(out) != string(body) {
				t.Fatalf("non-object body changed: %q -> %q", body, out)
			}
			return
		}
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("output is not JSON: %q -> %q: %v", body, out, err)
		}
		want := string(PolicyBlocked)
		if c, had := in["code"]; had {
			if !equalJSON(got["code"], c) {
				t.Fatalf("existing code changed: %q -> %q", body, out)
			}
		} else if got["code"] != want {
			t.Fatalf("top-level code missing: %q -> %q", body, out)
		}
		// Everything but the top-level code is untouched, nested error objects
		// included.
		delete(got, "code")
		delete(in, "code")
		if !equalJSON(got, in) {
			t.Fatalf("other members changed: %q -> %q", body, out)
		}
	})
}

func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func BenchmarkInject(b *testing.B) {
	bodies := map[string][]byte{
		"flat block": []byte(`{"status":"block","message":"Request blocked by security policy: prompt_injection (Prompt injection).","type":"trustguard_blocked","direction":"input","reason":"prompt_injection","detector_name":"Prompt injection","trace_id":"tg-trace-1","request_id":"tg-req-1"}`),
		"openai 429": []byte(`{"error":{"message":"TrustGate blocked this request: gateway burst rate limit exceeded. Retry in 42s.","type":"rate_limit_error","code":"rate_limit_exceeded"}}`),
		"anthropic":  []byte(`{"type":"error","error":{"type":"rate_limit_error","message":"TrustGate blocked this request: gateway burst rate limit exceeded. Retry in 42s."}}`),
		"string 429": []byte(`{"error":"rate limit exceeded","message":"m","reason":"consumer","limit":1,"retry_after_seconds":60}`),
	}
	for name, body := range bodies {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = Inject(body, RateLimited)
			}
		})
	}
}

func TestEveryCodeIsDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/error-codes.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range Dictionary() {
		if !strings.Contains(string(doc), "`"+string(e.Code)+"`") {
			t.Errorf("code %q is missing from docs/error-codes.md", e.Code)
		}
	}
}

func TestForStatus(t *testing.T) {
	tests := map[int]Code{
		200: "",
		400: InvalidRequest,
		403: PolicyBlocked,
		418: InvalidRequest,
		429: RateLimited,
		500: InternalError,
		502: BackendError,
		503: ServiceUnavailable,
		504: UpstreamTimeout,
	}
	for status, want := range tests {
		if got := ForStatus(status); got != want {
			t.Errorf("ForStatus(%d) = %q, want %q", status, got, want)
		}
		if want != "" && !Known(want) {
			t.Errorf("ForStatus(%d) = %q is not in the dictionary", status, want)
		}
	}
}
