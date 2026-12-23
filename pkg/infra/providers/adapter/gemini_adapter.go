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

package adapter

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// GeminiAdapter converts between Google Gemini generateContent format and the
// canonical internal model.
type GeminiAdapter struct {
	vertex bool
}

// NewVertexAdapter returns a GeminiAdapter for Vertex AI, which encodes
// requests without the functionCall and functionResponse ids and the
// thoughtSignature bypass sent to the Gemini API.
func NewVertexAdapter() *GeminiAdapter {
	return &GeminiAdapter{vertex: true}
}

type geminiRequest struct {
	Model             string            `json:"model,omitempty"`
	Contents          []geminiContent   `json:"contents"`
	SystemInstruction *geminiContent    `json:"systemInstruction,omitempty"`
	GenerationConfig  *geminiGenConfig  `json:"generationConfig,omitempty"`
	Tools             []geminiToolGroup `json:"tools,omitempty"`

	carried map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON also reads the snake_case spelling of each field, which the
// API accepts too; the camelCase one wins when a body has both, which
// HasAmbiguousKeys refuses.
func (r *geminiRequest) UnmarshalJSON(b []byte) error {
	type plain geminiRequest
	var in struct {
		plain
		SystemInstruction   *geminiContent   `json:"system_instruction"`
		GenerationConfig    *geminiGenConfig `json:"generation_config"`
		SafetySettings      json.RawMessage  `json:"safetySettings"`
		SafetySettingsSnake json.RawMessage  `json:"safety_settings"`
		CachedContent       json.RawMessage  `json:"cachedContent"`
		CachedContentSnake  json.RawMessage  `json:"cached_content"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*r = geminiRequest(in.plain)
	r.SystemInstruction = cmp.Or(r.SystemInstruction, in.SystemInstruction)
	r.GenerationConfig = cmp.Or(r.GenerationConfig, in.GenerationConfig)
	r.carried = carryRaw(nil, "safetySettings", in.SafetySettings, in.SafetySettingsSnake)
	r.carried = carryRaw(r.carried, "cachedContent", in.CachedContent, in.CachedContentSnake)
	return nil
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string              `json:"text,omitempty"`
	Thought          bool                `json:"thought,omitempty"` // true if this part is reasoning/thinking
	InlineData       *geminiBlob         `json:"inlineData,omitempty"`
	FileData         *geminiFileData     `json:"fileData,omitempty"`
	FunctionCall     *geminiFunctionCall `json:"functionCall,omitempty"`
	FunctionResponse *geminiFuncResponse `json:"functionResponse,omitempty"`
	ThoughtSignature string              `json:"thoughtSignature,omitempty"`
}

// UnmarshalJSON also reads the snake_case function_call, function_response,
// inline_data and file_data spellings.
func (p *geminiPart) UnmarshalJSON(b []byte) error {
	type plain geminiPart
	var in struct {
		plain
		FunctionCall     *geminiFunctionCall `json:"function_call"`
		FunctionResponse *geminiFuncResponse `json:"function_response"`
		ThoughtSignature string              `json:"thought_signature"`
		InlineData       *geminiBlob         `json:"inline_data"`
		FileData         *geminiFileData     `json:"file_data"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*p = geminiPart(in.plain)
	p.FunctionCall = cmp.Or(p.FunctionCall, in.FunctionCall)
	p.FunctionResponse = cmp.Or(p.FunctionResponse, in.FunctionResponse)
	p.ThoughtSignature = cmp.Or(p.ThoughtSignature, in.ThoughtSignature)
	p.InlineData = cmp.Or(p.InlineData, in.InlineData)
	p.FileData = cmp.Or(p.FileData, in.FileData)
	return nil
}

// geminiBlob is inlineData: media given as base64 bytes directly in the
// request/response body.
type geminiBlob struct {
	MimeType string `json:"mimeType,omitempty"`
	Data     string `json:"data,omitempty"`
}

// UnmarshalJSON also reads the snake_case mime_type spelling; real SDK
// output pairs a camelCase "inlineData" key with a snake_case "mime_type"
// inside it (see testdata/sdk_requests/google/gemini.function_calling_history.json).
func (b *geminiBlob) UnmarshalJSON(raw []byte) error {
	type plain geminiBlob
	var in struct {
		plain
		MimeType string `json:"mime_type"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	*b = geminiBlob(in.plain)
	b.MimeType = cmp.Or(b.MimeType, in.MimeType)
	return nil
}

// geminiFileData is fileData: a reference to media Gemini/Vertex resolves
// itself, either a Cloud Storage object (gs://...) or a Gemini Files API URI.
type geminiFileData struct {
	MimeType string `json:"mimeType,omitempty"`
	FileURI  string `json:"fileUri,omitempty"`
}

// UnmarshalJSON also reads the snake_case mime_type and file_uri spellings
// (see testdata/sdk_requests/google/gemini.code_execution_history.json).
func (f *geminiFileData) UnmarshalJSON(raw []byte) error {
	type plain geminiFileData
	var in struct {
		plain
		MimeType string `json:"mime_type"`
		FileURI  string `json:"file_uri"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	*f = geminiFileData(in.plain)
	f.MimeType = cmp.Or(f.MimeType, in.MimeType)
	f.FileURI = cmp.Or(f.FileURI, in.FileURI)
	return nil
}

// geminiImageMediaType reports whether mimeType names an image. A non-image
// inlineData/fileData part (PDF, audio, video) is a CanonicalDocument instead.
func geminiImageMediaType(mimeType string) bool {
	return strings.HasPrefix(mimeType, "image/")
}

// geminiImageFromPart reads an inlineData or fileData part as a
// CanonicalImage when its mimeType names an image.
func geminiImageFromPart(p geminiPart) (CanonicalImage, bool) {
	if b := p.InlineData; b != nil && geminiImageMediaType(b.MimeType) && b.Data != "" {
		return CanonicalImage{MediaType: normalizeImageMediaType(b.MimeType), Data: b.Data}, true
	}
	if f := p.FileData; f != nil && geminiImageMediaType(f.MimeType) && f.FileURI != "" {
		return CanonicalImage{MediaType: normalizeImageMediaType(f.MimeType), URL: f.FileURI}, true
	}
	return CanonicalImage{}, false
}

// geminiImagePart encodes a canonical image back as inlineData (base64) or
// as fileData naming its URL: a Cloud Storage object, a Files API URI or an
// http(s) URL, which Gemini and Vertex fetch themselves.
func geminiImagePart(img CanonicalImage) (geminiPart, bool) {
	if img.Data != "" {
		return geminiPart{InlineData: &geminiBlob{MimeType: img.MediaType, Data: img.Data}}, true
	}
	if img.URL != "" {
		return geminiPart{FileData: &geminiFileData{MimeType: cmp.Or(img.MediaType, imageMediaTypeFromURL(img.URL)), FileURI: img.URL}}, true
	}
	return geminiPart{}, false
}

type geminiFunctionCall struct {
	ID   string                 `json:"id,omitempty"`
	Name string                 `json:"name"`
	Args map[string]interface{} `json:"args"`
}

// geminiCallArgs returns the functionCall args for arguments, never nil:
// google-genai reads a call with no args key as args None, where a tool that
// takes no arguments expects {}. The error reports arguments that are not
// empty and not a JSON object; the args are then empty.
func geminiCallArgs(arguments string) (map[string]interface{}, error) {
	args := map[string]interface{}{}
	if arguments == "" {
		return args, nil
	}
	err := json.Unmarshal([]byte(arguments), &args)
	if args == nil {
		args = map[string]interface{}{}
	}
	return args, err
}

type geminiFuncResponse struct {
	ID       string                 `json:"id,omitempty"`
	Name     string                 `json:"name"`
	Response map[string]interface{} `json:"response,omitempty"`
}

// failed reports whether the result carries error details: Gemini has no flag
// and defines the response's "error" key for them. Tools that always fill the
// key leave it empty on success.
func (r *geminiFuncResponse) failed() bool {
	details := r.Response["error"]
	switch v := details.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case map[string]any:
		return len(v) > 0
	case []any:
		return len(v) > 0
	}
	return details != nil && details != false && details != 0.0
}

// Gemini bypass for replayed functionCalls lacking canonical thoughtSignature support (ENG-1627).
const geminiSkipThoughtSignature = "skip_thought_signature_validator"

// geminiCallIDs gives Gemini calls without an id a synthetic one, unique
// among the ids it has seen; a suffixed id never names a declared tool, since
// geminiSyntheticCallName would then read it as that tool.
type geminiCallIDs struct {
	used  map[string]bool
	tools map[string]bool
}

func newGeminiCallIDs(tools []geminiToolGroup) *geminiCallIDs {
	u := &geminiCallIDs{used: map[string]bool{}}
	for _, tg := range tools {
		for _, d := range tg.declarations() {
			if u.tools == nil {
				u.tools = map[string]bool{}
			}
			u.tools[d.Name] = true
		}
	}
	return u
}

func (u *geminiCallIDs) assign(fc *geminiFunctionCall) string {
	if fc.ID != "" {
		u.used[fc.ID] = true
		return fc.ID
	}
	return u.synthetic(fc.Name)
}

func (u *geminiCallIDs) synthetic(name string) string {
	id := name
	for n := 2; u.used[id] || (id != name && u.tools[id]); n++ {
		id = name + "_" + strconv.Itoa(n)
	}
	u.used[id] = true
	return id
}

func geminiSyntheticCallID(id, name string) bool {
	if id == name {
		return true
	}
	suffix, ok := strings.CutPrefix(id, name+"_")
	if !ok {
		return false
	}
	n, err := strconv.Atoi(suffix)
	return err == nil && n >= 2 && strconv.Itoa(n) == suffix
}

// geminiClientCallID is the functionCall id a Gemini client gets for a call:
// its upstream id, which Gemini 3 clients echo on the functionResponse, but
// never one TrustGate made up for a Gemini call that had none.
func geminiClientCallID(id, name string) string {
	if geminiSyntheticCallID(id, name) {
		return ""
	}
	return id
}

func geminiSyntheticCallName(id string, tools []CanonicalTool) (string, bool) {
	cut := strings.LastIndexByte(id, '_')
	if cut <= 0 {
		return "", false
	}
	name := id[:cut]
	if !geminiSyntheticCallID(id, name) {
		return "", false
	}
	for _, t := range tools {
		if t.Name == id {
			return "", false
		}
	}
	for _, t := range tools {
		if t.Name == name {
			return name, true
		}
	}
	return "", false
}

// geminiPendingCalls holds the call ids of the latest model turn that have
// no functionResponse yet, oldest first per function name.
type geminiPendingCalls map[string][]string

// resolve returns the call id fr answers and marks that call answered. A
// response without an id answers the oldest open call of its name, or keeps
// the name as its id when there is none.
func (p geminiPendingCalls) resolve(fr *geminiFuncResponse) string {
	queue := p[fr.Name]
	if fr.ID != "" {
		for i, id := range queue {
			if id == fr.ID {
				p[fr.Name] = append(queue[:i:i], queue[i+1:]...)
				break
			}
		}
		return fr.ID
	}
	if len(queue) == 0 {
		return fr.Name
	}
	p[fr.Name] = queue[1:]
	return queue[0]
}

type geminiGenConfig struct {
	MaxOutputTokens  *geminiInt   `json:"maxOutputTokens,omitempty"`
	Temperature      *geminiFloat `json:"temperature,omitempty"`
	TopP             *geminiFloat `json:"topP,omitempty"`
	TopK             *geminiFloat `json:"topK,omitempty"`
	ResponseMimeType string       `json:"responseMimeType,omitempty"`

	carried map[string]json.RawMessage `json:"-"`
}

// MarshalJSON writes the carried keys after the modelled ones.
func (c geminiGenConfig) MarshalJSON() ([]byte, error) {
	type plain geminiGenConfig
	b, err := json.Marshal(plain(c))
	if err != nil {
		return nil, err
	}
	return appendRawFields(b, c.carried)
}

// UnmarshalJSON also reads the snake_case spelling of each field.
func (c *geminiGenConfig) UnmarshalJSON(b []byte) error {
	type plain geminiGenConfig
	var in struct {
		plain
		MaxOutputTokens  *geminiInt   `json:"max_output_tokens"`
		TopP             *geminiFloat `json:"top_p"`
		TopK             *geminiFloat `json:"top_k"`
		ResponseMimeType string       `json:"response_mime_type"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*c = geminiGenConfig(in.plain)
	c.MaxOutputTokens = cmp.Or(c.MaxOutputTokens, in.MaxOutputTokens)
	c.TopP = cmp.Or(c.TopP, in.TopP)
	c.TopK = cmp.Or(c.TopK, in.TopK)
	c.ResponseMimeType = cmp.Or(c.ResponseMimeType, in.ResponseMimeType)
	carried, err := carriedGenConfig(b, c.ResponseMimeType)
	if err != nil {
		return err
	}
	c.carried = carried
	return nil
}

type geminiToolGroup struct {
	FunctionDeclarations []geminiFuncDecl `json:"functionDeclarations,omitempty"`
	// FunctionDeclarationsSnake is the snake_case spelling the API also
	// accepts; it is decoded only.
	FunctionDeclarationsSnake []geminiFuncDecl `json:"function_declarations,omitempty"`
}

func (tg geminiToolGroup) declarations() []geminiFuncDecl {
	if len(tg.FunctionDeclarationsSnake) == 0 {
		return tg.FunctionDeclarations
	}
	return append(slices.Clip(tg.FunctionDeclarations), tg.FunctionDeclarationsSnake...)
}

type geminiFuncDecl struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Parameters  map[string]interface{} `json:"parameters,omitempty"`
}

type geminiResponse struct {
	ResponseID     string                `json:"responseId,omitempty"`
	ModelVersion   string                `json:"modelVersion,omitempty"`
	Candidates     []geminiCandidate     `json:"candidates"`
	UsageMetadata  *geminiUsage          `json:"usageMetadata,omitempty"`
	PromptFeedback *geminiPromptFeedback `json:"promptFeedback,omitempty"`
}

// geminiPromptFeedback carries blockReason when Gemini refused the prompt
// itself: it then sends no candidate, so no finishReason either.
type geminiPromptFeedback struct {
	BlockReason string `json:"blockReason,omitempty"`
}

type geminiCandidate struct {
	Content       geminiContent `json:"content"`
	FinishReason  string        `json:"finishReason,omitempty"`
	Index         int           `json:"index,omitempty"`
	FinishMessage string        `json:"finishMessage,omitempty"`
}

type geminiUsage struct {
	PromptTokenCount        int                 `json:"promptTokenCount"`
	CandidatesTokenCount    int                 `json:"candidatesTokenCount"`
	TotalTokenCount         int                 `json:"totalTokenCount"`
	CachedContentTokenCount int                 `json:"cachedContentTokenCount,omitempty"`
	ThoughtsTokenCount      int                 `json:"thoughtsTokenCount,omitempty"`
	ToolUsePromptTokenCount int                 `json:"toolUsePromptTokenCount,omitempty"`
	PromptTokensDetails     []geminiTokenDetail `json:"promptTokensDetails,omitempty"`
}

type geminiTokenDetail struct {
	Modality   string `json:"modality,omitempty"`
	TokenCount int    `json:"tokenCount,omitempty"`
}

func geminiUsageToCanonical(u geminiUsage) *CanonicalUsage {
	cu := newCanonicalUsage(
		u.PromptTokenCount+u.ToolUsePromptTokenCount,
		u.CandidatesTokenCount+u.ThoughtsTokenCount,
		u.TotalTokenCount,
	)
	if cu == nil {
		return nil
	}
	cu.CachedInputTokens = u.CachedContentTokenCount
	cu.ReasoningOutputTokens = u.ThoughtsTokenCount
	cu.ToolUseInputTokens = u.ToolUsePromptTokenCount
	return cu
}

func geminiUsageFromCanonical(u *CanonicalUsage) *geminiUsage {
	return &geminiUsage{
		PromptTokenCount:        u.InputTokens - u.ToolUseInputTokens,
		CandidatesTokenCount:    u.OutputTokens - u.ReasoningOutputTokens,
		TotalTokenCount:         u.TotalTokens,
		CachedContentTokenCount: u.CachedInputTokens,
		ThoughtsTokenCount:      u.ReasoningOutputTokens,
		ToolUsePromptTokenCount: u.ToolUseInputTokens,
	}
}

func (a *GeminiAdapter) DecodeRequest(body []byte) (*CanonicalRequest, error) {
	var req geminiRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}

	cr := &CanonicalRequest{
		Model:             req.Model,
		RequestExtensions: geminiRequestExtensions(&req),
	}

	if req.SystemInstruction != nil {
		for _, p := range req.SystemInstruction.Parts {
			if cr.System != "" {
				cr.System += "\n"
			}
			cr.System += p.Text
		}
	}

	pending := geminiPendingCalls{}
	ids := newGeminiCallIDs(req.Tools)
	for _, c := range req.Contents {
		role := c.Role
		switch role {
		case "model":
			role = "assistant"
			pending = geminiPendingCalls{}
		case "":
			role = "user"
		}
		var textParts []string
		var images []CanonicalImage
		var documents []CanonicalDocument
		documentsFirst := false
		var toolCalls []CanonicalToolCall
		var toolResults []CanonicalMessage
		for _, p := range c.Parts {
			// Thought text is reasoning and stays out of the translated request.
			// A functionResponse on that part is the tool result the client is
			// replaying; dropping it makes the upstream reject the turn because
			// the tool call has no response.
			if p.Thought && p.FunctionResponse == nil {
				continue
			}
			if p.Text != "" && !p.Thought {
				textParts = append(textParts, p.Text)
			}
			if img, ok := geminiImageFromPart(p); ok {
				images = append(images, img)
			} else if doc, ok := geminiDocumentFromPart(p); ok && role == "user" {
				documentsFirst = documentsFirst || (len(documents) == 0 && len(textParts) == 0)
				documents = append(documents, doc)
			}
			if p.FunctionCall != nil {
				args, _ := json.Marshal(p.FunctionCall.Args)
				id := ids.assign(p.FunctionCall)
				toolCalls = append(toolCalls, CanonicalToolCall{
					ID:        id,
					Name:      p.FunctionCall.Name,
					Arguments: string(args),
				})
				if c.Role == "model" {
					pending[p.FunctionCall.Name] = append(pending[p.FunctionCall.Name], id)
				}
			}
			if p.FunctionResponse != nil {
				resp, _ := json.Marshal(p.FunctionResponse.Response)
				toolResults = append(toolResults, CanonicalMessage{
					Role:       "tool",
					ToolCallID: pending.resolve(p.FunctionResponse),
					ToolError:  p.FunctionResponse.failed(),
					Content:    string(resp),
				})
			}
		}
		if role == "assistant" && len(toolCalls) > 0 {
			cr.Messages = append(cr.Messages, CanonicalMessage{
				Role:      "assistant",
				Content:   strings.Join(textParts, "\n"),
				ToolCalls: toolCalls,
				Images:    images,
			})
			cr.Messages = append(cr.Messages, toolResults...)
			continue
		}
		cr.Messages = append(cr.Messages, toolResults...)
		if len(textParts) > 0 || len(images) > 0 || len(documents) > 0 {
			// An image-only turn (no text part at all) must still produce a
			// message, or its inlineData/fileData parts vanish entirely (RUN-1678).
			cr.Messages = append(cr.Messages, CanonicalMessage{
				Role:           role,
				Content:        strings.Join(textParts, "\n"),
				Images:         images,
				Documents:      documents,
				DocumentsFirst: documentsFirst,
			})
		}
	}

	if gc := req.GenerationConfig; gc != nil {
		if gc.MaxOutputTokens != nil {
			cr.MaxTokens = int(*gc.MaxOutputTokens)
		}
		cr.Temperature = gc.Temperature.value()
		cr.TopP = gc.TopP.value()
		cr.TopK = geminiTopK(gc.TopK)
		if gc.ResponseMimeType == "application/json" {
			cr.ResponseFormat = &CanonicalRespFormat{Type: "json_object"}
		}
	}

	for _, tg := range req.Tools {
		for _, d := range tg.declarations() {
			cr.Tools = append(cr.Tools, CanonicalTool{
				Name:        d.Name,
				Description: d.Description,
				Schema:      geminiSchemaToJSONSchema(d.Parameters),
			})
		}
	}

	return cr, nil
}

var generatedToolUseID = regexp.MustCompile(`^toolu_[A-Z2-7]+_[0-9]+$`)

// geminiFunctionResponseName returns the function name Gemini pairs a result
// for callID with. A call missing from the request keeps its id as the name,
// unless the id is one AnthropicStreamEncoder generated and only one function
// is declared, which must then be the one called.
func geminiFunctionResponseName(callID string, toolNames map[string]string, tools []CanonicalTool) string {
	if name := toolNames[callID]; name != "" {
		return name
	}
	if len(tools) == 1 && generatedToolUseID.MatchString(callID) {
		return tools[0].Name
	}
	if name, ok := geminiSyntheticCallName(callID, tools); ok {
		return name
	}
	return callID
}

// geminiDocumentFromPart reads a non-image inlineData or fileData part as a
// CanonicalDocument.
func geminiDocumentFromPart(p geminiPart) (CanonicalDocument, bool) {
	if b := p.InlineData; b != nil && !geminiImageMediaType(b.MimeType) && b.Data != "" {
		return CanonicalDocument{MediaType: normalizeDocumentMediaType(b.MimeType, ""), Data: b.Data}, true
	}
	if f := p.FileData; f != nil && !geminiImageMediaType(f.MimeType) && f.FileURI != "" {
		return CanonicalDocument{MediaType: inferDocumentMediaType(f.MimeType, urlPath(f.FileURI)), URL: f.FileURI}, true
	}
	return CanonicalDocument{}, false
}

func geminiDocumentParts(documents []CanonicalDocument) ([]geminiPart, error) {
	parts := make([]geminiPart, 0, len(documents))
	for _, doc := range documents {
		switch {
		case doc.Data != "":
			parts = append(parts, geminiPart{InlineData: &geminiBlob{MimeType: doc.MediaType, Data: doc.Data}})
		case isHTTPImageURL(doc.URL) || strings.HasPrefix(doc.URL, "gs://"):
			parts = append(parts, geminiPart{FileData: &geminiFileData{MimeType: doc.MediaType, FileURI: doc.URL}})
		case doc.URL != "":
			return nil, &UnsupportedContentError{Reason: "document must be inline base64 data, an http(s) URL or a Cloud Storage URI"}
		default:
			return nil, &UnsupportedContentError{Reason: "file references are not supported by the target; send inline base64 file data"}
		}
	}
	return parts, nil
}

func (a *GeminiAdapter) EncodeRequest(req *CanonicalRequest) ([]byte, error) {
	out := geminiRequest{
		Model: req.Model,
	}

	if req.System != "" {
		out.SystemInstruction = &geminiContent{
			Parts: []geminiPart{{Text: req.System}},
		}
	}

	toolNames := map[string]string{}
	lastWasToolResult := false
	for _, m := range req.Messages {
		role := m.Role
		if role == "assistant" {
			role = "model"
		}
		if role == "tool" {
			role = "user"
		}
		var parts []geminiPart
		// Images go before the text part, the same order Anthropic and Bedrock
		// encode them in; the canonical model does not track their position
		// relative to the text more precisely than that (see bedrock_adapter.go).
		//
		// Unlike those two, Gemini also accepts inlineData/fileData in a model
		// turn: an image-generation model (e.g. Gemini 2.5 Flash Image) returns
		// inlineData in its response, and a client replaying that turn as
		// history sends it back the same way. A tool-result message (Role ==
		// "tool") never carries images, so this is user/assistant only.
		if m.Role == "user" || m.Role == "assistant" {
			for _, img := range m.Images {
				if part, ok := geminiImagePart(img); ok {
					parts = append(parts, part)
				}
			}
		}
		var text, docs []geminiPart
		if m.Content != "" && m.ToolCallID == "" {
			text = []geminiPart{{Text: m.Content}}
		}
		if m.Role == "user" {
			var err error
			if docs, err = geminiDocumentParts(m.Documents); err != nil {
				return nil, err
			}
		}
		parts = append(parts, inClientOrder(m.DocumentsFirst, docs, text)...)
		for i, tc := range m.ToolCalls {
			args, err := geminiCallArgs(strings.TrimSpace(tc.Arguments))
			if err != nil {
				return nil, fmt.Errorf("encode Gemini tool call %q arguments: %w", tc.Name, err)
			}
			part := geminiPart{
				FunctionCall: &geminiFunctionCall{
					Name: tc.Name,
					Args: args,
				},
			}
			if !a.vertex && !geminiSyntheticCallID(tc.ID, tc.Name) {
				part.FunctionCall.ID = tc.ID
			}
			if !a.vertex && i == 0 && role == "model" {
				part.ThoughtSignature = geminiSkipThoughtSignature
			}
			parts = append(parts, part)
			if tc.ID != "" {
				toolNames[tc.ID] = tc.Name
			}
		}
		if m.ToolCallID != "" {
			var resp map[string]interface{}
			if json.Unmarshal([]byte(m.Content), &resp) != nil {
				resp = map[string]interface{}{"result": m.Content}
			}
			fr := &geminiFuncResponse{
				Name:     geminiFunctionResponseName(m.ToolCallID, toolNames, req.Tools),
				Response: resp,
			}
			if _, ok := toolNames[m.ToolCallID]; ok && !a.vertex && !geminiSyntheticCallID(m.ToolCallID, fr.Name) {
				fr.ID = m.ToolCallID
			}
			parts = append(parts, geminiPart{FunctionResponse: fr})
		}
		isToolResult := m.Role == "tool" && m.ToolCallID != ""
		if len(parts) == 0 {
			lastWasToolResult = false
			continue
		}
		if isToolResult && lastWasToolResult {
			// Gemini requires one content with as many functionResponse parts as
			// the model turn had functionCall parts.
			last := &out.Contents[len(out.Contents)-1]
			last.Parts = append(last.Parts, parts...)
			continue
		}
		out.Contents = append(out.Contents, geminiContent{
			Role:  role,
			Parts: parts,
		})
		lastWasToolResult = isToolResult
	}

	var gc geminiGenConfig
	hasGC := false
	if req.MaxTokens > 0 {
		maxTokens := geminiInt(req.MaxTokens)
		gc.MaxOutputTokens = &maxTokens
		hasGC = true
	}
	if req.Temperature != nil {
		gc.Temperature = newGeminiFloat(req.Temperature)
		hasGC = true
	}
	if req.TopP != nil {
		gc.TopP = newGeminiFloat(req.TopP)
		hasGC = true
	}
	if req.TopK != nil {
		topK := float64(*req.TopK)
		gc.TopK = newGeminiFloat(&topK)
		hasGC = true
	}
	if req.ResponseFormat != nil && req.ResponseFormat.Type == "json_object" {
		gc.ResponseMimeType = "application/json"
		hasGC = true
	}
	gc.carried = geminiCarriedGenConfigFrom(req.RequestExtensions)
	if gc.ResponseMimeType != "" {
		delete(gc.carried, geminiResponseMimeType)
	}
	if hasGC || len(gc.carried) > 0 {
		out.GenerationConfig = &gc
	}

	if len(req.Tools) > 0 {
		var decls []geminiFuncDecl
		for _, t := range req.Tools {
			decl := geminiFuncDecl{Name: t.Name, Description: t.Description}
			// A declaration without parameters is a function that takes none;
			// it stays without them rather than gaining an OBJECT schema, so a
			// re-encoded Gemini body grafts back unchanged.
			if t.Schema != nil {
				decl.Parameters = sanitizeGeminiParameters(t.Schema)
			}
			decls = append(decls, decl)
		}
		out.Tools = []geminiToolGroup{{FunctionDeclarations: decls}}
	}

	body, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return appendRawFields(body, geminiCarriedFrom(req.RequestExtensions, geminiCarriedKeys))
}

func (a *GeminiAdapter) DecodeResponse(body []byte) (*CanonicalResponse, error) {
	var resp geminiResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}

	cr := &CanonicalResponse{
		ID:    resp.ResponseID,
		Model: resp.ModelVersion,
		Role:  "assistant",
	}

	if len(resp.Candidates) > 0 {
		cand := resp.Candidates[0]
		var thinkingParts []string
		ids := newGeminiCallIDs(nil)
		parts := cand.Content.Parts
		if parts == nil {
			parts = []geminiPart{}
		}
		for _, p := range parts {
			if p.Thought {
				if p.Text != "" {
					thinkingParts = append(thinkingParts, p.Text)
				}
				continue
			}
			if p.Text != "" {
				cr.Content += p.Text
			}
			if p.FunctionCall != nil {
				args, _ := json.Marshal(p.FunctionCall.Args)
				cr.ToolCalls = append(cr.ToolCalls, CanonicalToolCall{
					ID:        ids.assign(p.FunctionCall),
					Name:      p.FunctionCall.Name,
					Arguments: string(args),
				})
			}
		}
		if len(thinkingParts) > 0 {
			cr.Reasoning = &CanonicalReasoning{
				ThinkingText: strings.Join(thinkingParts, "\n\n"),
			}
			// A response of only thought blocks (Gemini 2.5 thinking mode) uses
			// them as content so the client gets a non-empty response.
			if cr.Content == "" && len(cr.ToolCalls) == 0 {
				cr.Content = strings.Join(thinkingParts, "\n\n")
			}
		}

		if len(cr.ToolCalls) > 0 {
			cr.FinishReason = "tool_calls"
		} else {
			switch cand.FinishReason {
			case "STOP":
				cr.FinishReason = "stop"
			case "MAX_TOKENS":
				cr.FinishReason = "length"
			default:
				cr.FinishReason = cand.FinishReason
			}
		}
	}

	if u := resp.UsageMetadata; u != nil {
		cr.Usage = geminiUsageToCanonical(*u)
	}

	return cr, nil
}

func (a *GeminiAdapter) EncodeResponse(resp *CanonicalResponse) ([]byte, error) {
	fr := cmp.Or(geminiFinishReason(resp.FinishReason), geminiFinishStop)

	var parts []geminiPart
	if resp.Reasoning != nil && resp.Reasoning.ThinkingText != "" {
		parts = append(parts, geminiPart{
			Text:    resp.Reasoning.ThinkingText,
			Thought: true,
		})
	}
	if resp.Content != "" {
		parts = append(parts, geminiPart{Text: resp.Content})
	}
	for _, tc := range resp.ToolCalls {
		args, _ := geminiCallArgs(tc.Arguments)
		parts = append(parts, geminiPart{
			FunctionCall: &geminiFunctionCall{
				ID:   geminiClientCallID(tc.ID, tc.Name),
				Name: tc.Name,
				Args: args,
			},
		})
	}

	out := geminiResponse{
		ResponseID:   resp.ID,
		ModelVersion: resp.Model,
		Candidates: []geminiCandidate{{
			Content:      geminiContent{Role: "model", Parts: parts},
			FinishReason: fr,
		}},
	}

	if resp.Usage != nil {
		out.UsageMetadata = geminiUsageFromCanonical(resp.Usage)
	}

	return json.Marshal(out)
}

func (a *GeminiAdapter) DecodeStreamChunk(chunk []byte) (*CanonicalStreamChunk, error) {
	fields, valid := streamJSONFields(chunk)
	if !valid || len(fields) == 0 {
		return invalidStreamEvent("Gemini"), nil
	}
	if e := decodeStreamError(fields["error"]); e != nil {
		return failedStreamEvent("Gemini", e.Cause), nil
	}
	if !validGeminiStreamFields(fields) {
		return invalidStreamEvent("Gemini"), nil
	}
	var resp geminiResponse
	if err := json.Unmarshal(chunk, &resp); err != nil {
		return invalidStreamEvent("Gemini"), nil
	}

	sc := &CanonicalStreamChunk{ID: resp.ResponseID, Model: resp.ModelVersion}

	if len(resp.Candidates) > 0 {
		cand := resp.Candidates[0]
		content := cand.Content

		if content.Role != "" {
			sc.Role = content.Role
			if sc.Role == "model" {
				sc.Role = "assistant"
			}
		}

		var text, reasoning string
		ids := newGeminiCallIDs(nil)
		for i, p := range content.Parts {
			if p.Thought {
				reasoning += p.Text
				continue
			}
			text += p.Text
			if p.FunctionCall != nil {
				argsBytes, _ := json.Marshal(p.FunctionCall.Args)
				sc.ToolCallDeltas = append(sc.ToolCallDeltas, StreamToolCallDelta{
					Index:          i,
					ID:             ids.assign(p.FunctionCall),
					Name:           p.FunctionCall.Name,
					ArgumentsDelta: string(argsBytes),
				})
			}
		}
		sc.Delta = text
		sc.ReasoningDelta = reasoning

		switch cand.FinishReason {
		case "STOP":
			sc.FinishReason = "stop"
		case "MAX_TOKENS":
			sc.FinishReason = "length"
		default:
			if cand.FinishReason != "" {
				sc.FinishReason = cand.FinishReason
			}
		}
	}

	if len(resp.Candidates) == 0 && resp.PromptFeedback != nil {
		sc.PromptBlocked = resp.PromptFeedback.BlockReason
	}

	if u := resp.UsageMetadata; u != nil {
		sc.Usage = geminiUsageToCanonical(*u)
	}

	if sc.ID == "" && sc.Model == "" && sc.Delta == "" && sc.ReasoningDelta == "" && sc.Role == "" && sc.FinishReason == "" && len(sc.ToolCallDeltas) == 0 && sc.Usage == nil && sc.PromptBlocked == "" {
		return nil, nil
	}

	return sc, nil
}

func validGeminiStreamFields(fields map[string]json.RawMessage) bool {
	if !streamFieldsNonNull(fields, "responseId", "modelVersion") {
		return false
	}
	if _, valid := streamJSONObject(fields, "usageMetadata"); !valid {
		return false
	}
	candidates, valid := streamJSONArray(fields, "candidates")
	if !valid {
		return false
	}
	for _, raw := range candidates {
		candidate, valid := streamJSONFields(raw)
		if !valid || !streamFieldsNonNull(candidate, "finishReason", "index") {
			return false
		}
		content, valid := streamJSONObject(candidate, "content")
		if !valid || !streamFieldsNonNull(content, "role") {
			return false
		}
		parts, valid := streamJSONArray(content, "parts")
		if !valid {
			return false
		}
		for _, raw := range parts {
			part, valid := streamJSONFields(raw)
			if !valid || !streamFieldsNonNull(part, "text", "thought") {
				return false
			}
			if _, valid := streamJSONObject(part, "functionCall"); !valid {
				return false
			}
		}
	}
	return true
}

func (a *GeminiAdapter) EncodeStreamChunk(chunk *CanonicalStreamChunk) ([][]byte, error) {
	hasContent := chunk.Delta != "" || chunk.FinishReason != "" || chunk.Role != "" || len(chunk.ToolCallDeltas) > 0
	if !hasContent {
		return nil, nil
	}

	role := chunk.Role
	if role == "" || role == "assistant" {
		role = "model" // Gemini stream expects "model"
	}

	// @google/genai does not distinguish a null parts from an absent one:
	// chats.ts guards with `parts === undefined || parts.length === 0`, so a JSON
	// null falls through to `null.length` and throws a TypeError inside
	// sendMessageStream before the first chunk is yielded. A chunk that carries
	// only a role or only a finish reason has no parts, so it has to encode as an
	// empty array. omitempty on geminiContent.Parts would also work here, but the
	// struct is shared with the buffered response encoder, where it would drop
	// the key from a response that legitimately has no parts.
	parts := []geminiPart{}
	if chunk.Delta != "" {
		parts = append(parts, geminiPart{Text: chunk.Delta})
	}
	for _, tc := range chunk.ToolCallDeltas {
		args, err := geminiCallArgs(tc.ArgumentsDelta)
		if err != nil {
			args = map[string]interface{}{"__raw": tc.ArgumentsDelta}
		}
		parts = append(parts, geminiPart{
			FunctionCall: &geminiFunctionCall{ID: geminiClientCallID(tc.ID, tc.Name), Name: tc.Name, Args: args},
		})
	}

	out := geminiResponse{
		Candidates: []geminiCandidate{{
			Content:      geminiContent{Role: role, Parts: parts},
			FinishReason: geminiFinishReason(chunk.FinishReason),
		}},
	}

	if chunk.Usage != nil {
		out.UsageMetadata = geminiUsageFromCanonical(chunk.Usage)
	}

	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return SSEData(data), nil
}

const (
	geminiFinishStop      = "STOP"
	geminiFinishMaxTokens = "MAX_TOKENS"
	geminiFinishBlocked   = "PROHIBITED_CONTENT"
	geminiFinishOther     = "OTHER"
	geminiFinishBadCall   = "MALFORMED_FUNCTION_CALL"
)

// geminiFinishReasons are the Gemini FinishReason values, which reach the
// canonical model verbatim from a Gemini upstream.
var geminiFinishReasons = map[string]struct{}{
	geminiFinishStop: {}, geminiFinishMaxTokens: {}, "SAFETY": {}, "RECITATION": {},
	"LANGUAGE": {}, geminiFinishOther: {}, "BLOCKLIST": {}, geminiFinishBlocked: {}, "SPII": {},
	geminiFinishBadCall: {}, "IMAGE_SAFETY": {}, "UNEXPECTED_TOOL_CALL": {}, "TOO_MANY_TOOL_CALLS": {},
	"IMAGE_PROHIBITED_CONTENT": {}, "NO_IMAGE": {}, "IMAGE_RECITATION": {}, "IMAGE_OTHER": {},
}

// geminiFinishReason maps a canonical finish reason to a Gemini FinishReason.
// Gemini clients parse it as an enum, so a reason Gemini has no value for is
// sent as OTHER rather than verbatim.
//
// content_filter becomes PROHIBITED_CONTENT rather than SAFETY. The choice is
// between two kinds of legacy exposure, and SAFETY is the worse one:
//
//   - The legacy JS SDK @google/generative-ai hardcodes a blocklist
//     (src/requests/response-helpers.ts): RECITATION, SAFETY and LANGUAGE.
//     hadBadFinishReason and the text() helper read it, so on 0.24.1 a SAFETY
//     finish makes .text() throw GoogleGenerativeAIResponseError, while
//     PROHIBITED_CONTENT and BLOCKLIST both return "".
//   - PROHIBITED_CONTENT is in the final legacy generations
//     (google-ai-generativelanguage 0.6.9+, @google/generative-ai 0.22.0+), so
//     only clients pinned below those see an unknown enum member — a narrower
//     window than the throw, and an unknown member degrades to a string rather
//     than raising.
//   - Legacy Python raises on both, so it does not discriminate.
func geminiFinishReason(reason string) string {
	switch reason {
	case "":
		return ""
	case "stop", "tool_calls", "stop_sequence", "end_turn", "function_call":
		return geminiFinishStop
	case "length", "max_tokens", "model_context_window_exceeded":
		return geminiFinishMaxTokens
	case "content_filter", "refusal":
		return geminiFinishBlocked
	case "malformed_tool_use":
		return geminiFinishBadCall
	}
	if _, ok := geminiFinishReasons[reason]; ok {
		return reason
	}
	return geminiFinishOther
}

var geminiToJSONSchemaType = map[string]string{
	"STRING":  "string",
	"OBJECT":  "object",
	"NUMBER":  "number",
	"INTEGER": "integer",
	"BOOLEAN": "boolean",
	"ARRAY":   "array",
	"NULL":    "null",
}

var jsonSchemaToGeminiType = map[string]string{
	"string":  "STRING",
	"object":  "OBJECT",
	"number":  "NUMBER",
	"integer": "INTEGER",
	"boolean": "BOOLEAN",
	"array":   "ARRAY",
	"null":    "NULL",
}

func geminiSchemaToJSONSchema(schema map[string]interface{}) map[string]interface{} {
	if schema == nil {
		return nil
	}
	out := make(map[string]interface{}, len(schema))
	for k, v := range schema {
		if k == "type" {
			if s, ok := v.(string); ok {
				if lower, found := geminiToJSONSchemaType[s]; found {
					out[k] = lower
					continue
				}
			}
		}
		switch val := v.(type) {
		case map[string]interface{}:
			out[k] = geminiSchemaToJSONSchema(val)
		case []interface{}:
			arr := make([]interface{}, len(val))
			for i, item := range val {
				if m, ok := item.(map[string]interface{}); ok {
					arr[i] = geminiSchemaToJSONSchema(m)
				} else {
					arr[i] = item
				}
			}
			out[k] = arr
		default:
			out[k] = v
		}
	}
	return out
}

// GeminiCallIndexer renumbers the tool-call deltas of one Gemini stream.
// Gemini indexes a functionCall by its part position within its chunk, so
// parallel calls sent in separate chunks all arrive at index 0; not safe for
// concurrent use.
type GeminiCallIndexer struct {
	next int
	ids  *geminiCallIDs
}

// Renumber gives each delta that starts a call the next stream-wide index; other deltas continue the earlier call's index.
func (g *GeminiCallIndexer) Renumber(deltas []StreamToolCallDelta) {
	if g == nil {
		return
	}
	if g.ids == nil {
		g.ids = newGeminiCallIDs(nil)
	}
	for i := range deltas {
		d := &deltas[i]
		if d.ID == "" && d.Name == "" && g.next > 0 {
			d.Index = g.next - 1
			continue
		}
		d.Index = g.next
		g.next++
		if d.Name != "" && geminiSyntheticCallID(d.ID, d.Name) {
			d.ID = g.ids.synthetic(d.Name)
		} else if d.ID != "" {
			g.ids.used[d.ID] = true
		}
	}
}
