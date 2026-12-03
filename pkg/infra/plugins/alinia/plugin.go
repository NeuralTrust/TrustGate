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

// Package alinia is a guardrail that sends the request or the response of an
// LLM call to Alinia's moderation API and acts on its verdict.
//
// Alinia's models are classifiers: a call carries up to 100 messages, the last
// one is evaluated and the earlier ones are context. Which guardrails run, and
// at which thresholds, is a configuration saved in Alinia and referenced by
// detection_config_id. A policy evaluates every stage it runs on with that
// configuration, or the response with response_detection_config_id when it is
// set, so one policy applies different criteria to the request and the answer.
//
//   - pre_request sends only the newest user message.
//   - pre_response sends the end of the last user message as context and the
//     assistant answer as the evaluated message, one call per chunk of the
//     answer when it is longer than one message.
//   - a streamed response is inspected block by block through the stream guard
//     (stream_segment.go): no text reaches the client before a verdict covers it.
//
// result.flagged is the verdict, unless it is false while a custom guardrail
// could not be scored: that answer is incomplete and is refused in a mode that
// blocks, as any filter that did not run.
// In a mode that blocks a flagged evaluation is refused with a 403; in observe
// it passes and is recorded.
package alinia

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil/textchunk"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/google/uuid"
)

const PluginName = "alinia"

const (
	decisionBlocked  = "blocked"
	decisionReported = "reported"
	decisionAllowed  = "allowed"
)

// A message is at most maxMessageChars, so an evaluated text above it is split
// into chunks of that size, each sent as the last message with the same
// context, and the evaluation is flagged when any chunk is. The overlap is
// 2,000 units, so a pattern of up to 2,000 units lies whole in one chunk. A text
// that splits into more chunks than half of evaluationBudget admits at
// evalParallel calls at once and callReserve a round (at most maxChunks) is
// refused before any call as chunk_limit, an input failure, so a padded request
// costs nothing at Alinia.
const (
	chunkOverlap = 2000
	maxChunks    = 32
	evalParallel = 4
	callReserve  = 2 * time.Second
)

// evaluationBudget is the time one evaluation has for all of its chunks and
// their retries. Every call keeps defaultTimeout, so a provider that hangs
// fails the evaluation after about one call and not after the whole budget.
const evaluationBudget = 30 * time.Second

var chunkSpec = textchunk.Spec{Max: maxMessageChars, Overlap: chunkOverlap, Unit: textchunk.UTF16}

var _ appplugins.Plugin = (*Plugin)(nil)

type Plugin struct {
	registry *adapter.Registry
	client   *client
	logger   *slog.Logger
	budget   time.Duration
	// questions holds the user question of each stream in flight, keyed by
	// stream id, from its first block to its closing segment, which the guard
	// issues once on every path a stream can end on.
	questions sync.Map
}

func New(registry *adapter.Registry, logger *slog.Logger) *Plugin {
	return &Plugin{
		registry: registry,
		client:   newClient(),
		logger:   logger,
		budget:   evaluationBudget,
	}
}

func (p *Plugin) Name() string { return PluginName }

// MandatoryStages is empty: the policy's stages choose the request, the
// response or both, so a response-only policy can carry its own
// detection_config_id.
func (p *Plugin) MandatoryStages() []policy.Stage { return []policy.Stage{} }

func (p *Plugin) SupportedStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePreResponse}
}

func (p *Plugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM}
}

func (p *Plugin) SupportedModes() []policy.Mode {
	return []policy.Mode{policy.ModeEnforce, policy.ModeObserve}
}

func (p *Plugin) MutatesRequestBody() bool { return false }

func (p *Plugin) MutatesResponseBody() bool { return false }

func (p *Plugin) MutatesMetadata() bool { return false }

// ReadsContent opts into being sequenced after any same-priority rewriter, so
// the verdict is reached on the rewritten content.
func (p *Plugin) ReadsContent() bool { return true }

func (p *Plugin) ValidateConfig(settings map[string]any) error {
	_, err := parseConfig(settings)
	return err
}

var _ appplugins.SettingsWriteValidator = (*Plugin)(nil)

// ValidateSettingsWrite refuses a new or changed endpoint that is not https,
// since the request carries the API key as a bearer token, unless its host is a
// loopback address: that traffic never leaves the machine, and the client
// reaches it only where the operator allows private networks. A stored http
// endpoint keeps parsing (parseConfig runs on every load), so editing any other
// setting of such a policy is not refused for it. It also refuses a new
// streaming.enabled: false or streaming.final_pass: false
// (pluginutil.ValidateStreamingWrite).
func (p *Plugin) ValidateSettingsWrite(settings, previous map[string]any) error {
	cfg, err := parseConfig(settings)
	if err != nil {
		return err
	}
	if err := validateConfigIDs(cfg); err != nil {
		return err
	}
	if endpointChanged(cfg.Endpoint, previous) {
		parsed, err := url.Parse(cfg.Endpoint)
		if err != nil || (parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname())) {
			return fmt.Errorf("%s: endpoint must use https", PluginName)
		}
	}
	return pluginutil.ValidateStreamingWrite(PluginName, settings, previous)
}

// validateConfigIDs refuses a configuration id that is not a UUID, the only
// form Alinia accepts: any other value is refused by Alinia on every call, as
// a validation error the plugin cannot tell apart from content it refused. It
// runs on write only, so a stored policy keeps loading.
func validateConfigIDs(cfg Settings) error {
	ids := map[string]string{
		"detection_config_id":          cfg.DetectionConfigID,
		"response_detection_config_id": cfg.ResponseDetectionConfigID,
	}
	for _, key := range []string{"detection_config_id", "response_detection_config_id"} {
		id := ids[key]
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("%s: %s must be the UUID of a detection configuration saved in Alinia", PluginName, key)
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func endpointChanged(endpoint string, previous map[string]any) bool {
	if previous == nil {
		return true
	}
	before, _ := previous["endpoint"].(string)
	before = strings.TrimSpace(before)
	if before == "" {
		before = DefaultEndpoint
	}
	return before != endpoint
}

// CredentialPaths declares the settings paths that hold secrets, so the policy
// API masks them on read.
func (p *Plugin) CredentialPaths() []string {
	return []string{"api_key"}
}

// CredentialDestinations binds api_key to the endpoint it is sent to: changing
// the endpoint requires re-entering the key.
func (p *Plugin) CredentialDestinations() []string {
	return []string{"endpoint"}
}

// CredentialHosts is where api_key goes: the policy's endpoint, or Alinia's
// default one when the policy names none.
func (p *Plugin) CredentialHosts(settings map[string]any) []string {
	cfg, err := pluginutil.Parse[Settings](settings)
	if err != nil {
		return nil
	}
	cfg.applyDefaults()
	return []string{cfg.Endpoint}
}

func (p *Plugin) Execute(ctx context.Context, in appplugins.ExecInput) (*appplugins.Result, error) {
	cfg, err := parseConfig(in.Config.Settings)
	if err != nil {
		return p.externalFailure(ctx, in, cfg, failure{reason: appplugins.FailureConfigInvalid, err: err})
	}
	switch in.Stage {
	case policy.StagePreRequest:
		return p.executePreRequest(ctx, in, cfg)
	case policy.StagePreResponse:
		return p.executePreResponse(ctx, in, cfg)
	default:
		return passThrough(), nil
	}
}

// decodeRequest decodes the request body into the canonical shape. A nil
// request with no error means there is nothing to evaluate; a non-nil result
// is the plugin's answer for a request it could not decode.
func (p *Plugin) decodeRequest(ctx context.Context, in appplugins.ExecInput, cfg Settings) (*adapter.CanonicalRequest, adapter.Format, *outcome) {
	format, err := adapter.ResolveAgentFormat(in.Request.Provider, in.Request.SourceFormat, nil)
	if err != nil {
		return nil, "", p.failOutcome(ctx, in, cfg, failure{reason: appplugins.FailureConfigInvalid, detail: appplugins.DetailUnsupportedFormat, err: err})
	}
	creq, err := p.registry.DecodeRequestFor(in.Request.Body, format)
	if err != nil {
		if pluginutil.SkipNonChatRoute(in.Event, string(in.Stage), in.Request.ProxyCapability, format) {
			return nil, format, &outcome{result: passThrough()}
		}
		if !adapter.IsRequestDecodeError(err) {
			return nil, format, p.failOutcome(ctx, in, cfg, failure{reason: appplugins.FailureConfigInvalid, detail: appplugins.DetailUnsupportedFormat, err: err})
		}
		return nil, format, p.failOutcome(ctx, in, cfg, failure{reason: appplugins.FailureDecodeFailed, err: err})
	}
	return creq, format, nil
}

// executePreRequest evaluates the newest user message alone, before it reaches
// the model. The system prompt, earlier turns and tool results are not
// evaluated: Alinia reads only the last message of a call, so each would cost a
// call of its own on every request. The catalog states this limit.
func (p *Plugin) executePreRequest(ctx context.Context, in appplugins.ExecInput, cfg Settings) (*appplugins.Result, error) {
	if in.Request == nil || len(in.Request.Body) == 0 || in.Request.Provider == "" || p.registry == nil {
		return passThrough(), nil
	}
	creq, _, out := p.decodeRequest(ctx, in, cfg)
	if out != nil {
		return out.returns()
	}
	if creq == nil {
		return passThrough(), nil
	}
	text := newestUserText(creq)
	if strings.TrimSpace(text) == "" {
		pluginutil.RecordSkipped(in.Event, string(in.Stage), pluginutil.SkipReasonNoInspectableInput)
		return passThrough(), nil
	}
	return p.evaluate(ctx, in, cfg, "", text)
}

// executePreResponse evaluates a buffered answer with the user question as
// context, in one call per chunk of the answer. A streamed answer is inspected
// block by block by the stream guard instead.
func (p *Plugin) executePreResponse(ctx context.Context, in appplugins.ExecInput, cfg Settings) (*appplugins.Result, error) {
	if in.Request == nil || in.Response == nil {
		return passThrough(), nil
	}
	if in.Response.Streaming {
		return passThrough(), nil
	}
	if p.registry == nil || in.Request.Provider == "" || len(in.Response.Body) == 0 {
		return passThrough(), nil
	}
	if pluginutil.SkipWithoutCompletion(in.Event, string(in.Stage), in.Response) {
		return passThrough(), nil
	}
	format, err := adapter.ResolveAgentFormat(in.Request.Provider, in.Request.SourceFormat, nil)
	if err != nil {
		return p.externalFailure(ctx, in, cfg, failure{reason: appplugins.FailureConfigInvalid, detail: appplugins.DetailUnsupportedFormat, err: err})
	}
	cresp, err := p.registry.DecodeResponseFor(in.Response.Body, format)
	if err != nil {
		if adapter.IsChatRequest(in.Request.ProxyCapability, format) {
			return p.externalFailure(ctx, in, cfg, failure{
				reason: appplugins.FailureVerdictIncomplete,
				detail: appplugins.DetailUndecodableResponse,
			})
		}
		pluginutil.RecordSkipped(in.Event, string(in.Stage), pluginutil.SkipReasonUndecodableResponse)
		return passThrough(), nil
	}
	if cresp == nil || strings.TrimSpace(cresp.Content) == "" {
		pluginutil.RecordSkipped(in.Event, string(in.Stage), pluginutil.SkipReasonNoInspectableInput)
		return passThrough(), nil
	}
	return p.evaluate(ctx, in, cfg, p.questionOf(in, format), cresp.Content)
}

// questionOf is the last user message of the request, the context of a
// response verdict. A request that cannot be decoded gives none: the answer is
// still evaluated, and Alinia reports the missing question as a warning.
func (p *Plugin) questionOf(in appplugins.ExecInput, format adapter.Format) string {
	if p.registry == nil || in.Request == nil || len(in.Request.Body) == 0 {
		return ""
	}
	creq, err := p.registry.DecodeRequestFor(in.Request.Body, format)
	if err != nil {
		return ""
	}
	return lastUserText(creq)
}

type chunkEval struct {
	v *verdict
}

func (e chunkEval) flagged() bool {
	return e.v != nil && e.v.flagged
}

// evaluate sends text (split into chunks of one message each when it is longer)
// with question as context, and acts on the verdict.
func (p *Plugin) evaluate(ctx context.Context, in appplugins.ExecInput, cfg Settings, question, text string) (*appplugins.Result, error) {
	budget := p.budget
	if budget <= 0 {
		budget = evaluationBudget
	}
	limit := textchunk.MaxChunks(maxChunks, evalParallel, callReserve, budget)
	if n := textchunk.Count(text, chunkSpec); n > limit {
		return p.externalFailure(ctx, in, cfg, failure{
			reason: appplugins.FailureInputTooLarge, detail: appplugins.DetailChunkLimit, chunks: n,
			err: fmt.Errorf("%s: the text splits into %d chunks, above the %d evaluated", PluginName, n, limit),
		})
	}
	chunks := textchunk.Split(text, chunkSpec)
	metadata := metadataOf(ctx, in.Stage, in.Request)

	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	slow := textchunk.SlowCallOf(runCtx, callReserve)
	evals := make([]chunkEval, len(chunks))
	outs := textchunk.Run(runCtx, chunks, textchunk.RunOptions{
		Parallel:  evalParallel,
		Reserve:   callReserve,
		LeadAlone: true,
		SlowCall:  slow,
		StopOn:    func(i int) bool { return appplugins.Blocks(in.Mode) && evals[i].flagged() },
	}, func(ctx context.Context, i int, c textchunk.Chunk) (struct{}, error) {
		v, err := p.client.moderateWithRetry(ctx, cfg.Endpoint, cfg.APIKey, moderationRequest{
			Messages:          conversation(in.Stage, question, c.Text),
			DetectionConfigID: cfg.configFor(in.Stage),
			Metadata:          metadata,
		})
		if err != nil {
			return struct{}{}, err
		}
		evals[i].v = v
		return struct{}{}, nil
	})
	latency := time.Since(start).Milliseconds()
	count := len(chunks)

	chunkState := func(i int, _ struct{}, err error) appplugins.ChunkState {
		if err != nil {
			reason, detail := failureOf(err)
			return appplugins.ChunkState{Failure: &appplugins.ChunkFailure{Reason: reason, Detail: detail}}
		}
		return appplugins.ChunkState{Blocks: evals[i].flagged()}
	}
	decision := appplugins.ClassifyChunks(outs, errors.Is(ctx.Err(), context.Canceled), chunkState,
		appplugins.SlowCall(slow))
	if decision.Kind == appplugins.ChunkInputFailure || decision.Kind == appplugins.ChunkAvailabilityFailure {
		return p.externalFailure(ctx, in, cfg, failure{
			reason: decision.Reason, detail: decision.Detail, latencyMS: latency, chunks: count,
			err: fmt.Errorf("%s: chunk %d of %d: %s", PluginName, decision.Index+1, count, failureText(decision, outs)),
		})
	}

	data := mergeEvals(evals, outs)
	p.fillData(data, in, cfg)
	data.LatencyMS = latency
	if count > 1 {
		data.ChunkCount = count
	}

	if data.Flagged && appplugins.Blocks(in.Mode) {
		data.Decision = decisionBlocked
		setExtras(in.Event, data)
		recordScore(in.Event, data)
		appplugins.SetDecisionFromOutcome(in.Event, decisionBlocked)
		return nil, blockError(cfg.Message, policyName(in), data.FlaggedCategories)
	}
	if data.Flagged {
		data.Decision = decisionReported
	} else {
		data.Decision = decisionAllowed
	}
	setExtras(in.Event, data)
	recordScore(in.Event, data)
	appplugins.SetDecisionFromOutcome(in.Event, data.Decision)
	return passThrough(), nil
}

// mergeEvals folds every answered chunk into one record: flagged when any chunk
// is, the categories of every chunk, the highest score of each guardrail, and
// the deciding moderation's id and recommended action.
func mergeEvals(evals []chunkEval, outs []textchunk.Outcome[struct{}]) *Data {
	data := &Data{}
	categories := map[string]struct{}{}
	scores := map[string]float64{}
	var decider *verdict
	for i, ev := range evals {
		if !outs[i].Started || outs[i].Err != nil || ev.v == nil {
			continue
		}
		v := ev.v
		if v.id != "" {
			data.ModerationIDs = append(data.ModerationIDs, v.id)
		}
		if decider == nil || (v.flagged && !decider.flagged) {
			decider = v
		}
		if v.flagged {
			data.Flagged = true
		}
		for _, c := range v.categories {
			if _, ok := categories[c]; ok || len(categories) < maxRecordedCategories {
				categories[c] = struct{}{}
			}
		}
		for k, score := range v.scores {
			if cur, ok := scores[k]; (ok && score > cur) || (!ok && len(scores) < maxRecordedScores) {
				scores[k] = score
			}
		}
		for _, w := range v.warnings {
			if len(data.Warnings) < maxRecordedWarnings {
				data.Warnings = append(data.Warnings, w)
			}
		}
	}
	if decider != nil {
		data.ModerationID = decider.id
		data.RecommendedAction = decider.action
	}
	if len(data.ModerationIDs) < 2 {
		data.ModerationIDs = nil
	}
	if len(categories) > 0 {
		data.FlaggedCategories = make([]string, 0, len(categories))
		for c := range categories {
			data.FlaggedCategories = append(data.FlaggedCategories, c)
		}
		sort.Strings(data.FlaggedCategories)
	}
	if len(scores) > 0 {
		data.CategoryScores = scores
	}
	return data
}

func (p *Plugin) fillData(data *Data, in appplugins.ExecInput, cfg Settings) {
	data.Endpoint = cfg.Endpoint
	data.DetectionConfigID = cfg.configFor(in.Stage)
	data.Stage = string(in.Stage)
	data.Mode = string(in.Mode)
}

func failureText(d appplugins.ChunkDecision, outs []textchunk.Outcome[struct{}]) string {
	if d.Index >= 0 && d.Index < len(outs) && outs[d.Index].Err != nil {
		return outs[d.Index].Err.Error()
	}
	return d.Detail
}

func policyName(in appplugins.ExecInput) string {
	if name := strings.TrimSpace(in.Config.Name); name != "" {
		return name
	}
	return in.Config.Slug
}

type failure struct {
	reason    appplugins.FailureReason
	detail    string
	latencyMS int64
	chunks    int
	err       error
}

type outcome struct {
	result *appplugins.Result
	err    error
}

func (o *outcome) returns() (*appplugins.Result, error) {
	if o.err != nil {
		return nil, o.err
	}
	return o.result, nil
}

func (p *Plugin) failOutcome(ctx context.Context, in appplugins.ExecInput, cfg Settings, f failure) *outcome {
	res, err := p.externalFailure(ctx, in, cfg, f)
	return &outcome{result: res, err: err}
}

// externalFailure turns a failed evaluation into a plugin outcome through the
// shared appplugins.HandleExternalFailure, which owns the class and the mode:
// availability passes through as failed_open unless the policy fails closed,
// and an input failure is refused in a mode that blocks. failure_mode is read
// from the raw settings, so a policy that asked for closed does not fail open
// because some other key made its settings invalid.
func (p *Plugin) externalFailure(ctx context.Context, in appplugins.ExecInput, cfg Settings, f failure) (*appplugins.Result, error) {
	failClosed := pluginutil.FailClosedFromRaw(in.Config.Settings)
	out := appplugins.HandleExternalFailure(appplugins.ExternalFailure{
		Ctx:        ctx,
		Plugin:     PluginName,
		Stage:      in.Stage,
		Mode:       in.Mode,
		Reason:     f.reason,
		Detail:     f.detail,
		Message:    cfg.Message,
		Err:        f.err,
		Logger:     p.logger,
		Event:      in.Event,
		FailClosed: failClosed,
	})
	if out.Abandoned {
		return out.Returns()
	}
	data := &Data{
		LatencyMS:     f.latencyMS,
		Decision:      out.Decision,
		FailureReason: string(f.reason),
		FailureDetail: f.detail,
		FailureClass:  string(out.Class),
		FailureMode:   pluginutil.FailureModeStamp(failClosed),
	}
	p.fillData(data, in, cfg)
	if f.chunks > 1 {
		data.ChunkCount = f.chunks
	}
	setExtras(in.Event, data)
	return out.Returns()
}

func passThrough() *appplugins.Result {
	return &appplugins.Result{StatusCode: http.StatusOK}
}
