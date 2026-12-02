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

package alinia

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
)

// DefaultEndpoint is Alinia's moderation endpoint in its EU region. It is the
// native moderation API, not the OpenAI-compatible one.
const DefaultEndpoint = "https://eu.api.alinia.ai/v1/chat/moderations"

// maxDetectionConfigIDLength bounds detection_config_id. It travels in the JSON
// body, never in the URL, so it is only bounded, not restricted to a charset.
const maxDetectionConfigIDLength = 256

// Streaming defaults. Alinia evaluates the last message of a call with a
// classifier, so every block re-sends the accumulated answer (at most
// maxStreamWindowBytes) with the user question as context. The window is
// capped in bytes at Alinia's per-message limit of 10,000 characters: a byte is
// never fewer than a character, so a window of 10,000 bytes always fits.
var streamingDefaults = pluginutil.StreamingDefaults{
	HeadChars:            400,
	MinCharsBetweenEvals: 2048,
	MaxHoldMS:            800,
	MaxAccumulatedBytes:  maxStreamWindowBytes,
	GuardTimeout:         2 * time.Second,
}

const maxStreamWindowBytes = maxMessageChars

type Settings struct {
	APIKey   string `mapstructure:"api_key"` // #nosec G101 -- config field name, not a credential
	Endpoint string `mapstructure:"endpoint"`
	// DetectionConfigID is the configuration saved in Alinia that every stage
	// is evaluated with, unless ResponseDetectionConfigID names another one for
	// the response.
	DetectionConfigID string `mapstructure:"detection_config_id"`
	// ResponseDetectionConfigID, when set, is the configuration the response
	// stage is evaluated with, so one policy can apply different criteria to
	// the request and to the answer. TrustGate runs one policy of a plugin per
	// level, so a second policy per stage is not an option.
	ResponseDetectionConfigID string `mapstructure:"response_detection_config_id"`
	// FailureMode is what a request costs when Alinia cannot evaluate it
	// (unreachable, too slow, throttled, the key or configuration refused):
	// "open" (the default) lets it through, "closed" blocks it in a mode that
	// blocks and records it in observe. Content Alinia refuses for what it
	// carries (an input failure) is refused in a blocking mode either way.
	FailureMode string `mapstructure:"failure_mode"`
	Message     string `mapstructure:"message"`
	// Streaming tunes the per-block inspection of the pre_response leg.
	Streaming pluginutil.StreamingSettings `mapstructure:"streaming"`
}

func parseConfig(settings map[string]any) (Settings, error) {
	cfg, err := pluginutil.Parse[Settings](settings)
	if err != nil {
		return Settings{}, err
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return Settings{}, err
	}
	return cfg, nil
}

func (s *Settings) applyDefaults() {
	s.Endpoint = strings.TrimSpace(s.Endpoint)
	if s.Endpoint == "" {
		s.Endpoint = DefaultEndpoint
	}
	s.DetectionConfigID = strings.TrimSpace(s.DetectionConfigID)
	s.ResponseDetectionConfigID = strings.TrimSpace(s.ResponseDetectionConfigID)
	if s.FailureMode == "" {
		s.FailureMode = pluginutil.DefaultFailureMode
	}
	s.Streaming.ApplyDefaults(streamingDefaults)
}

func (s *Settings) validate() error {
	if strings.TrimSpace(s.APIKey) == "" {
		return fmt.Errorf("%s: api_key is required", PluginName)
	}
	if err := validateEndpoint(s.Endpoint); err != nil {
		return err
	}
	if s.DetectionConfigID == "" {
		return fmt.Errorf("%s: detection_config_id is required", PluginName)
	}
	if len(s.DetectionConfigID) > maxDetectionConfigIDLength {
		return fmt.Errorf("%s: detection_config_id must be at most %d characters", PluginName, maxDetectionConfigIDLength)
	}
	if len(s.ResponseDetectionConfigID) > maxDetectionConfigIDLength {
		return fmt.Errorf("%s: response_detection_config_id must be at most %d characters", PluginName, maxDetectionConfigIDLength)
	}
	if err := pluginutil.ValidateFailureMode(PluginName, s.FailureMode); err != nil {
		return err
	}
	return s.Streaming.Validate(PluginName)
}

// validateEndpoint accepts an absolute http(s) URL with a host and no user
// info. Plain http is accepted on load so a stored policy keeps parsing;
// ValidateSettingsWrite refuses it on a new or changed endpoint, since the
// request carries the API key as a bearer token.
func validateEndpoint(endpoint string) error {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("%s: endpoint is invalid: %w", PluginName, err)
	}
	if !parsed.IsAbs() || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("%s: endpoint must be an absolute http(s) url", PluginName)
	}
	if parsed.User != nil {
		return fmt.Errorf("%s: endpoint must not carry user info", PluginName)
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("%s: endpoint must not carry a fragment", PluginName)
	}
	return nil
}

func (s Settings) configFor(stage policy.Stage) string {
	if stage == policy.StagePreResponse && s.ResponseDetectionConfigID != "" {
		return s.ResponseDetectionConfigID
	}
	return s.DetectionConfigID
}

func (s Settings) failsClosed() bool {
	return s.FailureMode == pluginutil.FailureModeClosed
}

// RetiredSettings lists the settings keys this policy never stores: the plugin
// ignores them, so a stored value would read as behaviour the policy does not
// have.
func (p *Plugin) RetiredSettings() []string {
	return []string{
		pluginutil.SettingOnError,
		pluginutil.SettingStreamingOnError, pluginutil.SettingStreamingGuardTimeout,
	}
}
