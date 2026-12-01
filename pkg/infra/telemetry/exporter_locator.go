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

package telemetry

import (
	"fmt"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/secretref"

	appmetrics "github.com/NeuralTrust/TrustGate/pkg/app/metrics"
	telemetrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	metricsschema "github.com/NeuralTrust/TrustGate/pkg/metrics"
)

type ExporterTemplate interface {
	Name() string
	ValidateConfig(settings map[string]interface{}) error
	WithSettings(settings map[string]interface{}) (appmetrics.Exporter, error)
}

// TenantExporterTemplate is implemented by templates that must treat
// tenant-written settings with less trust than operator-written ones. A
// template without it applies the same rules to both.
type TenantExporterTemplate interface {
	ValidateTenantConfig(settings map[string]interface{}) error
	WithTenantSettings(settings map[string]interface{}) (appmetrics.Exporter, error)
}

// OwnedTenantExporterTemplate is implemented by templates whose tenant
// exporters act on the records of one tenant and gateway, such as a retention
// prune. The locator hands them the owner the config was resolved for. A
// build validates the settings itself, so rules that only gate writes through
// the API (ValidateTenantConfig) do not stop an already stored config from
// building.
type OwnedTenantExporterTemplate interface {
	WithTenantOwner(settings map[string]interface{}, owner telemetrydomain.ExporterOwner) (appmetrics.Exporter, error)
}

type dataClassAware interface {
	SetDataClass(metricsschema.DataClass)
}

type ExporterLocator struct {
	templates map[string]ExporterTemplate
}

type ExporterLocatorOption func(*ExporterLocator)

func WithExporter(name string, template ExporterTemplate) ExporterLocatorOption {
	return func(l *ExporterLocator) {
		l.templates[name] = template
	}
}

func NewExporterLocator(opts ...ExporterLocatorOption) *ExporterLocator {
	locator := &ExporterLocator{templates: make(map[string]ExporterTemplate)}
	for _, opt := range opts {
		opt(locator)
	}
	return locator
}

func (l *ExporterLocator) Build(cfg telemetrydomain.ExporterConfig) (appmetrics.Exporter, error) {
	return l.build(cfg, false)
}

// BuildTenant builds an exporter from settings a tenant wrote.
func (l *ExporterLocator) BuildTenant(cfg telemetrydomain.ExporterConfig) (appmetrics.Exporter, error) {
	return l.build(cfg, true)
}

func (l *ExporterLocator) build(cfg telemetrydomain.ExporterConfig, tenant bool) (appmetrics.Exporter, error) {
	if holdsSecretReference(cfg.Settings) {
		return nil, fmt.Errorf("exporter %q: a credential is a secret reference this plane did not resolve", cfg.Name)
	}
	template, ok := l.templates[cfg.EffectiveType()]
	if !ok {
		return nil, fmt.Errorf("unknown exporter %q", cfg.EffectiveType())
	}
	validate, with := template.ValidateConfig, template.WithSettings
	if tt, isTenantAware := template.(TenantExporterTemplate); tenant && isTenantAware {
		validate, with = tt.ValidateTenantConfig, tt.WithTenantSettings
		if ot, owned := template.(OwnedTenantExporterTemplate); owned {
			validate = func(map[string]interface{}) error { return nil }
			with = func(settings map[string]interface{}) (appmetrics.Exporter, error) {
				return ot.WithTenantOwner(settings, cfg.Owner)
			}
		}
	}
	if err := validate(cfg.Settings); err != nil {
		return nil, fmt.Errorf("exporter %q: %w", cfg.EffectiveType(), err)
	}
	exporter, err := with(cfg.Settings)
	if err != nil {
		return nil, err
	}
	if cfg.Class != "" {
		if aware, ok := exporter.(dataClassAware); ok {
			aware.SetDataClass(cfg.Class)
		}
	}
	return exporter, nil
}

func (l *ExporterLocator) Validate(cfg telemetrydomain.ExporterConfig) error {
	return l.validate(cfg, false)
}

// ValidateTenant validates settings a tenant wrote.
func (l *ExporterLocator) ValidateTenant(cfg telemetrydomain.ExporterConfig) error {
	return l.validate(cfg, true)
}

func (l *ExporterLocator) validate(cfg telemetrydomain.ExporterConfig, tenant bool) error {
	template, ok := l.templates[cfg.EffectiveType()]
	if !ok {
		return fmt.Errorf("unknown exporter %q", cfg.EffectiveType())
	}
	validate := template.ValidateConfig
	if tt, isTenantAware := template.(TenantExporterTemplate); tenant && isTenantAware {
		validate = tt.ValidateTenantConfig
	}
	if err := validate(cfg.Settings); err != nil {
		return fmt.Errorf("exporter %q: %w", cfg.EffectiveType(), err)
	}
	return nil
}

// holdsSecretReference reports whether the OTLP headers or the postgres dsn
// of settings are shaped like a secret reference: one that reaches a build
// unresolved must never be sent to the collector or the database.
func holdsSecretReference(settings map[string]any) bool {
	for key, value := range settings {
		switch {
		case strings.EqualFold(key, "dsn"):
			if s, ok := value.(string); ok && secretref.IsRef(s) {
				return true
			}
		case strings.EqualFold(key, "headers"):
			switch headers := value.(type) {
			case map[string]any:
				for _, h := range headers {
					if s, ok := h.(string); ok && secretref.IsRef(s) {
						return true
					}
				}
			case map[string]string:
				for _, h := range headers {
					if secretref.IsRef(h) {
						return true
					}
				}
			}
		}
	}
	return false
}
