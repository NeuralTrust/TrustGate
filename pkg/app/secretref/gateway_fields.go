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

package secretref

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/secretref"
	"github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
)

// exporterDestinationKeys decide where an exporter's credentials go: the
// OTLP collector and how it is reached. A postgres dsn names its own host.
var exporterDestinationKeys = []string{"endpoint", "insecure", "tls"}

// GatewayRefs lists the telemetry exporter credentials of gw (OTLP headers,
// postgres dsn) that hold a reference or embed one, and where they go.
func GatewayRefs(gw *gateway.Gateway) EntityRefs {
	refs := EntityRefs{GatewayID: gw.ID, Entity: domain.EntityGateway, ID: gw.ID.String(), Gateway: gw}
	if gw.Telemetry == nil {
		return refs
	}
	uses, embedded, dest := exporterRefs(gw.Telemetry.Exporters)
	refs.Uses, refs.Embedded, refs.Destination = uses, embedded, dest
	return refs.owned()
}

func exporterBase(e telemetry.ExporterConfig) []string {
	return []string{"telemetry", "exporters", e.Name, "settings"}
}

// eachExporterSlot calls visit for every string credential of e: its OTLP
// headers and its dsn.
func eachExporterSlot(e telemetry.ExporterConfig, visit func(path []string, value string)) {
	for key, value := range e.Settings {
		switch {
		case strings.EqualFold(key, headersKey):
			for name, h := range stringMap(value) {
				if s, ok := h.(string); ok {
					visit(append(exporterBase(e), headersKey, name), s)
				}
			}
		case strings.EqualFold(key, "dsn"):
			if s, ok := value.(string); ok {
				visit(append(exporterBase(e), "dsn"), s)
			}
		}
	}
}

// rewriteExporterSlots returns exporters with each credential fn reports as
// changed replaced, on copies of the exporters it touches. changed is false,
// and exporters is returned as is, when fn changes nothing.
func rewriteExporterSlots(exporters []telemetry.ExporterConfig, fn func(path []string, value string) (string, bool, error)) (out []telemetry.ExporterConfig, changed bool, err error) {
	for i, e := range exporters {
		var settings map[string]any
		for key, value := range e.Settings {
			switch {
			case strings.EqualFold(key, headersKey):
				headers := stringMap(value)
				var copied map[string]any
				for name, h := range headers {
					s, ok := h.(string)
					if !ok {
						continue
					}
					v, set, ferr := fn(append(exporterBase(e), headersKey, name), s)
					if ferr != nil {
						return nil, false, ferr
					}
					if !set {
						continue
					}
					if copied == nil {
						copied = make(map[string]any, len(headers))
						for k, h := range headers {
							copied[k] = h
						}
					}
					copied[name] = v
				}
				if copied != nil {
					settings = cloneSettings(settings, e.Settings)
					settings[key] = copied
				}
			case strings.EqualFold(key, "dsn"):
				s, ok := value.(string)
				if !ok {
					continue
				}
				v, set, ferr := fn(append(exporterBase(e), "dsn"), s)
				if ferr != nil {
					return nil, false, ferr
				}
				if set {
					settings = cloneSettings(settings, e.Settings)
					settings[key] = v
				}
			}
		}
		if settings == nil {
			continue
		}
		if out == nil {
			out = append([]telemetry.ExporterConfig(nil), exporters...)
		}
		out[i].Settings = settings
	}
	if out == nil {
		return exporters, false, nil
	}
	return out, true, nil
}

func cloneSettings(current, settings map[string]any) map[string]any {
	if current != nil {
		return current
	}
	out := make(map[string]any, len(settings))
	for k, v := range settings {
		out[k] = v
	}
	return out
}

func exporterRefs(exporters []telemetry.ExporterConfig) (uses, embedded []Use, destination string) {
	var dest []string
	for _, e := range exporters {
		var endpoint string
		for key, value := range e.Settings {
			if strings.EqualFold(key, "endpoint") {
				endpoint, _ = value.(string)
			}
		}
		eachExporterSlot(e, func(path []string, s string) {
			switch {
			case domain.IsRef(s):
				u := Use{Path: path, Raw: s}
				if path[len(path)-1] == "dsn" {
					u.SelfAddressed = true
				} else {
					u.Hosts = hostList(endpoint)
				}
				uses = append(uses, u)
			case domain.ContainsRef(s):
				embedded = append(embedded, Use{Path: path, Raw: s})
			}
		})
		parts := []string{e.Name, e.EffectiveType()}
		for _, k := range exporterDestinationKeys {
			for key, value := range e.Settings {
				if strings.EqualFold(key, k) {
					parts = append(parts, k+"="+fmt.Sprint(value))
				}
			}
		}
		dest = append(dest, strings.Join(parts, "\x00"))
	}
	sort.Strings(dest)
	return uses, embedded, strings.Join(dest, "\x01")
}

// GatewayExporters returns exporters with every reference at a credential
// location replaced by its resolved value, or an empty one where it does not
// resolve, on copies; it records what the gateway's exporters use, so a
// change invalidates the gateway. The input is never modified.
func GatewayExporters(ctx context.Context, r ValuesResolver, gatewayID ids.GatewayID, exporters []telemetry.ExporterConfig) []telemetry.ExporterConfig {
	uses, _, _ := exporterRefs(exporters)
	for i := range uses {
		uses[i].Entity, uses[i].ID = domain.EntityGateway, gatewayID.String()
	}
	resolved := r.Values(ctx, gatewayID, SourceGateway, uses)
	if len(uses) == 0 {
		return exporters
	}
	byPath := make(map[string]string, len(uses))
	for i, u := range uses {
		byPath[strings.Join(u.Path, "\x00")] = resolved[i].Value
	}
	out, _, _ := rewriteExporterSlots(exporters, func(path []string, _ string) (string, bool, error) {
		v, ok := byPath[strings.Join(path, "\x00")]
		return v, ok, nil
	})
	return out
}

// MapGatewayCredentials returns gw with fn applied to every telemetry
// exporter credential it holds. Empty values and values that are or embed a
// reference are left as they are. gw is never modified: the result is a copy
// when anything changed, and gw itself otherwise.
func MapGatewayCredentials(gw *gateway.Gateway, fn CredentialFunc) (*gateway.Gateway, error) {
	if gw == nil || gw.Telemetry == nil {
		return gw, nil
	}
	exporters, changed, err := rewriteExporterSlots(gw.Telemetry.Exporters, func(_ []string, value string) (string, bool, error) {
		if !mappable(value) {
			return "", false, nil
		}
		mapped, err := fn(value)
		return mapped, err == nil, err
	})
	if err != nil {
		return nil, err
	}
	if !changed {
		return gw, nil
	}
	cp := *gw
	tel := *gw.Telemetry
	tel.Exporters = exporters
	cp.Telemetry = &tel
	return &cp, nil
}

func stringMap(value any) map[string]any {
	switch m := value.(type) {
	case map[string]any:
		return m
	case map[string]string:
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	return nil
}
