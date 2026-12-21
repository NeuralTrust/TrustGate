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
	"github.com/NeuralTrust/TrustGate/pkg/common/secret"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/secretref"
)

// CredentialFunc transforms one credential value, such as sealing it for a
// snapshot or opening it again.
type CredentialFunc func(value string) (string, error)

type credentialField[T any] struct {
	path []string
	at   func(T) *string
}

func mappable(value string) bool {
	return value != "" && !domain.IsRef(value) && !domain.ContainsRef(value)
}

// MapPolicyCredentials returns p with fn applied to the string at each
// settings path in paths, the credential paths its plugin declares. Empty
// values and values that are or embed a reference are left as they are. p is
// never modified: the result is a copy when anything changed, and p itself
// otherwise.
func MapPolicyCredentials(p *policy.Policy, paths []string, fn CredentialFunc) (*policy.Policy, error) {
	if p == nil {
		return nil, nil
	}
	set := map[string]string{}
	for _, path := range paths {
		v, ok := secret.SettingString(p.Settings, path)
		if !ok || !mappable(v) {
			continue
		}
		mapped, err := fn(v)
		if err != nil {
			return nil, err
		}
		set[path] = mapped
	}
	if len(set) == 0 {
		return p, nil
	}
	cp := *p
	cp.Settings = secret.WithSettingStrings(p.Settings, set)
	return &cp, nil
}
