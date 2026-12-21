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

package usertoken

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Level is the role a scoped token holds on one deployment.
type Level string

const (
	LevelReadOnly Level = "read_only"
	LevelEditor   Level = "editor"
	LevelAdmin    Level = "admin"
	// LevelAll is returned for tokens that cover every deployment: the level comes from the scopes.
	LevelAll Level = "all"
)

type Deployment struct {
	ID    string
	Level Level
}

type Claims struct {
	Issuer         string // verified iss
	Subject        string
	Email          string
	TenantID       string
	TokenID        string // jti
	Scopes         []string
	AllDeployments bool
	Deployments    []Deployment // nil when AllDeployments
	Groups         []string     // directory groups of a user token; nil when absent
	IssuedAt       time.Time
	ExpiresAt      time.Time
}

func (c *Claims) HasScope(s string) bool {
	for _, have := range c.Scopes {
		if have == s {
			return true
		}
	}
	return false
}

// CanAccessDeployment is true if the token covers all deployments or lists id.
func (c *Claims) CanAccessDeployment(id string) bool {
	_, ok := c.DeploymentLevel(id)
	return ok
}

// DeploymentLevel returns (LevelAll, true) for all-deployments tokens: check scopes for what they may do.
func (c *Claims) DeploymentLevel(id string) (Level, bool) {
	if c.AllDeployments {
		return LevelAll, true
	}
	for _, d := range c.Deployments {
		if d.ID == id {
			return d.Level, true
		}
	}
	return "", false
}

func validLevel(l Level) bool {
	return l == LevelReadOnly || l == LevelEditor || l == LevelAdmin
}

// deploymentsClaim accepts the string "all" or an array of {id, level}.
type deploymentsClaim struct {
	all  bool
	list []Deployment
}

func (d *deploymentsClaim) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s != "all" {
			return fmt.Errorf("deployments: unexpected string %q", s)
		}
		d.all = true
		return nil
	}
	var raw []struct {
		ID    string `json:"id"`
		Level Level  `json:"level"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("deployments: %w", err)
	}
	d.list = make([]Deployment, 0, len(raw))
	for _, r := range raw {
		if r.ID == "" || !validLevel(r.Level) {
			return fmt.Errorf("deployments: invalid entry")
		}
		d.list = append(d.list, Deployment{ID: r.ID, Level: r.Level})
	}
	return nil
}

func splitScopes(s string) []string {
	return strings.Fields(s)
}
