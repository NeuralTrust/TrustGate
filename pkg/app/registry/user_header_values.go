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

package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
)

// ErrUserHeaderValueInvalid wraps a value or a field a person's own form
// cannot accept. The text names the header, never the value. It is a plain
// sentinel, so the connect page can show it as it is; an API maps it to 422.
var ErrUserHeaderValueInvalid = errors.New("invalid per-user header value")

// UserHeaderField is one per-user header as the person whose value it is sees
// it, wherever they enter it: the hosted connect page or the Portal.
type UserHeaderField struct {
	Name        string
	Description string
	Required    bool
	Secret      bool
	// Set reports whether the person has a value stored.
	Set bool
	// Rejected reports whether the upstream refused the stored value, or the
	// vault can no longer read it, so it has to be entered again.
	Rejected bool
	// Value is the stored value of a non-secret header, shown so its owner can
	// check and edit it. Always empty for a secret header, and never filled by
	// a status read (WithoutValues).
	Value string
	// UpdatedAt is when the value was last written; zero when unset.
	UpdatedAt time.Time
}

// UserHeaderValueRejected reports whether a stored per-user header value was
// refused by the upstream. A value carries no expiry of its own; the vault's
// reconnect mark (an expiry set to the moment of the refusal) is what records
// that the upstream answered 401 with it.
func UserHeaderValueRejected(cred *vaultdomain.Credential) bool {
	return cred != nil && !cred.ExpiresAt.IsZero() && !cred.ExpiresAt.After(time.Now())
}

// usableUserHeaderValue reports whether cred is a value the gateway sends.
func usableUserHeaderValue(cred *vaultdomain.Credential) bool {
	return cred != nil && cred.AccessToken != "" && !UserHeaderValueRejected(cred)
}

// Usable reports whether the field holds a value the gateway sends upstream.
func (f UserHeaderField) Usable() bool {
	return f.Set && !f.Rejected
}

// MissingUserHeaders names the required headers among fields that have no
// usable value, so a call to the server is refused until the person enters
// them.
func MissingUserHeaders(fields []UserHeaderField) []string {
	var missing []string
	for _, f := range fields {
		if f.Required && !f.Usable() {
			missing = append(missing, f.Name)
		}
	}
	return missing
}

// WithoutValues returns a copy of fields with every value dropped: the shape
// any reader other than the value's owner gets.
func WithoutValues(fields []UserHeaderField) []UserHeaderField {
	if fields == nil {
		return nil
	}
	out := make([]UserHeaderField, len(fields))
	for i, f := range fields {
		f.Value = ""
		out[i] = f
	}
	return out
}

// ReadUserHeaderFields reads, for one person, the state of every per-user
// header reg declares. A non-secret value is filled in for its owner; callers
// that answer anyone else pass the result through WithoutValues.
func ReadUserHeaderFields(
	ctx context.Context,
	vault vaultdomain.Repository,
	gatewayID ids.GatewayID,
	principalSub string,
	reg *domain.Registry,
) ([]UserHeaderField, error) {
	if reg == nil || !reg.MCPTarget.HasUserHeaders() {
		return nil, nil
	}
	fields := make([]UserHeaderField, 0, len(reg.MCPTarget.UserHeaders))
	for _, h := range reg.MCPTarget.UserHeaders {
		field := UserHeaderField{Name: h.Name, Description: h.Description, Required: h.Required, Secret: h.Secret}
		if vault == nil {
			fields = append(fields, field)
			continue
		}
		cred, err := vault.Find(ctx, gatewayID, principalSub, domain.UserHeaderVaultProvider(reg.ScopeKey(), h.Name))
		switch {
		case err == nil && cred != nil && cred.AccessToken != "":
			field.Set = true
			field.Rejected = UserHeaderValueRejected(cred)
			field.UpdatedAt = cred.UpdatedAt
			if !h.Secret {
				field.Value = cred.AccessToken
			}
		case errors.Is(err, vaultdomain.ErrUndecryptable):
			field.Set = true
			field.Rejected = true
		case err != nil && !errors.Is(err, vaultdomain.ErrNotFound):
			return nil, fmt.Errorf("registry: read per-user header: %w", err)
		}
		fields = append(fields, field)
	}
	return fields, nil
}

// SaveUserHeaderValues stores the values one person entered for reg. A field
// sent empty keeps the stored value (a secret is never echoed back, so the form
// cannot resend it); a required field with neither a new nor a stored value is
// refused, as is a name reg does not declare. Every value is checked before any
// is written, so a bad field never leaves the person half enrolled. actor names
// who wrote it for the audit trail: "self" for the person's own forms.
func SaveUserHeaderValues(
	ctx context.Context,
	vault vaultdomain.Repository,
	logger *slog.Logger,
	gatewayID ids.GatewayID,
	principalSub string,
	reg *domain.Registry,
	values map[string]string,
	actor string,
) error {
	checked, err := CheckUserHeaderValues(ctx, vault, gatewayID, principalSub, reg, values)
	if err != nil {
		return err
	}
	return WriteUserHeaderValues(ctx, vault, logger, checked, actor)
}

// CheckedUserHeaderValues are the values CheckUserHeaderValues admitted for one
// person and one registry. Only it builds them, so what WriteUserHeaderValues
// stores has always been checked.
type CheckedUserHeaderValues struct {
	gatewayID    ids.GatewayID
	principalSub string
	reg          *domain.Registry
	writes       map[string]string
}

// StillDeclaredBy keeps the values reg, read again after the check, still
// declares. A write made once the registry may have changed then stores no
// value under a header an admin removed in between.
func (c CheckedUserHeaderValues) StillDeclaredBy(reg *domain.Registry) CheckedUserHeaderValues {
	out := CheckedUserHeaderValues{gatewayID: c.gatewayID, principalSub: c.principalSub, reg: reg, writes: map[string]string{}}
	if reg == nil || c.reg == nil || reg.ID != c.reg.ID {
		return out
	}
	for name, value := range c.writes {
		if h, ok := reg.MCPTarget.UserHeader(name); ok {
			out.writes[h.Name] = value
		}
	}
	return out
}

// Empty reports whether there is nothing to write.
func (c CheckedUserHeaderValues) Empty() bool { return len(c.writes) == 0 }

// WriteUserHeaderValues stores checked without checking it again.
func WriteUserHeaderValues(
	ctx context.Context,
	vault vaultdomain.Repository,
	logger *slog.Logger,
	checked CheckedUserHeaderValues,
	actor string,
) error {
	gatewayID, principalSub, reg := checked.gatewayID, checked.principalSub, checked.reg
	for name, value := range checked.writes {
		cred, err := vaultdomain.NewCredential(gatewayID, principalSub,
			domain.UserHeaderVaultProvider(reg.ScopeKey(), name), "", value, "", nil, time.Time{})
		if err != nil {
			return err
		}
		if err := WriteUserHeaderCredential(ctx, vault, cred); err != nil {
			return err
		}
		AuditUserHeader(ctx, logger, UserHeaderAuditSet, gatewayID, reg.ScopeKey(), principalSub, name, actor)
	}
	return nil
}

// CheckUserHeaderValues applies SaveUserHeaderValues' rules without writing
// anything, and returns the values a save would store. It lets a caller refuse
// bad values before an action that cannot be undone as cheaply, such as
// recording an install.
func CheckUserHeaderValues(
	ctx context.Context,
	vault vaultdomain.Repository,
	gatewayID ids.GatewayID,
	principalSub string,
	reg *domain.Registry,
	values map[string]string,
) (CheckedUserHeaderValues, error) {
	if reg == nil || !reg.MCPTarget.HasUserHeaders() {
		return CheckedUserHeaderValues{}, ErrNoUserHeaders
	}
	sent, err := declaredUserHeaderValues(reg, values)
	if err != nil {
		return CheckedUserHeaderValues{}, err
	}
	writes := make(map[string]string, len(sent))
	for _, h := range reg.MCPTarget.UserHeaders {
		value := strings.TrimSpace(sent[strings.ToLower(strings.TrimSpace(h.Name))])
		if value == "" {
			if !h.Required {
				continue
			}
			// Only a value the gateway still sends is kept: one the upstream
			// refused, or the vault can no longer read, is entered again.
			cred, err := vault.Find(ctx, gatewayID, principalSub, domain.UserHeaderVaultProvider(reg.ScopeKey(), h.Name))
			switch {
			case err == nil && usableUserHeaderValue(cred):
				continue
			case err != nil && !errors.Is(err, vaultdomain.ErrNotFound) && !errors.Is(err, vaultdomain.ErrUndecryptable):
				return CheckedUserHeaderValues{}, fmt.Errorf("registry: read per-user header: %w", err)
			}
			return CheckedUserHeaderValues{}, fmt.Errorf("%w: header %q needs a value", ErrUserHeaderValueInvalid, h.Name)
		}
		if err := domain.ValidateUserHeaderValue(h, value); err != nil {
			return CheckedUserHeaderValues{}, fmt.Errorf("%w: %w", ErrUserHeaderValueInvalid, err)
		}
		writes[h.Name] = value
	}
	return CheckedUserHeaderValues{gatewayID: gatewayID, principalSub: principalSub, reg: reg, writes: writes}, nil
}

// RemoveUserHeaderValues deletes one person's value for header, or every value
// they hold for reg when header is empty. A header reg does not declare is
// refused; a value that was never stored is not an error.
func RemoveUserHeaderValues(
	ctx context.Context,
	vault vaultdomain.Repository,
	logger *slog.Logger,
	gatewayID ids.GatewayID,
	principalSub string,
	reg *domain.Registry,
	header, actor string,
) error {
	if reg == nil || !reg.MCPTarget.HasUserHeaders() {
		return ErrNoUserHeaders
	}
	headers := reg.MCPTarget.UserHeaders
	if header = strings.TrimSpace(header); header != "" {
		h, ok := reg.MCPTarget.UserHeader(header)
		if !ok {
			return fmt.Errorf("%w: %s", ErrUserHeaderValueInvalid, errUndeclaredHeader)
		}
		headers = []domain.MCPUserHeader{h}
	}
	for _, h := range headers {
		err := vault.Delete(ctx, gatewayID, principalSub, domain.UserHeaderVaultProvider(reg.ScopeKey(), h.Name))
		if err != nil && !errors.Is(err, vaultdomain.ErrNotFound) {
			return err
		}
		if err == nil {
			AuditUserHeader(ctx, logger, UserHeaderAuditRemoved, gatewayID, reg.ScopeKey(), principalSub, h.Name, actor)
		}
	}
	return nil
}

// errUndeclaredHeader is the text for a header name the server does not
// declare. The name is not repeated: a client that swapped name and value would
// otherwise put the value in the response and the error log.
const errUndeclaredHeader = "a header this server does not declare"

// declaredUserHeaderValues maps the values a person sent to the headers reg
// declares, keyed by lower-cased header name. A name reg does not declare is
// refused, and so are two names that denote the same header (different case
// or surrounding space), since which one to keep would be a guess.
func declaredUserHeaderValues(reg *domain.Registry, values map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(values))
	for name, value := range values {
		h, ok := reg.MCPTarget.UserHeader(name)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrUserHeaderValueInvalid, errUndeclaredHeader)
		}
		key := strings.ToLower(strings.TrimSpace(h.Name))
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: header %q is sent twice", ErrUserHeaderValueInvalid, h.Name)
		}
		out[key] = value
	}
	return out, nil
}
