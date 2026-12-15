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

package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/app/identity/sts"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"golang.org/x/sync/singleflight"
)

var ErrNoPrincipal = errors.New("mcp: downstream auth mode requires an authenticated user identity")

// ErrUpstreamNeedsCallerToken: the upstream is configured to reuse the caller's
// own bearer token (passthrough, or an on-behalf-of / token-exchange), and this
// caller has none — it authenticated as the application itself, with an API key
// or a client certificate. Configuration, not something a retry fixes: give the
// upstream a credential of its own (static or client_credentials), link an
// account for the application (forwarded), or call this consumer with a token
// from an identity provider.
var ErrUpstreamNeedsCallerToken = errors.New(
	"mcp: this upstream reuses the caller's own token, but the caller authenticated as the application (api key or client certificate) and carries none; " +
		"give the upstream its own credential (static or client_credentials), link an account for the application (forwarded), or call this consumer with an identity-provider token")

var ErrAudienceMismatch = errors.New("mcp: inbound token audience does not match the upstream's expected audience")

type ConsentRequiredError struct {
	Provider string
	Ticket   string
	Path     string
	// Cause names the condition that produced the prompt, as one of the
	// ConsentCause codes. It travels with the refusal because "connect this
	// again" is not a diagnosis: a credential that was never linked, one the
	// vault key can no longer read, a refresh token the provider rejected and a
	// registered client that went missing all reach the user as the same
	// sentence, and telling them apart afterwards took the gateway's own logs.
	//
	// A code, not the log's prose: the prose names internals (an env var, a
	// flushed store) that a tenant's client has no use for.
	Cause string
}

// The conditions that make the gateway ask a user to connect. Stable strings:
// they are what a client reports and what an operator greps for.
const (
	// ConsentCauseNoCredential: this user never linked an account here.
	ConsentCauseNoCredential = "no_credential" // #nosec G101 -- OAuth cause code, not a secret
	// ConsentCauseUndecryptable: the credential is stored but cannot be read
	// with the current vault key.
	ConsentCauseUndecryptable = "credential_undecryptable"
	// ConsentCauseNoRefreshToken: the access token expired and the grant carries
	// nothing to refresh it with.
	ConsentCauseNoRefreshToken = "no_refresh_token"
	// ConsentCauseRefreshRejected: the provider refused the stored refresh token.
	ConsentCauseRefreshRejected = "refresh_rejected"
	// ConsentCauseRefreshAlreadyRejected: the same refresh token was refused
	// before and is not retried until the user reconnects.
	ConsentCauseRefreshAlreadyRejected = "refresh_already_rejected"
	// ConsentCauseCredentialVanished: the credential disappeared mid-refresh.
	ConsentCauseCredentialVanished = "credential_vanished" // #nosec G101 -- OAuth cause code, not a secret
	// ConsentCauseRegisteredClientLost: the dynamically registered OAuth client
	// the grant was issued to is gone, so the token cannot be redeemed.
	ConsentCauseRegisteredClientLost = "registered_client_lost"
	// ConsentCauseCredentialRejected: the upstream refused an access token
	// right after it was refreshed, so the grant itself no longer opens it.
	ConsentCauseCredentialRejected = "credential_rejected" // #nosec G101 -- OAuth cause code, not a secret
	// ConsentCauseGrantClientChanged: the grant was issued to another OAuth
	// client than the one the server presents now, and the provider refuses
	// to refresh it with the new one.
	ConsentCauseGrantClientChanged = "grant_client_changed"
)

func (e *ConsentRequiredError) Error() string {
	return fmt.Sprintf("user consent required to connect provider %q", e.Provider)
}

//go:generate mockery --name=CredentialResolver --dir=. --output=./mocks --filename=mcp_credential_resolver_mock.go --case=underscore --with-expecter
type CredentialResolver interface {
	Apply(ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, target *Target) error
}

type CredentialConnectGateway interface {
	CreateTicket(ctx context.Context, gatewayID ids.GatewayID, principalSub, consumerPath string) (string, error)
	CreateServerTicket(ctx context.Context, gatewayID ids.GatewayID, principalSub, consumerPath, code, instanceID string) (string, error)
	RefreshAuth(ctx context.Context, gatewayID ids.GatewayID, reg *registrydomain.Registry) (*registrydomain.MCPAuth, error)
}

var _ CredentialResolver = (*credentialResolver)(nil)

type credentialRefreshLocker interface {
	AcquireRefreshLock(context.Context, ids.GatewayID, string, string) (func(context.Context) error, error)
}

type credentialRefreshWriter interface {
	UpsertRefreshed(context.Context, *vaultdomain.Credential) error
}

type credentialResolver struct {
	exchanger sts.Exchanger
	vault     vaultdomain.Repository
	connect   CredentialConnectGateway
	provider  appoauth.ProviderClient
	logger    *slog.Logger
	refresh   singleflight.Group
	attempts  sync.Map // gateway|subject|provider → time.Time
	ccFlight  singleflight.Group
	ccCache   sync.Map // key → *ccCacheEntry
	dead      sync.Map // gateway|subject|provider → deadGrant
	// clientChanges holds the servers and clients a client-change refusal
	// was already reported for at ERROR on this replica.
	clientChanges sync.Map // registry id|client id → struct{}
}

type deadGrant struct {
	fingerprint string
	at          time.Time
	// clientChanged marks a grant refused because it was issued to another
	// client than clientID, the server's client at the time.
	clientChanged bool
	clientID      string
}

type ccCacheEntry struct {
	token     string
	expiresAt time.Time
	// fingerprint pins the entry to the registry revision it was minted for, so
	// editing the credential invalidates it without leaving a stale key behind.
	fingerprint string
}

func NewCredentialResolver(
	exchanger sts.Exchanger,
	vault vaultdomain.Repository,
	connect CredentialConnectGateway,
	provider appoauth.ProviderClient,
	logger *slog.Logger,
) CredentialResolver {
	if logger == nil {
		logger = slog.Default()
	}
	return &credentialResolver{
		exchanger: exchanger,
		vault:     vault,
		connect:   connect,
		provider:  provider,
		logger:    logger,
	}
}

const vaultRefreshSkew = 60 * time.Second

const credentialRefreshTimeout = 30 * time.Second
const credentialPersistenceTimeout = 5 * time.Second

const rejectedCredentialRefreshCooldown = 30 * time.Second

// Backstop for a provider that answered invalid_grant spuriously.
const deadGrantRetryInterval = 15 * time.Minute

func (r *credentialResolver) Apply(ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, target *Target) error {
	if err := r.applyAuth(ctx, rc, reg, target); err != nil {
		return err
	}
	return r.applyUserHeaders(ctx, rc, reg, target)
}

func (r *credentialResolver) applyAuth(ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, target *Target) error {
	cfg := reg.MCPTarget.Auth
	if cfg == nil {
		return nil
	}
	switch cfg.Mode {
	case registrydomain.MCPAuthModeNone, registrydomain.MCPAuthModeStatic, "":
		return nil
	case registrydomain.MCPAuthModePassthrough:
		return r.passthrough(ctx, cfg, target)
	case registrydomain.MCPAuthModeExchange:
		return r.exchange(ctx, rc, reg, cfg, target)
	case registrydomain.MCPAuthModeForwarded:
		return r.forwarded(ctx, rc, reg, target)
	case registrydomain.MCPAuthModeClientCredentials:
		return r.clientCredentials(ctx, reg, cfg, target)
	default:
		return fmt.Errorf("mcp: unknown downstream auth mode %q", cfg.Mode)
	}
}

func (r *credentialResolver) passthrough(ctx context.Context, cfg *registrydomain.MCPAuth, target *Target) error {
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil {
		return ErrNoPrincipal
	}
	if principal.RawToken == "" {
		// Authenticated, just not with a token this mode can forward.
		return ErrUpstreamNeedsCallerToken
	}
	if !principal.HasAudience(cfg.ExpectedAudience) {
		return ErrAudienceMismatch
	}
	setAuthorization(target, "Bearer "+principal.RawToken)
	return nil
}

func (r *credentialResolver) exchange(ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, cfg *registrydomain.MCPAuth, target *Target) error {
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil {
		return ErrNoPrincipal
	}
	// Impersonation and delegation are minted from the subject, so a machine
	// caller is fine; on-behalf-of and token-exchange present the caller's own
	// token to the IdP and cannot be served without one.
	if cfg.NeedsCallerToken() && principal.RawToken == "" {
		return ErrUpstreamNeedsCallerToken
	}
	cacheKey := exchangeCacheKey(principal, reg.ID, rc.Consumer.GatewayID, cfg)
	token, err := r.exchanger.Exchange(ctx, principal, rc.Consumer.GatewayID, cfg, cacheKey)
	if err != nil {
		return err
	}
	setAuthorization(target, token.TokenType+" "+token.AccessToken)
	return nil
}

// exchangeCacheKey covers everything the exchanged token depends on. A cached
// token is served before the exchanger checks the pinned identity, so leaving
// out the issuer would hand one IdP's user another's token when subjects
// collide, and leaving out the config would keep serving a token minted for a
// scope or identity the registry no longer has.
func exchangeCacheKey(principal *identity.Principal, registryID ids.RegistryID, gatewayID ids.GatewayID, cfg *registrydomain.MCPAuth) string {
	return strings.Join([]string{
		principal.Issuer, principal.Subject, registryID.String(), gatewayID.String(),
		string(cfg.Pattern), cfg.IdentityID, cfg.Audience, cfg.Actor, cfg.Scope,
	}, "\x00")
}

func (r *credentialResolver) forwarded(ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, target *Target) error {
	cfg := reg.MCPTarget.Auth
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil {
		return ErrNoPrincipal
	}
	gatewayID := rc.Consumer.GatewayID
	// Whose account this is. A shared one belongs to the instance, so every
	// caller reads the same credential and nobody calling can connect it: the
	// admin does, once, on the instance.
	subject := registrydomain.CredentialSubject(reg, principal.Subject)
	cred, err := r.vault.Find(ctx, gatewayID, subject, registrydomain.ForwardedVaultProviderFor(reg, nil))
	if errors.Is(err, vaultdomain.ErrNotFound) {
		return r.consentRequired(ctx, rc, reg, cfg.Provider, subject,
			ConsentCauseNoCredential, "no stored credential for this account and provider")
	}
	if errors.Is(err, vaultdomain.ErrUndecryptable) {
		// The credential exists but the vault key can no longer read it — the
		// user did connect, so "no stored credential" would be a lie and send
		// them round a reconnect loop that only papers over one provider at a
		// time. Name the real cause; reconnecting rewrites it under the current
		// key, but the fix is to stop SERVER_SECRET_KEY from changing.
		return r.consentRequired(ctx, rc, reg, cfg.Provider, subject,
			ConsentCauseUndecryptable,
			"stored credential is undecryptable (SERVER_SECRET_KEY changed since it was saved)")
	}
	if err != nil {
		return err
	}
	if cred.Expired(vaultRefreshSkew) {
		cred, err = r.refreshCredential(ctx, rc, reg, gatewayID, subject, cfg.Provider, "")
		if err != nil {
			return err
		}
	}
	setAuthorization(target, "Bearer "+cred.AccessToken)
	stampAccountRef(ctx, cred.AccountRef)
	return nil
}

// Refresh replaces a forwarded OAuth credential rejected by an upstream.
func (r *credentialResolver) Refresh(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	reg *registrydomain.Registry,
	target *Target,
) error {
	cfg := reg.MCPTarget.Auth
	if cfg == nil || cfg.Mode != registrydomain.MCPAuthModeForwarded {
		return r.refuseRejectedUserHeaders(ctx, rc, reg, target)
	}
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil {
		return ErrNoPrincipal
	}
	rejected := bearerToken(target.Headers["Authorization"])
	cred, err := r.refreshCredential(
		ctx,
		rc,
		reg,
		rc.Consumer.GatewayID,
		registrydomain.CredentialSubject(reg, principal.Subject),
		cfg.Provider,
		rejected,
	)
	if err != nil {
		return err
	}
	setAuthorization(target, "Bearer "+cred.AccessToken)
	stampAccountRef(ctx, cred.AccountRef)
	return nil
}

// RejectRefreshed handles a forwarded credential the upstream refused right
// after it was refreshed. The refresh worked, so the provider still honours
// the grant; the server does not. Its scopes, the account's access or what the
// server requires changed since the person connected, and only a new
// authorization replaces it. The stored credential is marked as needing a
// reconnect, so every view reports it so, and the caller is asked to connect.
// Nil for any other kind of credential: there is nothing to reconnect.
func (r *credentialResolver) RejectRefreshed(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	reg *registrydomain.Registry,
) error {
	if rc == nil || rc.Consumer == nil || reg == nil || reg.MCPTarget == nil {
		return nil
	}
	cfg := reg.MCPTarget.Auth
	if cfg == nil || cfg.Mode != registrydomain.MCPAuthModeForwarded {
		return nil
	}
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil {
		return nil
	}
	subject := registrydomain.CredentialSubject(reg, principal.Subject)
	if cred, err := r.vault.Find(ctx, rc.Consumer.GatewayID, subject, registrydomain.ForwardedVaultProviderFor(reg, nil)); err == nil {
		r.requireReconnect(ctx, cred, cfg.Provider, ConsentCauseCredentialRejected)
	}
	return r.consentRequired(ctx, rc, reg, cfg.Provider, subject,
		ConsentCauseCredentialRejected,
		"upstream rejected the credential right after it was refreshed")
}

// rejectedClient is the error for a refresh whose OAuth client the provider
// refused, when that client is one an administrator entered: the registry's
// own configuration is wrong, which no user can fix by connecting, so it is
// said at ERROR, naming the server. A dynamically registered client is not
// this case: forgetRejectedDynamicClient drops it and a reconnect registers a
// new one.
func (r *credentialResolver) rejectedClient(reg *registrydomain.Registry, gatewayID ids.GatewayID, provider string, err error) error {
	if !errors.Is(err, appoauth.ErrInvalidClient) || reg == nil || reg.MCPTarget == nil || reg.MCPTarget.Auth == nil ||
		reg.MCPTarget.Auth.Registration == registrydomain.RegistrationAuto {
		return nil
	}
	code := invalidClientCode(err)
	r.logger.Error("mcp credentials: the server's OAuth client was rejected; an administrator must update its client ID or secret",
		"registry", reg.Name, "registry_id", reg.ID.String(), "gateway_id", gatewayID.String(),
		"provider", provider, "oauth_error", code)
	return &OAuthClientRejectedError{Server: inventoryServerName(reg), Code: code, Err: err}
}

func invalidClientCode(err error) string {
	var invalid *appoauth.InvalidClientError
	if errors.As(err, &invalid) && invalid.Code != "" {
		return invalid.Code
	}
	return "invalid_client"
}

// grantIssuedToAnotherClient reports a refresh the provider refused for its
// client when the grant names a different administrator-entered client than
// the one presented. A grant that names no client predates the field and is
// not judged: the refusal stays the administrator's.
func grantIssuedToAnotherClient(reg *registrydomain.Registry, cred *vaultdomain.Credential, presented *registrydomain.MCPAuth, err error) bool {
	if !errors.Is(err, appoauth.ErrInvalidClient) || cred == nil || presented == nil || cred.OAuthClientID == "" {
		return false
	}
	auth := reg.ForwardedAuth()
	if auth == nil || auth.Registration == registrydomain.RegistrationAuto {
		return false
	}
	return cred.OAuthClientID != presented.ClientID
}

// reportClientChange logs the administrator ERROR once per server and client
// on this replica. A mistyped new client ID refuses every older grant this
// way, and a reconnect can stop on the provider's own page before any callback
// would report it.
func (r *credentialResolver) reportClientChange(reg *registrydomain.Registry, gatewayID ids.GatewayID, provider, clientID string, err error) {
	if _, seen := r.clientChanges.LoadOrStore(reg.ID.String()+"|"+clientID, struct{}{}); seen {
		return
	}
	r.logger.Error("mcp credentials: the server's OAuth client was rejected for a grant issued to its previous client; people reconnect, and an administrator checks the client ID if reconnecting fails",
		"registry", reg.Name, "registry_id", reg.ID.String(), "gateway_id", gatewayID.String(),
		"provider", provider, "oauth_error", invalidClientCode(err))
}

func (r *credentialResolver) forgetRejectedDynamicClient(
	ctx context.Context,
	gatewayID ids.GatewayID,
	reg *registrydomain.Registry,
	clientID, slot string,
	cause error,
) {
	if r == nil || r.connect == nil || clientID == "" || !errors.Is(cause, appoauth.ErrInvalidClient) {
		return
	}
	auth := reg.ForwardedAuth()
	if auth == nil || auth.Registration != registrydomain.RegistrationAuto {
		return
	}
	dropper, ok := r.connect.(appoauth.RegisteredClientDropper)
	if !ok {
		return
	}
	if err := dropper.DropRegisteredClient(ctx, gatewayID, reg, clientID, slot); err != nil {
		r.logger.Warn("mcp credentials: failed to drop a dynamic client the authorization server rejected",
			"error", err, "gateway_id", gatewayID.String(), "provider", auth.Provider)
	}
}

func (r *credentialResolver) refreshCredential(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	reg *registrydomain.Registry,
	gatewayID ids.GatewayID,
	subject, provider, rejectedAccessToken string,
) (*vaultdomain.Credential, error) {
	// The credential is keyed by the instance's upstream resource, not by the
	// provider name: two instances of one catalog code pointing at different
	// deployments hold different credentials, and the guards around a refresh
	// (singleflight, cooldown, dead grant) have to divide the same way.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vaultProvider := registrydomain.ForwardedVaultProviderFor(reg, nil)
	key := gatewayID.String() + "|" + subject + "|" + vaultProvider
	result := r.refresh.DoChan(key, func() (any, error) {
		// A caller disconnect must not abandon a rotating grant shared by other callers.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), credentialRefreshTimeout)
		defer cancel()
		if locker, ok := r.vault.(credentialRefreshLocker); ok {
			unlock, err := locker.AcquireRefreshLock(ctx, gatewayID, subject, vaultProvider)
			if err != nil {
				return nil, err
			}
			defer func() {
				releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), credentialPersistenceTimeout)
				defer releaseCancel()
				if err := unlock(releaseCtx); err != nil {
					r.logger.Warn("mcp credentials: failed to release refresh lock", "error", err)
				}
			}()
		}
		cred, err := r.vault.Find(ctx, gatewayID, subject, vaultProvider)
		if err != nil {
			return nil, err
		}
		if rejectedAccessToken == "" && !cred.Expired(vaultRefreshSkew) {
			return cred, nil
		}
		if rejectedAccessToken != "" && cred.AccessToken != rejectedAccessToken {
			return cred, nil
		}
		if cred.RefreshToken == "" {
			return nil, errGrantExhausted
		}
		if rejectedAccessToken != "" {
			if value, ok := r.attempts.Load(key); ok {
				attemptedAt, valid := value.(time.Time)
				if valid && time.Since(attemptedAt) < rejectedCredentialRefreshCooldown {
					return nil, errCredentialRefreshThrottled
				}
				r.attempts.Delete(key)
			}
		}
		// A rejected grant recovers on reconnect, never on retry; replaying it only amplifies.
		if refused := r.deadGrantRefusal(key, cred.RefreshToken, reg); refused != nil {
			return nil, refused
		}
		refreshCfg, err := r.connect.RefreshAuth(ctx, gatewayID, reg)
		if err != nil {
			if errors.Is(err, appoauth.ErrNoRegisteredClient) {
				r.requireReconnect(ctx, cred, provider, ConsentCauseRegisteredClientLost)
			}
			return nil, err
		}
		fresh, err := r.provider.Refresh(ctx, refreshCfg, cred.RefreshToken)
		if err != nil {
			r.forgetRejectedDynamicClient(ctx, gatewayID, reg, refreshCfg.ClientID, refreshCfg.ClientSlot, err)
			// The grant is kept: it works again if the server's client is set
			// back to the one that issued it.
			if grantIssuedToAnotherClient(reg, cred, refreshCfg, err) {
				r.logger.Warn("mcp credentials: the grant was issued to another OAuth client than the server's current one; a new authorization replaces it",
					"registry", reg.Name, "registry_id", reg.ID.String(),
					"provider", provider, "credential_scope", vaultProvider,
					"principal_ref", logref.Opaque(subject), "gateway_id", gatewayID.String(),
					"oauth_error", invalidClientCode(err))
				r.reportClientChange(reg, gatewayID, provider, configuredClientID(reg), err)
				r.markGrantClientChanged(key, cred.RefreshToken, configuredClientID(reg))
				return nil, errGrantClientChanged
			}
			if rejected := r.rejectedClient(reg, gatewayID, provider, err); rejected != nil {
				return nil, rejected
			}
			// Providers that rotate refresh tokens (Notion, and OAuth 2.1 in
			// general) invalidate the previous one on every refresh, and
			// singleflight only dedupes within this process. A sibling replica
			// may therefore have rotated the token between our read and this
			// call, which the provider reports as invalid_grant. Re-read before
			// giving up: if the stored credential is usable again the peer's
			// refresh succeeded and there is nothing for the user to consent to.
			if errors.Is(err, appoauth.ErrInvalidGrant) {
				latest, findErr := r.vault.Find(ctx, gatewayID, subject, vaultProvider)
				peerRefreshed := findErr == nil && ((rejectedAccessToken != "" &&
					latest.AccessToken != rejectedAccessToken) ||
					(rejectedAccessToken == "" && !latest.Expired(vaultRefreshSkew)))
				if peerRefreshed {
					r.logger.Info("mcp credentials: refresh raced a concurrent rotation; reusing the credential stored by the peer",
						"provider", provider, "credential_scope", vaultProvider,
						"principal_ref", logref.Opaque(subject), "gateway_id", gatewayID.String())
					return latest, nil
				}
				r.markGrantDead(key, cred.RefreshToken)
				r.requireReconnect(ctx, cred, provider, ConsentCauseRefreshRejected)
			}
			return nil, err
		}
		refreshed := *cred
		cred = &refreshed
		previousRefreshToken := cred.RefreshToken
		if cred.OAuthClientID == "" && refreshCfg != nil {
			cred.OAuthClientID = refreshCfg.ClientID
		}
		cred.AccessToken = fresh.AccessToken
		if fresh.RefreshToken != "" {
			cred.RefreshToken = fresh.RefreshToken
		}
		cred.ExpiresAt = fresh.ExpiresAt
		if err := r.persistRefreshed(ctx, cred); err != nil {
			r.logger.Error("mcp credentials: failed to persist refreshed credential",
				"provider", provider, "subject", subject, "gateway_id", gatewayID.String(),
				"from", grantFingerprint(previousRefreshToken), "to", grantFingerprint(cred.RefreshToken),
				"error", err,
				"context_error", ctx.Err(),
				"canceled", errors.Is(err, context.Canceled),
				"deadline_exceeded", errors.Is(err, context.DeadlineExceeded),
				"error_type", fmt.Sprintf("%T", err))
			return nil, err
		}
		r.dead.Delete(key)
		// Divergent outputs for the same input help identify concurrent refreshes.
		r.logger.Info("mcp credentials: refresh token rotated",
			"provider", provider,
			"credential_scope", vaultProvider,
			"subject", subject,
			"gateway_id", gatewayID.String(),
			"from", grantFingerprint(previousRefreshToken),
			"to", grantFingerprint(cred.RefreshToken),
			"rotated", fresh.RefreshToken != "")
		if rejectedAccessToken != "" {
			r.attempts.Store(key, time.Now())
		}
		return cred, nil
	})
	var v any
	var err error
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case completed := <-result:
		v, err = completed.Val, completed.Err
	}
	if err != nil {
		switch {
		case errors.Is(err, errGrantExhausted):
			return nil, r.consentRequired(ctx, rc, reg, provider, subject,
				ConsentCauseNoRefreshToken,
				"stored grant carries no refresh token and the access token expired")
		case errors.Is(err, appoauth.ErrInvalidGrant):
			var diagnostic *appoauth.InvalidGrantError
			var attrs []any
			if errors.As(err, &diagnostic) {
				attrs = append(attrs, "oauth_error", diagnostic.Code, "oauth_error_description", diagnostic.Description)
			}
			return nil, r.consentRequired(ctx, rc, reg, provider, subject,
				ConsentCauseRefreshRejected,
				"provider rejected the stored refresh token", attrs...)
		case errors.Is(err, errGrantClientChanged):
			return nil, r.consentRequired(ctx, rc, reg, provider, subject,
				ConsentCauseGrantClientChanged,
				"stored grant was issued to another OAuth client than the server's current one")
		case errors.Is(err, errGrantRejected):
			return nil, r.consentRequired(ctx, rc, reg, provider, subject,
				ConsentCauseRefreshAlreadyRejected,
				"stored refresh token was already rejected; not retried until the user reconnects")
		case errors.Is(err, vaultdomain.ErrNotFound):
			return nil, r.consentRequired(ctx, rc, reg, provider, subject,
				ConsentCauseCredentialVanished,
				"stored credential vanished while refreshing")
		case errors.Is(err, appoauth.ErrNoRegisteredClient):
			// The DCR client the refresh token was issued to is gone from the
			// store. The token cannot be redeemed without it, so this is a
			// consent case — reconnecting re-registers the client — not an
			// unreachable upstream to be skipped in silence.
			return nil, r.consentRequired(ctx, rc, reg, provider, subject,
				ConsentCauseRegisteredClientLost,
				"dynamically registered client was lost (store flushed?); reconnect re-registers it")
		}
		return nil, err
	}
	cred, ok := v.(*vaultdomain.Credential)
	if !ok {
		return nil, errors.New("mcp credentials: unexpected singleflight result type")
	}
	return cred, nil
}

func (r *credentialResolver) persistRefreshed(ctx context.Context, cred *vaultdomain.Credential) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), credentialPersistenceTimeout)
	defer cancel()
	if writer, ok := r.vault.(credentialRefreshWriter); ok {
		return writer.UpsertRefreshed(ctx, cred)
	}
	return r.vault.Upsert(ctx, cred)
}

// The dead-grant marker is per replica; the status views and the other
// replicas only read the vault. Best effort: the caller gets the consent
// prompt either way, and a reconnect racing this wins.
func (r *credentialResolver) requireReconnect(ctx context.Context, cred *vaultdomain.Credential, provider, cause string) {
	requirer, ok := r.vault.(vaultdomain.ReconnectRequirer)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), credentialPersistenceTimeout)
	defer cancel()
	attrs := []any{
		"provider", provider,
		"credential_scope", cred.Provider,
		"principal_ref", logref.Opaque(cred.PrincipalSub),
		"gateway_id", cred.GatewayID.String(),
		"cause", cause,
	}
	switch err := requirer.RequireReconnect(ctx, cred); {
	case err == nil:
		r.logger.Info("mcp credentials: stored credential marked as needing a reconnect", attrs...)
	case errors.Is(err, vaultdomain.ErrCredentialChanged):
		r.logger.Info("mcp credentials: stored credential changed since it was read; not marked as needing a reconnect", attrs...)
	default:
		r.logger.Warn("mcp credentials: failed to mark stored credential as needing a reconnect", append(attrs, "error", err)...)
	}
}

// deadGrantRefusal is the error a marked grant answers with, or nil when there
// is no marker or it went stale.
func (r *credentialResolver) deadGrantRefusal(key, refreshToken string, reg *registrydomain.Registry) error {
	value, ok := r.dead.Load(key)
	if !ok {
		return nil
	}
	marker, valid := value.(deadGrant)
	if !valid {
		return nil
	}
	if time.Since(marker.at) >= deadGrantRetryInterval {
		r.dead.Delete(key)
		return nil
	}
	// A different token means the account was reconnected, so the marker is stale.
	if marker.fingerprint != grantFingerprint(refreshToken) {
		r.dead.Delete(key)
		return nil
	}
	if !marker.clientChanged {
		return errGrantRejected
	}
	// The server's client was changed again, maybe back to the one that
	// issued the grant: the provider has to be asked.
	if marker.clientID != configuredClientID(reg) {
		r.dead.Delete(key)
		return nil
	}
	return errGrantClientChanged
}

func (r *credentialResolver) markGrantDead(key, refreshToken string) {
	r.dead.Store(key, deadGrant{fingerprint: grantFingerprint(refreshToken), at: time.Now()})
}

func (r *credentialResolver) markGrantClientChanged(key, refreshToken, clientID string) {
	r.dead.Store(key, deadGrant{fingerprint: grantFingerprint(refreshToken), at: time.Now(), clientChanged: true, clientID: clientID})
}

func configuredClientID(reg *registrydomain.Registry) string {
	auth := reg.ForwardedAuth()
	if auth == nil {
		return ""
	}
	return strings.TrimSpace(auth.ClientID)
}

// Fingerprinted so markers and logs never hold the refresh token itself.
func grantFingerprint(refreshToken string) string {
	if refreshToken == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(refreshToken))
	return hex.EncodeToString(sum[:4])
}

var errGrantExhausted = errors.New("mcp credentials: stored grant cannot be refreshed")

var errGrantRejected = errors.New("mcp credentials: stored refresh token was already rejected by the provider")

var errGrantClientChanged = errors.New("mcp credentials: stored grant was issued to another OAuth client")

var errCredentialRefreshUnsupported = errors.New("mcp credentials: auth mode cannot refresh after an upstream rejection")

var errCredentialRefreshThrottled = errors.New("mcp credentials: rejected credential was refreshed too recently")

// resolveProbeKey marks a discovery that is only classifying a tool name, not
// asking the user to connect. Consent still fails the dial; it just does not
// mint a ticket.
type resolveProbeKey struct{}

func withResolveProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, resolveProbeKey{}, true)
}

func resolveProbe(ctx context.Context) bool {
	probed, _ := ctx.Value(resolveProbeKey{}).(bool)
	return probed
}

// consentRequired is the single funnel through which a downstream call asks the
// user to (re)connect a provider. The reason is logged so an unexpected consent
// prompt can be traced to the condition that produced it instead of being
// guessed at from the client-side error alone.
func (r *credentialResolver) consentRequired(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	reg *registrydomain.Registry,
	provider, principalSub, cause, reason string,
	diagnostics ...any,
) error {
	attrs := []any{
		"provider", provider,
		"principal_ref", logref.Opaque(principalSub),
		"gateway_id", rc.Consumer.GatewayID.String(),
		"cause", cause,
		"reason", reason,
	}
	r.logger.Info("mcp credentials: user consent required", append(attrs, diagnostics...)...)
	// The account belongs to the instance, not to whoever is calling. A connect
	// link here would let any caller bind the account every other caller rides
	// on, so the refusal names the admin instead.
	if reg.ForwardedAuth().Shared() {
		return &ApplicationNotConnectedError{Provider: provider, Registry: registryLabelFor(reg), Shared: true}
	}
	// A request running as the application itself has no person behind it:
	// nobody can complete a consent page, so it is told what is missing and who
	// fixes it rather than handed a ticket it cannot redeem. Read from the
	// principal, because the same application serves a person on one request and
	// nobody on the next.
	if principalSub == consumerdomain.AppSubject(rc.Consumer.ID) {
		return &ApplicationNotConnectedError{Provider: provider, Registry: registryLabelFor(reg)}
	}
	consumerPath := appconsumer.MCPPath(rc.Consumer.Slug)
	// A resolve probe is deciding whether some other name could be this
	// server's. The answer is still "consent required", but the caller will
	// discard it unless this server owns the name, and the owning path does
	// not probe — so minting a ticket here would hand out a connect link
	// nobody is going to see.
	if resolveProbe(ctx) {
		return &ConsentRequiredError{Provider: provider, Path: consumerPath, Cause: cause}
	}
	var ticket string
	var err error
	if code := storeServerCode(rc, reg); code != "" {
		// Pin the ticket to the persisted shelf. An empty id is read as the
		// first row of the code, so a tools/call on one instance would open
		// Connect for another instance of the same server.
		ticket, err = r.connect.CreateServerTicket(ctx, rc.Consumer.GatewayID, principalSub, consumerPath, code, storeConnectInstanceID(reg))
	} else {
		ticket, err = r.connect.CreateTicket(ctx, rc.Consumer.GatewayID, principalSub, consumerPath)
	}
	if err != nil {
		return err
	}
	return &ConsentRequiredError{Provider: provider, Ticket: ticket, Path: consumerPath, Cause: cause}
}

// storeServerCode is the Store code a connect ticket for reg names: the
// catalog code, or for a custom server the code its shelf registry is listed
// under, so the connect page attaches that server and shows its form.
func storeServerCode(rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry) string {
	if rc == nil || !consumerdomain.IsStoreConsumer(rc.Consumer) || reg == nil || reg.MCPTarget == nil {
		return ""
	}
	if code := strings.TrimSpace(reg.MCPTarget.Code); code != "" {
		return code
	}
	if reg.MCPTarget.Origin == registrydomain.MCPOriginPending {
		return ""
	}
	return registrydomain.CustomStoreCode(reg.ScopeKey())
}

// storeConnectInstanceID is the registry id the connect page can resolve.
// A per-install clone's own id is the installation row; ScopeKey names the
// shelf (InstanceOf when set, otherwise ID). A pending stand-in has no
// persisted registry yet, so the ticket stays unpinned.
func storeConnectInstanceID(reg *registrydomain.Registry) string {
	if reg == nil || reg.MCPTarget == nil || reg.MCPTarget.Origin == registrydomain.MCPOriginPending {
		return ""
	}
	if id := reg.ScopeKey(); !id.IsNil() {
		return id.String()
	}
	return ""
}

func (r *credentialResolver) clientCredentials(
	ctx context.Context,
	reg *registrydomain.Registry,
	cfg *registrydomain.MCPAuth,
	target *Target,
) error {
	if r.provider == nil {
		return errors.New("mcp: client_credentials requires an OAuth provider client")
	}
	// Keyed by registry id alone so the map stays bounded by the number of MCP
	// registries; a credential edit overwrites its entry instead of adding one.
	key := reg.ID.String()
	fingerprint := ccFingerprint(reg)
	if cached, ok := r.cachedCCToken(key, fingerprint); ok {
		setAuthorization(target, "Bearer "+cached.token)
		return nil
	}
	v, err, _ := r.ccFlight.Do(key+"|"+fingerprint, func() (any, error) {
		if cached, ok := r.cachedCCToken(key, fingerprint); ok {
			return cached, nil
		}
		tok, err := r.provider.ClientCredentials(ctx, cfg)
		if err != nil {
			return nil, err
		}
		if tok.AccessToken == "" {
			return nil, errors.New("mcp: client_credentials returned empty access token")
		}
		expiresAt := tok.ExpiresAt
		if expiresAt.IsZero() {
			expiresAt = time.Now().Add(defaultCCTokenTTL)
		}
		cached := &ccCacheEntry{token: tok.AccessToken, expiresAt: expiresAt, fingerprint: fingerprint}
		r.ccCache.Store(key, cached)
		return cached, nil
	})
	if err != nil {
		return err
	}
	cached, ok := v.(*ccCacheEntry)
	if !ok {
		return errors.New("mcp credentials: unexpected singleflight result type")
	}
	setAuthorization(target, "Bearer "+cached.token)
	return nil
}

const defaultCCTokenTTL = time.Hour

func (r *credentialResolver) cachedCCToken(key, fingerprint string) (*ccCacheEntry, bool) {
	v, ok := r.ccCache.Load(key)
	if !ok {
		return nil, false
	}
	cached, ok := v.(*ccCacheEntry)
	if !ok || cached.fingerprint != fingerprint {
		return nil, false
	}
	if !time.Now().Before(cached.expiresAt.Add(-vaultRefreshSkew)) {
		return nil, false
	}
	return cached, true
}

func ccFingerprint(reg *registrydomain.Registry) string {
	return reg.UpdatedAt.UTC().Format(time.RFC3339Nano)
}

func setAuthorization(target *Target, value string) {
	if target.Headers == nil {
		target.Headers = map[string]string{}
	}
	target.Headers["Authorization"] = value
}

func stampAccountRef(ctx context.Context, accountRef string) {
	if accountRef == "" {
		return
	}
	if span := trace.SpanFromContext(ctx); span != nil {
		span.SetMCPAccountRef(accountRef)
	}
}

func bearerToken(authorization string) string {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authorization), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// registryLabelFor names the server in a refusal the way an administrator sees
// it in Routing, falling back to nothing when the registry is unnamed.
func registryLabelFor(reg *registrydomain.Registry) string {
	if reg == nil {
		return ""
	}
	return strings.TrimSpace(reg.Name)
}
