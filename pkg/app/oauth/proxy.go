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

package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/secretref"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	appsts "github.com/NeuralTrust/TrustGate/pkg/app/identity/sts"
	"github.com/NeuralTrust/TrustGate/pkg/common/strutil"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/infra/netguard"
	"github.com/golang-jwt/jwt/v5"
)

var _ AuthProxy = (*authProxy)(nil)

type authProxy struct {
	credentials appauth.CredentialFinder
	paths       appconsumer.PathResolver
	store       FlowStore
	idp         *idpTransport
	chainer     ConsentChainer
	signer      appsts.TokenSigner
	userinfo    UserInfoClient
	// verifier checks the platform token returned by the built-in default
	// identity provider before any claim in it is trusted. Nil means the
	// claims are read unverified (logged once).
	verifier appauth.JWTVerifier
	// defaultIdPSessionMaxAge is the absolute lifetime of a session brokered
	// through the built-in default identity provider. Zero (the default) means
	// none: the session is renewed by use, see sessionIdleLifetime.
	defaultIdPSessionMaxAge time.Duration
	// snapshotRevocations is the marker from the config snapshot this process
	// is serving. Nil on a process that has no snapshot. The Redis marker and
	// this one are both consulted; the later instant wins.
	snapshotRevocations SnapshotRevocations
	// clients looks up the confidential clients admins register per gateway.
	// Nil refuses every such client id.
	clients oauthclientdomain.Finder
	now     func() time.Time
}

// operatorSessionLifetime is the absolute lifetime of a session brokered
// through an operator-configured identity provider. It matches the previous
// store TTL, but is now fixed at login instead of sliding on every refresh.
const operatorSessionLifetime = 30 * 24 * time.Hour

// sessionIdleLifetime is how long a session with no absolute lifetime survives
// without a refresh. Every refresh moves its deadline this far ahead, so an MCP
// client in use (Claude, Cursor) is never sent back to sign in, while one left
// unused for this long is. Its org, groups and store_access are the login
// snapshot for as long as it lives.
const sessionIdleLifetime = 30 * 24 * time.Hour

// ProxyOption tunes an AuthProxy beyond its required collaborators.
type ProxyOption func(*authProxy)

// WithIdPTokenVerifier verifies the access token the built-in default identity
// provider returns at callback (signature against its JWKS, issuer, audience,
// expiry) before the subject, org, groups or store_access claims are trusted.
func WithIdPTokenVerifier(v appauth.JWTVerifier) ProxyOption {
	return func(p *authProxy) { p.verifier = v }
}

// WithDefaultIdPSessionMaxAge bounds the absolute lifetime of sessions
// brokered through the built-in default identity provider: past it, a refresh
// is refused and the client signs in again. Non-positive values leave them
// without one.
func WithDefaultIdPSessionMaxAge(d time.Duration) ProxyOption {
	return func(p *authProxy) {
		if d > 0 {
			p.defaultIdPSessionMaxAge = d
		}
	}
}

// WithSnapshotRevocations consults the config snapshot's revocation marker as
// well as the Redis marker. The later instant wins. A nil lookup leaves the
// Redis marker as the only one.
func WithSnapshotRevocations(r SnapshotRevocations) ProxyOption {
	return func(p *authProxy) {
		if r != nil {
			p.snapshotRevocations = r
		}
	}
}

func NewAuthProxy(
	credentials appauth.CredentialFinder,
	paths appconsumer.PathResolver,
	client *http.Client,
	store FlowStore,
	chainer ConsentChainer,
	signer appsts.TokenSigner,
	userinfo UserInfoClient,
	opts ...ProxyOption,
) AuthProxy {
	if client == nil {
		client = netguard.NewHTTPClient(15 * time.Second)
	}
	meta := &metadataService{credentials: credentials, client: client, asCache: map[string]asCacheEntry{}}
	p := &authProxy{
		credentials: credentials,
		paths:       paths,
		store:       store,
		idp:         newIDPTransport(client, meta),
		chainer:     chainer,
		signer:      signer,
		userinfo:    userinfo,
		now:         time.Now,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *authProxy) Authorize(ctx context.Context, baseURL string, req AuthorizeRequest) (AuthorizeResult, error) {
	if req.ResponseType != "code" {
		return AuthorizeResult{}, oauthErr("unsupported_response_type", "only response_type=code is supported")
	}
	if req.RedirectURI == "" {
		return AuthorizeResult{}, oauthErr("invalid_request", "redirect_uri is required")
	}
	if req.CodeChallenge == "" || (req.CodeChallengeMethod != "" && req.CodeChallengeMethod != "S256") {
		return AuthorizeResult{}, oauthErr("invalid_request", "PKCE with code_challenge_method=S256 is required")
	}
	// The redirect_uri is only trustworthy once it has been checked against the
	// client, so that check comes before anything else that can fail: from here
	// on a protocol error can be reported to the client instead of rendered
	// here, where an agent waiting on its callback would never read it.
	if oauthclientdomain.IsClientID(req.ClientID) {
		checked, err := p.authorizeConfidential(ctx, baseURL, req)
		if err != nil {
			return AuthorizeResult{}, err
		}
		req = checked
	} else if err := p.validateClientRedirect(ctx, req.ClientID, req.RedirectURI); err != nil {
		return AuthorizeResult{}, err
	}
	auth, err := p.authForResource(ctx, req.Resource)
	if err != nil {
		return authorizeFailure(req, err)
	}
	// The platform-wide default identity provider — the one that fronts the
	// synthetic MCP Store and any consumer with no oauth2 of its own — carries no
	// gateway of its own, so it arrives with a nil GatewayID. Bind it to the
	// addressed gateway (resolved from the request host) so the session minted at
	// callback stamps that gateway into its gwid claim. Clone to avoid mutating
	// the shared singleton auth record.
	//
	// Without a gateway there is nothing to bind to, and this used to carry on
	// regardless: the login succeeded, the token came back 200, and the session
	// went out stamped with the zero gateway id — which the MCP plane then
	// refused with an opaque 401 the client retried forever. Refusing here costs
	// the same login and says why, on the screen the user is already looking at.
	if auth.GatewayID.IsNil() {
		gw, ok := appgateway.FromContext(ctx)
		switch {
		case ok:
			bound := *auth
			bound.GatewayID = gw.ID
			auth = &bound
		case appauth.IsDefaultIdP(auth):
			// Only the default IdP is unusable without this: the MCP plane reads
			// its session's gwid to decide which gateway the caller reached, and
			// a gateway's own oauth2 auth answers that from its own record.
			return authorizeFailure(req, oauthErr("invalid_request",
				"this host does not address a gateway; check the MCP server URL"))
		}
	}
	cfg := auth.Config.OAuth2
	ctx = netguard.TrustedIf(ctx, cfg.Trusted)
	endpoints, err := p.idp.endpoints(ctx, cfg)
	if err != nil {
		return AuthorizeResult{}, err
	}

	state, err := randomToken()
	if err != nil {
		return AuthorizeResult{}, err
	}
	verifier, err := randomToken()
	if err != nil {
		return AuthorizeResult{}, err
	}
	pending := PendingAuthorization{
		ClientID:            req.ClientID,
		RedirectURI:         req.RedirectURI,
		State:               req.State,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: "S256",
		Scope:               req.Scope,
		CodeVerifier:        verifier,
		Resource:            req.Resource,
		AuthID:              auth.ID.String(),
		GatewayID:           auth.GatewayID.String(),
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", baseURL+CallbackPath)
	q.Set("state", state)
	q.Set("code_challenge", s256(verifier))
	q.Set("code_challenge_method", "S256")
	if scope := upstreamScopes(cfg, req.Scope); scope != "" {
		q.Set("scope", scope)
	}
	// For the platform-wide default IdP, tell the app which tenant and which
	// gateway this login is for — the addressed gateway's owning team and its id —
	// so it mints the session's org claim for that tenant instead of the user's
	// active org and resolves the per-principal Store access policy for THIS
	// gateway (policies are gateway-scoped). The app verifies the user's
	// membership and that the gateway belongs to the tenant before honouring
	// either; the callback then refuses a token minted for another gateway. An
	// operator's own oauth2 IdP is already gateway-scoped and needs no hint.
	if appauth.IsDefaultIdP(auth) {
		if gw, ok := appgateway.FromContext(ctx); ok {
			if tenant := gw.TenantID(); tenant != "" {
				q.Set("org", tenant)
			}
			if !gw.ID.IsNil() {
				q.Set("gateway", gw.ID.String())
			}
		}
	}
	pending.AuthorizeURL = endpoints.authorize + "?" + q.Encode()
	if err := p.store.SavePending(ctx, state, pending); err != nil {
		return AuthorizeResult{}, fmt.Errorf("oauth: park authorization: %w", err)
	}
	return AuthorizeResult{Location: pending.AuthorizeURL, ConsentState: state}, nil
}

// authorizeFailure turns a rejected authorization into a redirect back to the
// client, as RFC 6749 §4.1.2.1 requires once the redirect_uri is validated.
// Anything that is not a protocol error is a fault on this side and is left to
// the caller to render.
func authorizeFailure(req AuthorizeRequest, err error) (AuthorizeResult, error) {
	var oe *OAuthError
	if !errors.As(err, &oe) {
		return AuthorizeResult{}, err
	}
	return AuthorizeResult{Location: clientRedirect(req.RedirectURI, url.Values{
		"error":             {oe.Code},
		"error_description": {oe.Description},
	}, req.State)}, nil
}

// Approve releases an authorization parked by Authorize and returns the
// identity provider redirect it was waiting on. The pending entry stays parked
// for the callback.
func (p *authProxy) Approve(ctx context.Context, state string) (string, error) {
	pending, err := p.store.TakePending(ctx, state)
	if err != nil {
		return "", fmt.Errorf("oauth: load pending authorization: %w", err)
	}
	if pending == nil || pending.AuthorizeURL == "" {
		return "", oauthErr("invalid_request", "unknown or expired authorization request")
	}
	pending.Approved = true
	if err := p.store.SavePending(ctx, state, *pending); err != nil {
		return "", fmt.Errorf("oauth: park authorization: %w", err)
	}
	return pending.AuthorizeURL, nil
}

// Deny abandons a parked authorization and returns the client redirect that
// reports the refusal.
func (p *authProxy) Deny(ctx context.Context, state string) (string, error) {
	pending, err := p.store.TakePending(ctx, state)
	if err != nil {
		return "", fmt.Errorf("oauth: load pending authorization: %w", err)
	}
	if pending == nil {
		return "", oauthErr("invalid_request", "unknown or expired authorization request")
	}
	return clientRedirect(pending.RedirectURI, url.Values{
		"error":             {"access_denied"},
		"error_description": {"the user did not grant access"},
	}, pending.State), nil
}

func (p *authProxy) Callback(ctx context.Context, baseURL, state, code, idpErr, idpErrDesc string) (string, error) {
	pending, err := p.store.TakePending(ctx, state)
	if err != nil {
		return "", fmt.Errorf("oauth: load pending authorization: %w", err)
	}
	if pending == nil {
		return "", oauthErr("invalid_request", "unknown or expired authorization request")
	}
	if !pending.Approved {
		return "", oauthErr("access_denied", "authorization request was not approved")
	}
	if idpErr != "" {
		return clientRedirect(pending.RedirectURI, url.Values{
			"error":             {idpErr},
			"error_description": {idpErrDesc},
		}, pending.State), nil
	}

	auth, err := p.pendingAuth(ctx, pending)
	if err != nil {
		return "", err
	}
	cfg := auth.Config.OAuth2
	// The built-in default identity provider is platform-wide and carries no
	// gateway of its own (its auth record is a shared singleton, so it must not
	// be mutated); the addressed gateway was captured at authorize time. Resolve
	// it once here for both the minted session and the consent detour.
	effectiveGatewayID := auth.GatewayID
	if pending.GatewayID != "" {
		if gw, perr := ids.Parse[ids.GatewayKind](pending.GatewayID); perr == nil {
			effectiveGatewayID = gw
		}
	}
	ctx = netguard.TrustedIf(ctx, cfg.Trusted)
	endpoints, err := p.idp.endpoints(ctx, cfg)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", baseURL+CallbackPath)
	form.Set("client_id", cfg.ClientID)
	form.Set("code_verifier", pending.CodeVerifier)
	if secret := secretref.Literal(cfg.ClientSecret); secret != "" {
		form.Set("client_secret", secret)
	}
	token, err := p.idp.tokenCall(ctx, endpoints.token, form)
	if err != nil {
		return "", err
	}
	// The platform token decides who the session is for and what it may reach
	// (org, groups, store_access). Verify it before reading a single claim.
	verified, err := p.verifiedPlatformClaims(ctx, auth, token)
	if err != nil {
		return "", err
	}
	// A token minted for another gateway of the same tenant carries that
	// gateway's Store access decision, not this one's: refuse it. (A user could
	// otherwise edit the gateway hint mid-login to borrow a laxer policy.)
	if err := checkTokenGateway(verified, token, effectiveGatewayID); err != nil {
		return "", err
	}
	if pending.BrowserSignIn {
		return p.finishBrowserSignIn(ctx, pending, auth, verified, token, effectiveGatewayID.String())
	}

	gwCode, err := randomToken()
	if err != nil {
		return "", err
	}
	grant := CodeGrant{
		ClientID:      pending.ClientID,
		RedirectURI:   pending.RedirectURI,
		CodeChallenge: pending.CodeChallenge,
		Token:         token,
	}
	var capturedSubject string
	if cfg.SessionMode {
		var sub string
		if verified != nil {
			sub = subjectFromClaims(jwt.MapClaims(verified), cfg.SubjectClaim)
			grant.Email = identity.EmailFromClaims(verified)
			grant.Org = orgFromClaims(verified)
			grant.Groups = groupsFromClaims(verified)
			grant.StoreAccess = storeAccessFromClaims(verified)
		} else {
			captured, captureErr := p.captureSubject(ctx, cfg, token)
			if captureErr != nil {
				return "", captureErr
			}
			sub = captured
			grant.Email = emailFromToken(token)
			grant.Org = orgFromToken(token)
			grant.Groups = groupsFromToken(token)
			grant.StoreAccess = storeAccessFromToken(token)
		}
		if sub == "" {
			return "", oauthErr("access_denied", "could not determine subject from identity provider")
		}
		capturedSubject = sub
		grant.Subject = sub
		grant.AuthID = auth.ID.String()
		grant.GatewayID = effectiveGatewayID.String()
		grant.Audiences = cfg.Audiences
		grant.Scopes = grantedScopes(token, pending.Scope)
		grant.SessionMode = true
		grant.IssuedAt = p.now()
	}
	if err := p.store.SaveCode(ctx, gwCode, grant); err != nil {
		return "", fmt.Errorf("oauth: store code grant: %w", err)
	}
	resume := clientRedirect(pending.RedirectURI, url.Values{"code": {gwCode}}, pending.State)
	if detour := p.consentDetour(ctx, baseURL, effectiveGatewayID, pending.Resource, capturedSubject, token, resume); detour != "" {
		return detour, nil
	}
	return resume, nil
}

func (p *authProxy) consentDetour(ctx context.Context, baseURL string, gatewayID ids.GatewayID, resource, subject string, token map[string]any, resume string) string {
	if p.chainer == nil {
		return ""
	}
	sub := subject
	if sub == "" {
		sub = subjectFromToken(token)
	}
	if sub == "" {
		slog.Warn("oauth: consent chaining skipped: no subject in IdP access token")
		return ""
	}
	detour, err := p.chainer.ChainURL(ctx, baseURL, gatewayID, resource, sub, resume)
	if err != nil {
		slog.Warn("oauth: consent chaining skipped", "error", err)
		return ""
	}
	if detour != "" {
		slog.Info("oauth: detouring to downstream consent page", "sub", sub, "resource", resource)
	}
	return detour
}

func emailFromToken(token map[string]any) string {
	for _, key := range []string{"id_token", "access_token"} {
		raw, _ := token[key].(string)
		if raw == "" {
			continue
		}
		if email := emailFromJWT(raw); email != "" {
			return email
		}
	}
	return ""
}

func emailFromJWT(raw string) string {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return ""
	}
	return identity.EmailFromClaims(claims)
}

// warnUnverifiedPlatformToken fires once per process when a default-IdP login
// is brokered without a token verifier, so an operator running the platform
// login can see the claims are being trusted on transport security alone.
var warnUnverifiedPlatformToken sync.Once

// verifiedPlatformClaims verifies the access token the built-in default
// identity provider returned — signature against its JWKS, issuer, audience
// and expiry — and returns its claims. Only that token is checked here: an
// operator-configured IdP may hand back an opaque or third-party token that the
// existing subject capture (id_token, userinfo) already handles. It returns nil
// claims, and no error, when the auth is not the default IdP or no verifier is
// wired, in which case the caller falls back to unverified extraction.
func (p *authProxy) verifiedPlatformClaims(ctx context.Context, auth *authdomain.Auth, token map[string]any) (map[string]any, error) {
	if !appauth.IsDefaultIdP(auth) {
		return nil, nil
	}
	cfg := auth.Config.OAuth2
	if p.verifier == nil || strings.TrimSpace(cfg.JWKSURL) == "" {
		warnUnverifiedPlatformToken.Do(func() {
			slog.Warn("oauth: no token verifier configured for the default identity provider; "+
				"platform token claims (sub, org, groups, store_access) are trusted unverified",
				"issuer", cfg.Issuer)
		})
		return nil, nil
	}
	raw, _ := token["access_token"].(string)
	if raw == "" {
		return nil, oauthErr("access_denied", "identity provider returned no access token")
	}
	algorithms := cfg.Algorithms
	if len(algorithms) == 0 {
		algorithms = []string{"RS256"}
	}
	verified, err := p.verifier.Verify(ctx, raw, authdomain.OAuth2Config{
		Issuer:     cfg.Issuer,
		Audiences:  cfg.Audiences,
		JWKSURL:    cfg.JWKSURL,
		Algorithms: algorithms,
		Trusted:    cfg.Trusted,
	})
	if err != nil {
		slog.Warn("oauth: platform token failed verification", "issuer", cfg.Issuer, "error", err)
		return nil, oauthErr("access_denied", "identity provider token failed verification")
	}
	return verified.Claims, nil
}

// orgFromToken reads the platform tenant (team) claim from the identity
// provider's token. Parsing is unverified, consistent with emailFromToken and
// subjectFromToken: the token was just returned over TLS by the trusted IdP
// token endpoint, and the value is re-signed into the gateway session before it
// is ever trusted for authorization. Default-IdP tokens are verified first when
// a verifier is wired (see verifiedPlatformClaims).
func orgFromToken(token map[string]any) string {
	return firstClaimOf(token, func(claims map[string]any) (string, bool) {
		org := orgFromClaims(claims)
		return org, org != ""
	})
}

func orgFromClaims(claims map[string]any) string {
	return identity.StringClaim(claims, identity.ClaimOrg)
}

// groupsFromToken reads the principal's IdP group memberships from the token so
// role oidc_mapping rules can match against them.
func groupsFromToken(token map[string]any) []string {
	return firstClaimOf(token, func(claims map[string]any) ([]string, bool) {
		groups := groupsFromClaims(claims)
		return groups, len(groups) > 0
	})
}

func groupsFromClaims(claims map[string]any) []string {
	return identity.GroupsFromClaims(claims)
}

// checkTokenGateway refuses a platform token whose gateway claim names a
// gateway other than the one redeeming it. Verified claims win; without a
// verifier the unverified token is read like the other claims. A token with no
// gateway claim passes: the control plane then resolved no per-gateway policy
// (it fails closed on its side), so nothing gateway-specific rides on it.
func checkTokenGateway(verified map[string]any, token map[string]any, gatewayID ids.GatewayID) error {
	var claimed string
	if verified != nil {
		claimed = gatewayFromClaims(verified)
	} else {
		claimed = firstClaimOf(token, func(claims map[string]any) (string, bool) {
			v := gatewayFromClaims(claims)
			return v, v != ""
		})
	}
	if claimed == "" || gatewayID.IsNil() {
		return nil
	}
	if !strings.EqualFold(claimed, gatewayID.String()) {
		slog.Warn("oauth: platform token minted for another gateway", "token_gateway", claimed, "gateway", gatewayID.String())
		return oauthErr("access_denied", "identity provider token was issued for another gateway")
	}
	return nil
}

func gatewayFromClaims(claims map[string]any) string {
	return identity.StringClaim(claims, identity.ClaimGateway)
}

// storeAccessFromToken reads the per-principal MCP Store access level the
// control plane minted into the platform token ("open", "curated" or "none").
func storeAccessFromToken(token map[string]any) string {
	return firstClaimOf(token, func(claims map[string]any) (string, bool) {
		v := storeAccessFromClaims(claims)
		return v, v != ""
	})
}

func storeAccessFromClaims(claims map[string]any) string {
	return identity.StringClaim(claims, identity.ClaimStoreAccess)
}

// firstClaimOf parses the id_token, then the access_token, without
// verification and returns the first value pick accepts.
func firstClaimOf[T any](token map[string]any, pick func(claims map[string]any) (T, bool)) T {
	for _, key := range []string{"id_token", "access_token"} {
		raw, _ := token[key].(string)
		if raw == "" {
			continue
		}
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
			continue
		}
		if v, ok := pick(claims); ok {
			return v
		}
	}
	var zero T
	return zero
}

func subjectFromToken(token map[string]any) string {
	return boundedSubject(rawSubjectFromToken(token))
}

// boundedSubject returns s only when it is a plain identifier. A subject that
// came out of an IdP-controlled token or claim set is empty (no subject) rather
// than oversized or carrying control characters.
func boundedSubject(s string) string {
	if !strutil.IsBoundedPrintable(s, maxSubjectLen) {
		return ""
	}
	return s
}

func rawSubjectFromToken(token map[string]any) string {
	raw, _ := token["access_token"].(string)
	if raw == "" {
		return ""
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return ""
	}
	if oid, ok := claims["oid"].(string); ok && oid != "" {
		return oid
	}
	sub, _ := claims.GetSubject()
	return sub
}

func (p *authProxy) captureSubject(ctx context.Context, cfg *authdomain.OAuth2Config, token map[string]any) (string, error) {
	if raw, ok := token["id_token"].(string); ok && raw != "" {
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
			return "", fmt.Errorf("oauth: parse id_token: %w", err)
		}
		return subjectFromClaims(claims, cfg.SubjectClaim), nil
	}
	if cfg.UserInfoURL != "" {
		ctx = netguard.TrustedIf(ctx, cfg.Trusted)
		accessToken, _ := token["access_token"].(string)
		info, err := p.userinfo.Fetch(ctx, cfg.UserInfoURL, accessToken)
		if err != nil {
			return "", fmt.Errorf("oauth: fetch userinfo: %w", err)
		}
		claim := cfg.SubjectClaim
		if claim == "" {
			claim = "sub"
		}
		return userInfoSubject(info[claim])
	}
	return subjectFromToken(token), nil
}

// maxSubjectLen bounds a subject taken from a userinfo response.
const maxSubjectLen = 256

// userInfoSubject extracts the subject from a userinfo claim. The endpoint is
// tenant-chosen and its answer becomes the session subject, so anything that is
// not a plain identifier is refused instead of being stringified: an object or
// array rendered with %v would copy an arbitrary part of the response into the
// session. Numbers are accepted because several providers (GitHub's id) use
// them as identifiers; absence stays an empty subject, as before.
func userInfoSubject(v any) (string, error) {
	var subject string
	switch t := v.(type) {
	case nil:
		return "", nil
	case string:
		subject = t
	case json.Number, float64, float32, int, int64:
		subject = coerceClaim(t)
	default:
		return "", errors.New("oauth: userinfo subject claim is not a string or number")
	}
	if subject == "" {
		return "", nil
	}
	if !strutil.IsBoundedPrintable(subject, maxSubjectLen) {
		return "", errors.New("oauth: userinfo subject claim is empty, too long or not printable")
	}
	return subject, nil
}

func subjectFromClaims(claims jwt.MapClaims, claim string) string {
	return boundedSubject(rawSubjectFromClaims(claims, claim))
}

func rawSubjectFromClaims(claims jwt.MapClaims, claim string) string {
	if claim != "" {
		return coerceClaim(claims[claim])
	}
	if oid := coerceClaim(claims["oid"]); oid != "" {
		return oid
	}
	return coerceClaim(claims["sub"])
}

func coerceClaim(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return formatNumericClaim(t)
	case float32:
		return formatNumericClaim(float64(t))
	case int:
		return strconv.FormatInt(int64(t), 10)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	default:
		// Objects and arrays have no scalar form; stringifying them would
		// copy arbitrary upstream JSON into a subject or account label.
		return ""
	}
}

func formatNumericClaim(f float64) string {
	if !math.IsInf(f, 0) && !math.IsNaN(f) && f == math.Trunc(f) {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func grantedScopes(token map[string]any, requested string) []string {
	if scope, ok := token["scope"].(string); ok && scope != "" {
		return strings.Fields(scope)
	}
	return strings.Fields(requested)
}

func (p *authProxy) Exchange(ctx context.Context, baseURL string, req TokenRequest) (map[string]any, error) {
	// The client authenticates before any code or refresh token is looked at,
	// so a wrong secret never consumes a code.
	client, err := p.authenticateClient(ctx, req)
	if err != nil {
		return nil, err
	}
	switch req.GrantType {
	case "authorization_code":
		return p.exchangeCode(ctx, req, client)
	case "refresh_token":
		return p.refresh(ctx, req, client)
	default:
		return nil, oauthErr("unsupported_grant_type", "supported: authorization_code, refresh_token")
	}
}

func (p *authProxy) exchangeCode(ctx context.Context, req TokenRequest, client *oauthclientdomain.Client) (map[string]any, error) {
	if req.Code == "" {
		return nil, oauthErr("invalid_request", "code is required")
	}
	// The marker is read before the code is consumed. A Redis error on that
	// read fails the exchange and leaves the code unused, so the client can
	// retry. A code the marker already covers is refused the same way.
	if err := p.refuseRevokedCode(ctx, req.Code); err != nil {
		return nil, err
	}
	grant, err := p.store.TakeCode(ctx, req.Code)
	if err != nil {
		return nil, fmt.Errorf("oauth: load code grant: %w", err)
	}
	if grant == nil {
		return nil, oauthErr("invalid_grant", "unknown, expired or already used code")
	}
	// A browser sign-in's proof says who someone is to one of the gateway's own
	// pages. It is not a code, and nothing is minted from it.
	if grant.BrowserSignIn {
		return nil, oauthErr("invalid_grant", "unknown, expired or already used code")
	}
	if grant.RedirectURI != req.RedirectURI {
		return nil, oauthErr("invalid_grant", "redirect_uri mismatch")
	}
	if grant.ClientID != "" && req.ClientID != "" && grant.ClientID != req.ClientID {
		return nil, oauthErr("invalid_client", "client_id mismatch")
	}
	if err := checkGrantClient(grant.ClientID, grant.GatewayID, client); err != nil {
		return nil, err
	}
	if req.CodeVerifier == "" || s256(req.CodeVerifier) != grant.CodeChallenge {
		return nil, oauthErr("invalid_grant", "PKCE verification failed")
	}
	if grant.SessionMode {
		// The login is when the code was issued, not when the client exchanges
		// it. A code lives five minutes, so an exchange after offboarding would
		// otherwise stamp LoginAt in the future and slip past the marker.
		loginAt := grant.IssuedAt
		if loginAt.IsZero() {
			loginAt = p.now()
		}
		// A revoke can land after the read above and before this take. Judge
		// the grant that was consumed. IssuedAt is passed as stored, including
		// a zero time, so the marker comparison is unchanged.
		if err := p.refuseIfLoginRevoked(ctx, grant.AuthID, grant.GatewayID, grant.Org, grant.Subject, grant.IssuedAt); err != nil {
			return nil, err
		}
		resp, err := p.mintSession(*grant)
		if err != nil {
			return nil, err
		}
		token, err := randomToken()
		if err != nil {
			return nil, err
		}
		refresh := gatewayRefreshPrefix + token
		// A session without an absolute lifetime starts with one idle window;
		// each refresh moves it ahead.
		lifetime := p.sessionLifetime(grant.AuthID)
		if lifetime <= 0 {
			lifetime = sessionIdleLifetime
		}
		rec := SessionRecord{
			ClientID:    grant.ClientID,
			Subject:     grant.Subject,
			Email:       grant.Email,
			Scopes:      grant.Scopes,
			GatewayID:   grant.GatewayID,
			AuthID:      grant.AuthID,
			Org:         grant.Org,
			Groups:      cloneGroups(grant.Groups),
			StoreAccess: grant.StoreAccess,
			Audiences:   grant.Audiences,
			LoginAt:     loginAt,
			ExpiresAt:   loginAt.Add(lifetime),
		}
		// The default IdP's groups claim is kept beside the effective list so a
		// later directory push is added to it. A push cannot remove those names.
		if grant.AuthID == appauth.DefaultIdPAuthID().String() {
			rec.ClaimGroups = cloneGroups(grant.Groups)
			rec.ClaimSnapshot = true
		}
		if err := p.store.SaveSession(ctx, refresh, rec); err != nil {
			return nil, fmt.Errorf("oauth: persist session: %w", err)
		}
		resp["refresh_token"] = refresh
		return resp, nil
	}
	return grant.Token, nil
}

// gatewayNamed reports whether a stored gateway id addresses a gateway. Only
// absence disqualifies: empty, or the zero uuid a pre-binding authorization
// parked, which is a well-formed id and so has to be excluded by value. Any
// other value is left to the lookup that follows, which is where a gateway
// that does not exist belongs.
func gatewayNamed(raw string) bool {
	return raw != "" && raw != ids.GatewayID{}.String()
}

func (p *authProxy) mintSession(grant CodeGrant) (map[string]any, error) {
	claims := jwt.MapClaims{
		"sub":       grant.Subject,
		"scope":     strings.Join(grant.Scopes, " "),
		"authid":    grant.AuthID,
		"token_use": "mcp_session",
	}
	// gwid binds the session to the gateway the login was brokered for. It is
	// authoritative for the built-in default identity provider, whose synthetic
	// auth record carries no gateway of its own.
	if grant.GatewayID != "" {
		claims["gwid"] = grant.GatewayID
	}
	if len(grant.Audiences) > 0 {
		claims["aud"] = grant.Audiences
	}
	if identity.LooksLikeEmail(grant.Email) {
		claims["email"] = grant.Email
	}
	// The app the session was issued to, so a page the person is sent to from
	// it can name where to go back.
	if grant.ClientID != "" {
		claims[identity.ClaimMCPClient] = grant.ClientID
	}
	// org binds the session to the user's platform tenant; the MCP plane rejects
	// a default-IdP session whose org does not match the addressed gateway's
	// tenant. groups carry the IdP memberships role oidc_mapping matches on.
	if grant.Org != "" {
		claims[identity.ClaimOrg] = grant.Org
	}
	if len(grant.Groups) > 0 {
		claims[identity.ClaimGroups] = grant.Groups
	}
	// store_access carries the admin's per-principal Store decision from the
	// platform token into the session; without it the Store tool falls back to
	// the gateway-wide default and a user granted "none" or "curated" access
	// would browse the whole catalog.
	if grant.StoreAccess != "" {
		claims[identity.ClaimStoreAccess] = grant.StoreAccess
	}
	signed, err := p.signer.MintClaims(claims, time.Hour)
	if err != nil {
		return nil, fmt.Errorf("oauth: mint session token: %w", err)
	}
	return map[string]any{
		"access_token": signed,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"scope":        strings.Join(grant.Scopes, " "),
	}, nil
}

// sessionRotationGrace is how long a rotated gateway refresh token stays
// usable after a successful refresh. Long enough to absorb a client's
// concurrent workers and transport retries, short enough that a leaked old
// token is worthless minutes later.
const sessionRotationGrace = 60 * time.Second

func (p *authProxy) refresh(ctx context.Context, req TokenRequest, client *oauthclientdomain.Client) (map[string]any, error) {
	if req.RefreshToken == "" {
		return nil, oauthErr("invalid_request", "refresh_token is required")
	}
	if strings.HasPrefix(req.RefreshToken, gatewayRefreshPrefix) {
		rec, err := p.store.GetSession(ctx, req.RefreshToken)
		if err != nil {
			return nil, fmt.Errorf("oauth: load session: %w", err)
		}
		if rec == nil {
			return nil, oauthErr("invalid_grant", "unknown or expired refresh token")
		}
		// A session a confidential client holds is refreshed only by that
		// client, authenticated with its current secret: once the client is
		// revoked, or its secret rotated, the old credentials refresh nothing.
		if err := checkGrantClient(rec.ClientID, rec.GatewayID, client); err != nil {
			return nil, err
		}
		// Past the session's deadline (the end of its absolute lifetime, or of
		// its idle window when it has none) the client must re-run the
		// authorization, which re-derives org, groups and store_access. Records
		// without a deadline predate it and cannot prove they are still within
		// one, so they are refused too.
		if rec.ExpiresAt.IsZero() || !p.now().Before(rec.ExpiresAt) {
			return nil, oauthErr("invalid_grant", "session expired; sign in again")
		}
		if err := p.refuseRevokedSession(ctx, req.RefreshToken, rec); err != nil {
			return nil, err
		}
		resp, err := p.refreshSession(ctx, *rec)
		if err != nil {
			// The new record was deleted inside the refresh. The token the
			// client presented is still live when offboarding raced this call
			// (it was unindexed, or the delete had not reached it yet). Drop
			// it too, so the race does not leave a refresh token behind.
			if isSessionRevoked(err) {
				if delErr := p.store.DeleteSession(ctx, req.RefreshToken); delErr != nil {
					return nil, fmt.Errorf("oauth: delete revoked session: %w", delErr)
				}
			}
			return nil, err
		}
		// Rotate with a grace window rather than single-use: the old token keeps
		// working for a short overlap so a concurrent worker of the same client,
		// or a retry after a lost token response, still lands on a valid grant
		// instead of invalid_grant (which clients treat as session death).
		if err := p.store.RetireSession(ctx, req.RefreshToken, sessionRotationGrace); err != nil {
			return nil, fmt.Errorf("oauth: retire rotated refresh token: %w", err)
		}
		return resp, nil
	}
	auth, err := p.authForResource(ctx, req.Resource)
	if err != nil {
		return nil, err
	}
	cfg := auth.Config.OAuth2
	ctx = netguard.TrustedIf(ctx, cfg.Trusted)
	endpoints, err := p.idp.endpoints(ctx, cfg)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", req.RefreshToken)
	form.Set("client_id", cfg.ClientID)
	if secret := secretref.Literal(cfg.ClientSecret); secret != "" {
		form.Set("client_secret", secret)
	}
	if scope := upstreamScopes(cfg, ""); scope != "" {
		form.Set("scope", scope)
	}
	return p.idp.tokenCall(ctx, endpoints.token, form)
}

// sessionLifetime is the absolute lifetime of a session minted for the given
// auth, or zero when it has none. Default-IdP sessions (the MCP Store and every
// platform login) have none unless MCP_DEFAULT_IDP_SESSION_MAX_AGE sets one, so
// a client that keeps using its connection is not sent back to sign in every
// day; operator-IdP sessions keep the lifetime they always had, fixed at login
// rather than renewed on refresh.
func (p *authProxy) sessionLifetime(authID string) time.Duration {
	if authID == appauth.DefaultIdPAuthID().String() {
		return p.defaultIdPSessionMaxAge
	}
	return operatorSessionLifetime
}

func (p *authProxy) refreshSession(ctx context.Context, rec SessionRecord) (map[string]any, error) {
	// A default-IdP session that names no gateway is one the MCP plane will
	// always refuse. Refreshing re-mints the record as it stands, so such a
	// session — every one issued before the authorize path started requiring a
	// gateway — would keep coming back broken for as long as the client holds
	// the refresh token, never re-running the authorization that would fix it.
	// Refusing here sends the client back through the login once.
	if rec.AuthID == appauth.DefaultIdPAuthID().String() && !gatewayNamed(rec.GatewayID) {
		return nil, oauthErr("invalid_grant", "session predates gateway binding; sign in again")
	}
	// A directory push that landed after this record was loaded has to win
	// over the copy refresh is about to save. ExpiresAt is not part of that.
	p.applyPushedDirectoryGroups(ctx, &rec)
	resp, err := p.mintSession(CodeGrant{
		ClientID:    rec.ClientID,
		Subject:     rec.Subject,
		Email:       rec.Email,
		Scopes:      rec.Scopes,
		AuthID:      rec.AuthID,
		GatewayID:   rec.GatewayID,
		Org:         rec.Org,
		Groups:      rec.Groups,
		StoreAccess: rec.StoreAccess,
		Audiences:   rec.Audiences,
	})
	if err != nil {
		return nil, err
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	newRefresh := gatewayRefreshPrefix + token
	// A session with an absolute lifetime keeps LoginAt and ExpiresAt
	// untouched: rotation renews the token, never the session. One without is
	// renewed by use, its deadline moved a full idle window ahead.
	if p.sessionLifetime(rec.AuthID) <= 0 {
		rec.ExpiresAt = p.now().Add(sessionIdleLifetime)
	}
	if err := p.store.SaveSession(ctx, newRefresh, rec); err != nil {
		return nil, fmt.Errorf("oauth: rotate session: %w", err)
	}
	// Offboarding can land between the check in refresh and this write. The
	// record just saved would otherwise be the next indexed session.
	if err := p.refuseRevokedSession(ctx, newRefresh, &rec); err != nil {
		return nil, err
	}
	resp["refresh_token"] = newRefresh
	return resp, nil
}

// refuseRevokedSession rejects a default-IdP refresh whose login is not newer
// than the subject's revocation marker, and deletes that record. A missing
// marker is not a revocation. A Redis error reading the marker fails the
// refresh and leaves the record in place, the same as a failed session load:
// the token endpoint answers 500, not invalid_grant, and the client may retry.
func (p *authProxy) refuseRevokedSession(ctx context.Context, refreshToken string, rec *SessionRecord) error {
	if rec == nil {
		return nil
	}
	revoked, err := p.loginRevoked(ctx, rec.AuthID, rec.GatewayID, rec.Org, rec.Subject, rec.LoginAt)
	if err != nil || !revoked {
		return err
	}
	if err := p.store.DeleteSession(ctx, refreshToken); err != nil {
		return fmt.Errorf("oauth: delete revoked session: %w", err)
	}
	return oauthErr("invalid_grant", "session revoked; sign in again")
}

// refuseRevokedCode applies the revocation marker to a code that is still
// stored. It does not consume the code. A missing code is left for TakeCode
// to report. A marker that cannot be read is returned so the caller fails
// closed without burning the code.
func (p *authProxy) refuseRevokedCode(ctx context.Context, code string) error {
	grant, err := p.store.GetCode(ctx, code)
	if err != nil {
		return fmt.Errorf("oauth: load code grant: %w", err)
	}
	if grant == nil || !grant.SessionMode {
		return nil
	}
	return p.refuseIfLoginRevoked(ctx, grant.AuthID, grant.GatewayID, grant.Org, grant.Subject, grant.IssuedAt)
}

// refuseIfLoginRevoked refuses a default-IdP login the revocation marker
// covers. issuedAt is the code's issue time, not the exchange clock, and a
// zero time is refused only when a marker exists. The comparison is
// time.Time.After, so an equal instant is a refusal and the unit is nanoseconds.
func (p *authProxy) refuseIfLoginRevoked(ctx context.Context, authID, gatewayID, org, subject string, issuedAt time.Time) error {
	revoked, err := p.loginRevoked(ctx, authID, gatewayID, org, subject, issuedAt)
	if err != nil || !revoked {
		return err
	}
	return oauthErr("invalid_grant", "session revoked; sign in again")
}

// loginRevoked reports whether a default-IdP login at loginAt is covered by
// the subject's revocation marker. The Redis marker and, when this process
// serves a config snapshot, the snapshot marker are both read; the later
// instant wins. A missing marker is not a revocation. A zero loginAt is
// covered whenever a marker exists. A Redis error is returned so the caller
// fails the request instead of treating the login as allowed. A snapshot that
// is absent or has no row is not an error.
func (p *authProxy) loginRevoked(ctx context.Context, authID, gatewayID, org, subject string, loginAt time.Time) (bool, error) {
	if authID != appauth.DefaultIdPAuthID().String() {
		return false, nil
	}
	revokedAt, err := p.store.SubjectRevokedAt(ctx, gatewayID, org, subject)
	if err != nil {
		return false, fmt.Errorf("oauth: load session revocation: %w", err)
	}
	if p.snapshotRevocations != nil {
		if at, ok := p.snapshotRevocations.RevokedAt(gatewayID, org, subject); ok && at.After(revokedAt) {
			revokedAt = at
		}
	}
	if revokedAt.IsZero() || loginAt.After(revokedAt) {
		return false, nil
	}
	return true, nil
}

func isSessionRevoked(err error) bool {
	var oe *OAuthError
	return errors.As(err, &oe) && oe.Code == "invalid_grant" && oe.Description == "session revoked; sign in again"
}
