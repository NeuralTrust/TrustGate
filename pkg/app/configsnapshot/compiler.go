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

package configsnapshot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/app/mcpoauth"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	"github.com/NeuralTrust/TrustGate/pkg/domain/listing"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	ratelimitdomain "github.com/NeuralTrust/TrustGate/pkg/domain/ratelimit"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	sessionrevocation "github.com/NeuralTrust/TrustGate/pkg/domain/sessionrevocation"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	"golang.org/x/sync/errgroup"
)

const compilerPageSize = 100

// compilerGatewayPageSize is the page size for one gateway's listings. A
// gateway can hold tens of thousands of keys, and every page is its own
// query, so the pages are large.
const compilerGatewayPageSize = 2000

// compilerBulkPageSize is the page size for the bulk collect path's
// whole-table scans, where fewer round-trips matter more than page weight.
const compilerBulkPageSize = 2000

// compilerConcurrency bounds how many gateways are collected from the database
// at once on the per-gateway fallback path. Each gateway costs several
// sequential queries; collecting gateways serially makes compile time grow
// linearly with the tenant count, which directly delays config propagation to
// the data planes.
const compilerConcurrency = 8

type Compiler struct {
	gateways   GatewayReader
	consumers  ConsumerReader
	registries RegistryReader
	policies   PolicyReader
	auths      AuthReader
	catalog    CatalogReader
	// grants is optional: the MCP Store's access grants ride the snapshot when a
	// reader is wired (WithStoreGrants). Without one the snapshot carries no
	// grants, which fails closed (nobody is granted under Selected access).
	grants        StoreGrantReader
	storePolicies StorePolicyReader
	// keyGroupBudgets is optional: the group budgets ride the snapshot when a
	// reader is wired (WithKeyGroupBudgets), so a data plane with no database
	// holds group keys to them too.
	keyGroupBudgets KeyGroupBudgetReader
	storeEveryone   StoreEveryoneReader
	storeAgents     StoreAgentAccessReader
	// oauthClients is optional: the confidential OAuth clients admins register
	// ride the snapshot when a reader is wired (WithOAuthClients), so a data
	// plane with no database authenticates them at its token endpoint.
	oauthClients OAuthClientReader
	// sharedOAuth is optional: it fills the platform's shared OAuth client
	// secret into the registries that use that client (WithSharedOAuth).
	sharedOAuth mcpoauth.Provider
	logger      *slog.Logger
	// playgroundTokenKeys are stamped into every compiled snapshot so data
	// planes can verify RS256 playground tokens without any local key config.
	playgroundTokenKeys []readmodel.VerificationKey

	tenantCaps ratelimitdomain.TenantCapsLister
	// reader runs a compile's reads against one database snapshot; nil reads
	// straight from the repositories.
	reader ConsistentReader
	// lastCaps is the last caps listing that succeeded. It is replaced whole and
	// never mutated, so readers can use it without holding the lock.
	capsMu   sync.Mutex
	lastCaps map[string]ratelimitdomain.TenantCaps

	// revocations lists default-IdP session revocations. sessionMaxAge is
	// MCP_DEFAULT_IDP_SESSION_MAX_AGE as configured on the admin process that
	// compiles the snapshot; the marker window is the longer of that and the
	// 30-day idle session lifetime, the same bound the Redis marker uses. A
	// value set only on the MCP process does not extend this window.
	revocations   sessionrevocation.Store
	sessionMaxAge time.Duration
	// lastRevocations is the last listing that succeeded, or the set Restore
	// seeded from persisted snapshots. It is replaced whole. revocationsKnown
	// stays false until one of those happens, including a listing of none, so a
	// read error can tell "nothing to reuse" from "the last set was empty".
	revMu            sync.Mutex
	lastRevocations  []readmodel.SessionRevocation
	revocationsKnown bool

	usageEnforcement bool
}

// StoreGrantReader is the read side the compiler needs for MCP Store grants.
type StoreGrantReader interface {
	ListByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*storeaccessdomain.Grant, error)
	// List pages every grant across gateways (bulk collect path).
	List(ctx context.Context, page, size int) ([]*storeaccessdomain.Grant, int, error)
}

// StorePolicyReader is the read side the compiler needs for per-principal MCP
// Store access policies.
type StorePolicyReader interface {
	ListPoliciesByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*storeaccessdomain.Policy, error)
	ListPolicies(ctx context.Context, page, size int) ([]*storeaccessdomain.Policy, int, error)
}

// StoreEveryoneReader is the read side the compiler needs for each gateway's
// Everyone Store access.
type StoreEveryoneReader interface {
	GetEveryone(ctx context.Context, gatewayID ids.GatewayID) (*storeaccessdomain.Everyone, error)
	ListEveryone(ctx context.Context, page, size int) ([]*storeaccessdomain.Everyone, int, error)
}

// StoreAgentAccessReader is the read side the compiler needs for which A2A
// agents each principal may call from the Employee portal.
type StoreAgentAccessReader interface {
	ListAgentAccessByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*storeaccessdomain.AgentAccess, error)
	ListAgentAccess(ctx context.Context, page, size int) ([]*storeaccessdomain.AgentAccess, int, error)
}

// KeyGroupBudgetReader is the read side the compiler needs for the budgets of
// directory groups' keys.
type KeyGroupBudgetReader interface {
	ListByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*keygroupdomain.Budget, error)
	List(ctx context.Context, page, size int) ([]*keygroupdomain.Budget, int, error)
}

// OAuthClientReader is the read side the compiler needs for the confidential
// OAuth clients admins register per gateway.
type OAuthClientReader interface {
	ListByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*oauthclientdomain.Client, error)
	List(ctx context.Context, page, size int) ([]*oauthclientdomain.Client, int, error)
}

// CompilerOption tunes NewCompiler.
type CompilerOption func(*Compiler)

// WithStoreGrants includes the MCP Store access grants in every snapshot.
func WithStoreGrants(r StoreGrantReader) CompilerOption {
	return func(c *Compiler) { c.grants = r }
}

// WithSharedOAuth fills the platform's shared OAuth client secret into every
// registry that uses that client. The secret is not stored on the registries;
// it rides the snapshot so a data plane that refreshes an upstream token from
// the snapshot alone, without the platform's configuration, still can.
func WithSharedOAuth(p mcpoauth.Provider) CompilerOption {
	return func(c *Compiler) { c.sharedOAuth = p }
}

// WithStorePolicies includes the per-principal Store access policies in every
// snapshot.
func WithStorePolicies(r StorePolicyReader) CompilerOption {
	return func(c *Compiler) { c.storePolicies = r }
}

// WithStoreEveryone includes each gateway's Everyone Store access in every
// snapshot.
func WithStoreEveryone(r StoreEveryoneReader) CompilerOption {
	return func(c *Compiler) { c.storeEveryone = r }
}

// WithStoreAgentAccess includes each gateway's agent access rows in every
// snapshot.
func WithStoreAgentAccess(r StoreAgentAccessReader) CompilerOption {
	return func(c *Compiler) { c.storeAgents = r }
}

// WithKeyGroupBudgets includes the group budgets in every snapshot.
func WithKeyGroupBudgets(r KeyGroupBudgetReader) CompilerOption {
	return func(c *Compiler) { c.keyGroupBudgets = r }
}

// WithOAuthClients includes each gateway's confidential OAuth clients in every
// snapshot.
func WithOAuthClients(r OAuthClientReader) CompilerOption {
	return func(c *Compiler) { c.oauthClients = r }
}

// WithPlaygroundTokenKeys sets the verification keys every compiled snapshot
// carries for RS256 playground tokens.
func WithPlaygroundTokenKeys(keys []readmodel.VerificationKey) CompilerOption {
	return func(c *Compiler) {
		c.playgroundTokenKeys = keys
	}
}

// WithUsageEnforcement stamps every snapshot flavor with whether the control
// plane enforces Usage System states.
func WithUsageEnforcement(enabled bool) CompilerOption {
	return func(c *Compiler) { c.usageEnforcement = enabled }
}

// WithTenantCaps stamps each snapshot with the plan caps of the tenants whose
// gateways it carries.
// ConsistentReader runs fn with a context whose repository reads all see the
// database as of one instant.
type ConsistentReader interface {
	ReadConsistent(ctx context.Context, fn func(context.Context) error) error
}

// WithConsistentReads makes every compile read one snapshot of the database.
// Without it, a compile's paged scans can skip or repeat rows that concurrent
// writes insert or delete while it reads.
func WithConsistentReads(r ConsistentReader) CompilerOption {
	return func(c *Compiler) { c.reader = r }
}

// ReadConsistent runs fn against one snapshot of the database when a reader is
// wired, and against the live repositories otherwise.
func (c *Compiler) ReadConsistent(ctx context.Context, fn func(context.Context) error) error {
	if c.reader == nil {
		return fn(ctx)
	}
	return c.reader.ReadConsistent(ctx, fn)
}

func WithTenantCaps(r ratelimitdomain.TenantCapsLister) CompilerOption {
	return func(c *Compiler) { c.tenantCaps = r }
}

// sessionIdleLifetime is how long a default-IdP session with no absolute cap
// stays refreshable. The revocation marker has to outlive it. It matches
// pkg/app/oauth sessionIdleLifetime and pkg/infra/oauth sessionTTL.
const sessionIdleLifetime = 30 * 24 * time.Hour

// markerTTL is how long a revocation stays in the snapshot: the longer of the
// idle session lifetime and MCP_DEFAULT_IDP_SESSION_MAX_AGE.
func markerTTL(sessionMaxAge time.Duration) time.Duration {
	if sessionMaxAge > sessionIdleLifetime {
		return sessionMaxAge
	}
	return sessionIdleLifetime
}

// WithSessionRevocations stamps each snapshot with the default-IdP revocations
// of the gateways it carries, limited to the marker lifetime. sessionMaxAge is
// MCP_DEFAULT_IDP_SESSION_MAX_AGE as configured on the admin process; non-positive
// leaves the window at 30 days.
func WithSessionRevocations(r sessionrevocation.Store, sessionMaxAge time.Duration) CompilerOption {
	return func(c *Compiler) {
		c.revocations = r
		if sessionMaxAge > 0 {
			c.sessionMaxAge = sessionMaxAge
		}
	}
}

func NewCompiler(
	gateways GatewayReader,
	consumers ConsumerReader,
	registries RegistryReader,
	policies PolicyReader,
	auths AuthReader,
	catalog CatalogReader,
	logger *slog.Logger,
	opts ...CompilerOption,
) *Compiler {
	if logger == nil {
		logger = slog.Default()
	}
	c := &Compiler{
		gateways:   gateways,
		consumers:  consumers,
		registries: registries,
		policies:   policies,
		auths:      auths,
		catalog:    catalog,
		logger:     logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

func (c *Compiler) Compile(ctx context.Context) (*readmodel.Snapshot, error) {
	return c.CompileFor(ctx, "")
}

func (c *Compiler) CompileFor(ctx context.Context, scope string) (*readmodel.Snapshot, error) {
	gateways, err := c.listGateways(ctx)
	if err != nil {
		return nil, err
	}
	if scope != "" {
		scoped := make([]gatewaydomain.Gateway, 0, 1)
		for i := range gateways {
			if gateways[i].ID.String() == scope {
				scoped = append(scoped, gateways[i])
			}
		}
		gateways = scoped
	} else {
		// The global snapshot feeds the shared hosted data planes; gateways bound
		// to a data plane of their own (hybrid or dedicated) only travel in their
		// own scoped snapshot, so a shared plane cannot even resolve them.
		gateways = withoutOwnDataPlaneGateways(gateways)
	}

	collected, err := c.collectGateways(ctx, gateways)
	if err != nil {
		return nil, err
	}

	data := readmodel.Data{}
	var skipped int
	for i := range gateways {
		if collected[i] == nil {
			skipped++
			continue
		}
		appendGatewayData(&data, gateways[i], *collected[i])
	}

	if skipped > 0 && skipped == len(gateways) {
		return nil, fmt.Errorf("configsnapshot: every gateway (%d) skipped due to corrupt persisted config; refusing to publish empty snapshot: %w", skipped, commonerrors.ErrCorruptData)
	}

	cat, err := c.collectCatalogData(ctx)
	if err != nil {
		return nil, err
	}
	mergeCatalog(&data, cat)
	data.PlaygroundTokenKeys = c.playgroundTokenKeys
	stampTenantCaps(&data, c.listTenantCaps(ctx))
	revocations, err := c.listSessionRevocations(ctx)
	if err != nil {
		return nil, err
	}
	stampSessionRevocations(&data, revocations)
	data.UsageEnforcement = c.usageEnforcement

	sortData(&data)
	return readmodel.Build(data), nil
}

// CompileAll compiles the global snapshot, one tenant-only snapshot per
// gateway scope, and the shared catalog as its own snapshot. The catalog
// (providers + models, usually the bulk of the encoded bytes) is deliberately
// NOT merged into the global or scoped snapshots: the dispatcher encodes it
// once and appends the encoded bytes to every snapshot it publishes, instead
// of re-encoding the same catalog per gateway on every compile.
func (c *Compiler) CompileAll(ctx context.Context) (*readmodel.Snapshot, map[string]*readmodel.Snapshot, *readmodel.Snapshot, error) {
	return c.compileAllStaged(ctx, nil)
}

func (c *Compiler) compileAllStaged(ctx context.Context, stages *compileStages) (global *readmodel.Snapshot, scoped map[string]*readmodel.Snapshot, catalog *readmodel.Snapshot, err error) {
	err = c.ReadConsistent(ctx, func(ctx context.Context) error {
		var cerr error
		global, scoped, catalog, cerr = c.compileAllStagedRead(ctx, stages)
		return cerr
	})
	return global, scoped, catalog, err
}

func (c *Compiler) compileAllStagedRead(ctx context.Context, stages *compileStages) (*readmodel.Snapshot, map[string]*readmodel.Snapshot, *readmodel.Snapshot, error) {
	readStart := time.Now()
	gateways, err := c.listGateways(ctx)
	if err != nil {
		stages.since(stageRead, readStart)
		return nil, nil, nil, err
	}

	collected, err := c.collectGateways(ctx, gateways)
	stages.since(stageRead, readStart)
	if err != nil {
		return nil, nil, nil, err
	}

	global := readmodel.Data{}
	buckets := map[string]*readmodel.Data{}
	var skipped int
	for i := range gateways {
		if collected[i] == nil {
			skipped++
			continue
		}
		// Hybrid and dedicated gateways stay out of the global snapshot (shared
		// hosted data planes must not serve them) but keep their scoped snapshot,
		// which is what their own data plane subscribes to.
		if !gateways[i].ServedByOwnDataPlane() {
			appendGatewayData(&global, gateways[i], *collected[i])
		}
		if scope := gateways[i].ID.String(); scope != "" {
			bucket, ok := buckets[scope]
			if !ok {
				bucket = &readmodel.Data{}
				buckets[scope] = bucket
			}
			appendGatewayData(bucket, gateways[i], *collected[i])
		}
	}

	if skipped > 0 && skipped == len(gateways) {
		return nil, nil, nil, fmt.Errorf("configsnapshot: every gateway (%d) skipped due to corrupt persisted config; refusing to publish empty snapshot: %w", skipped, commonerrors.ErrCorruptData)
	}

	// Every snapshot flavor carries the playground verification keys: the
	// global one for hosted planes and each scoped one for its data plane.
	global.PlaygroundTokenKeys = c.playgroundTokenKeys
	for _, bucket := range buckets {
		bucket.PlaygroundTokenKeys = c.playgroundTokenKeys
	}

	// Plan caps follow the gateways in each flavor: the global snapshot carries
	// the tenants of the gateways it carries, and a scoped one only its own.
	sharedStart := time.Now()
	caps := c.listTenantCaps(ctx)
	stampTenantCaps(&global, caps)
	revocations, err := c.listSessionRevocations(ctx)
	stages.since(stageRead, sharedStart)
	if err != nil {
		return nil, nil, nil, err
	}
	stampSessionRevocations(&global, revocations)
	global.UsageEnforcement = c.usageEnforcement
	for _, bucket := range buckets {
		stampTenantCaps(bucket, caps)
		stampSessionRevocations(bucket, revocations)
		bucket.UsageEnforcement = c.usageEnforcement
	}

	catalogStart := time.Now()
	cat, err := c.collectCatalogData(ctx)
	stages.since(stageRead, catalogStart)
	if err != nil {
		return nil, nil, nil, err
	}
	buildStart := time.Now()
	defer stages.since(stageBuild, buildStart)
	catData := readmodel.Data{}
	mergeCatalog(&catData, cat)
	sortData(&catData)

	sortData(&global)

	scoped := make(map[string]*readmodel.Snapshot, len(buckets))
	for scope, bucket := range buckets {
		sortData(bucket)
		scoped[scope] = readmodel.Build(*bucket)
	}
	return readmodel.Build(global), scoped, readmodel.Build(catData), nil
}

// listTenantCaps reads the plan caps of every tenant. A failure does not fail the
// compile: caps are an enrichment, and a snapshot that cannot be published would
// freeze every gateway, key and policy change behind a plan-table outage. The
// failure is logged and counted, and the snapshot goes out with the last listing
// that succeeded: dropping the caps instead would send every data plane back to
// the stamp on each gateway, which can disagree with the table. Only a compiler
// that has never listed them publishes without caps, which sends the data planes
// to the stamp (the same fallback as before the table existed).
func (c *Compiler) listTenantCaps(ctx context.Context) map[string]ratelimitdomain.TenantCaps {
	if c.tenantCaps == nil {
		return nil
	}
	list, err := c.tenantCaps.ListTenantCaps(ctx)
	if err != nil {
		c.capsMu.Lock()
		last := c.lastCaps
		c.capsMu.Unlock()
		c.logger.Warn("configsnapshot: failed to list tenant caps; reusing the last listing, or the gateway stamp if there is none",
			slog.String("component", component),
			slog.Bool("reusing_last", last != nil),
			slog.Any("error", err))
		recordTenantCapsError(ctx)
		return last
	}
	byTenant := make(map[string]ratelimitdomain.TenantCaps, len(list))
	for _, caps := range list {
		byTenant[caps.TenantID] = caps
	}
	c.capsMu.Lock()
	c.lastCaps = byTenant
	c.capsMu.Unlock()
	return byTenant
}

// stampTenantCaps attaches the caps of exactly the tenants that own a gateway in
// data. A scoped snapshot is handed to a data plane that serves one gateway, and
// it must not learn the plan of any other tenant.
func stampTenantCaps(data *readmodel.Data, caps map[string]ratelimitdomain.TenantCaps) {
	seen := make(map[string]struct{}, len(data.Gateways))
	for i := range data.Gateways {
		tenantID := data.Gateways[i].TenantID()
		if tenantID == "" {
			continue
		}
		if _, dup := seen[tenantID]; dup {
			continue
		}
		seen[tenantID] = struct{}{}
		if c, ok := caps[tenantID]; ok {
			data.TenantCaps = append(data.TenantCaps, c)
		}
	}
}

// sessionRevocationSeeder is how Restore seeds last-known-good revocations.
// A compiler that does not implement it stays unseeded, and a revocation read
// with no prior listing then fails the compile.
type sessionRevocationSeeder interface {
	SeedSessionRevocations(rows []readmodel.SessionRevocation)
}

// SeedSessionRevocations records revocations taken from restored snapshots as
// the last-known-good listing. A later read failure republishes them instead of
// failing the compile. An empty slice still counts: the restored snapshots
// carried none. A listing that already succeeded is left alone.
func (c *Compiler) SeedSessionRevocations(rows []readmodel.SessionRevocation) {
	seeded := append([]readmodel.SessionRevocation(nil), rows...)
	c.revMu.Lock()
	defer c.revMu.Unlock()
	if c.revocationsKnown {
		return
	}
	c.lastRevocations = seeded
	c.revocationsKnown = true
}

// listSessionRevocations reads revocations still inside the marker lifetime.
// A failed read republishes the last listing that succeeded, or the set Restore
// seeded. Publishing none would tell a data plane the subject is not revoked.
// With no such listing the compile fails, so a restart that cannot read the
// table does not replace a restored snapshot with an empty one. The
// dispatcher's backstop retries the read.
func (c *Compiler) listSessionRevocations(ctx context.Context) ([]readmodel.SessionRevocation, error) {
	if c.revocations == nil {
		return nil, nil
	}
	since := time.Now().Add(-markerTTL(c.sessionMaxAge))
	list, err := c.revocations.ListActive(ctx, since)
	if err != nil {
		c.revMu.Lock()
		known := c.revocationsKnown
		last := c.lastRevocations
		c.revMu.Unlock()
		if !known {
			c.logger.Warn("configsnapshot: failed to list session revocations with no last-known-good; refusing to publish",
				slog.String("component", component),
				slog.Any("error", err))
			recordSessionRevocationsError(ctx, sessionRevocationsFailClosed)
			return nil, fmt.Errorf("configsnapshot: list session revocations: %w", err)
		}
		c.logger.Warn("configsnapshot: failed to list session revocations; reusing the last listing",
			slog.String("component", component),
			slog.Int("revocations", len(last)),
			slog.Any("error", err))
		recordSessionRevocationsError(ctx, sessionRevocationsFallback)
		return filterRevokedAfter(last, since), nil
	}
	rows := filterRevokedAfter(toSessionRevocations(list), since)
	c.revMu.Lock()
	c.lastRevocations = rows
	c.revocationsKnown = true
	c.revMu.Unlock()
	return rows, nil
}

func toSessionRevocations(rows []sessionrevocation.Record) []readmodel.SessionRevocation {
	out := make([]readmodel.SessionRevocation, 0, len(rows))
	for _, row := range rows {
		if row.GatewayID == "" || row.Org == "" || row.Subject == "" || row.RevokedAt.IsZero() {
			continue
		}
		out = append(out, readmodel.SessionRevocation{
			GatewayID: row.GatewayID,
			Org:       row.Org,
			Subject:   row.Subject,
			RevokedAt: row.RevokedAt.UTC(),
		})
	}
	return out
}

func filterRevokedAfter(rows []readmodel.SessionRevocation, since time.Time) []readmodel.SessionRevocation {
	if len(rows) == 0 {
		return nil
	}
	out := make([]readmodel.SessionRevocation, 0, len(rows))
	for _, row := range rows {
		if row.RevokedAt.After(since) {
			out = append(out, row)
		}
	}
	return out
}

// stampSessionRevocations keeps the revocations of the gateways in data. A
// scoped snapshot is what a data plane for one gateway serves, and it must not
// learn another gateway's subjects. The global snapshot has already dropped
// hybrid gateways, so their markers travel only in the scoped snapshot.
func stampSessionRevocations(data *readmodel.Data, rows []readmodel.SessionRevocation) {
	if len(rows) == 0 || len(data.Gateways) == 0 {
		return
	}
	present := make(map[string]struct{}, len(data.Gateways))
	for i := range data.Gateways {
		present[data.Gateways[i].ID.String()] = struct{}{}
	}
	for _, row := range rows {
		if _, ok := present[row.GatewayID]; !ok {
			continue
		}
		data.SessionRevocations = append(data.SessionRevocations, row)
	}
}

// withoutOwnDataPlaneGateways drops gateways whose entitlements bind them to a
// data plane of their own.
func withoutOwnDataPlaneGateways(gateways []gatewaydomain.Gateway) []gatewaydomain.Gateway {
	hosted := make([]gatewaydomain.Gateway, 0, len(gateways))
	for i := range gateways {
		if gateways[i].ServedByOwnDataPlane() {
			continue
		}
		hosted = append(hosted, gateways[i])
	}
	return hosted
}

func appendGatewayData(dst *readmodel.Data, gateway gatewaydomain.Gateway, gwData readmodel.Data) {
	dst.Gateways = append(dst.Gateways, gateway)
	dst.Consumers = append(dst.Consumers, gwData.Consumers...)
	dst.Registries = append(dst.Registries, gwData.Registries...)
	dst.Policies = append(dst.Policies, gwData.Policies...)
	dst.Auths = append(dst.Auths, gwData.Auths...)
	dst.StoreGrants = append(dst.StoreGrants, gwData.StoreGrants...)
	dst.StorePolicies = append(dst.StorePolicies, gwData.StorePolicies...)
	dst.StoreEveryone = append(dst.StoreEveryone, gwData.StoreEveryone...)
	dst.StoreAgentAccess = append(dst.StoreAgentAccess, gwData.StoreAgentAccess...)
	dst.KeyGroupBudgets = append(dst.KeyGroupBudgets, gwData.KeyGroupBudgets...)
	dst.OAuthClients = append(dst.OAuthClients, gwData.OAuthClients...)
}

func mergeCatalog(dst *readmodel.Data, catalog readmodel.Data) {
	dst.Providers = append(dst.Providers, catalog.Providers...)
	dst.CatalogModels = append(dst.CatalogModels, catalog.CatalogModels...)
}

func (c *Compiler) collectCatalogData(ctx context.Context) (readmodel.Data, error) {
	var data readmodel.Data
	if err := c.collectCatalog(ctx, &data); err != nil {
		return readmodel.Data{}, err
	}
	return data, nil
}

func (c *Compiler) listGateways(ctx context.Context) ([]gatewaydomain.Gateway, error) {
	out := make([]gatewaydomain.Gateway, 0)
	for page := 1; ; page++ {
		items, _, err := c.gateways.List(ctx, gatewaydomain.ListFilter{Page: page, Size: compilerPageSize})
		if err != nil {
			if errors.Is(err, commonerrors.ErrNotFound) {
				return out, nil
			}
			return nil, fmt.Errorf("configsnapshot: list gateways: %w", err)
		}
		for _, g := range items {
			if g == nil {
				continue
			}
			out = append(out, *g)
		}
		if len(items) < compilerPageSize {
			return out, nil
		}
	}
}

// collectGateways loads every gateway's config and returns per-gateway data
// aligned by index with gateways. It prefers the bulk path -- one paged scan
// per entity table, so compile latency stays flat as the tenant count grows --
// and falls back to per-gateway collection when a bulk scan hits corrupt
// persisted config, so a corrupt tenant still only knocks out its own gateway.
// A nil entry marks a gateway skipped for corrupt persisted config.
func (c *Compiler) collectGateways(ctx context.Context, gateways []gatewaydomain.Gateway) ([]*readmodel.Data, error) {
	byGateway, err := c.collectAllBulk(ctx)
	if err == nil {
		out := make([]*readmodel.Data, len(gateways))
		for i := range gateways {
			if d, ok := byGateway[gateways[i].ID]; ok {
				out[i] = d
			} else {
				out[i] = &readmodel.Data{}
			}
		}
		return out, nil
	}
	if !errors.Is(err, commonerrors.ErrCorruptData) || errors.Is(err, ErrUnreadablePolicies) {
		// A mass of unreadable policies is systemic, not one tenant's problem:
		// the per-gateway fallback would skip them silently and publish a
		// snapshot without their guardrails.
		return nil, err
	}
	// The bulk scans run in one errgroup, so a corrupt registries row can cancel
	// the policies scan before its check ran. Re-run that check on its own, or the
	// per-gateway fallback below (whose ListByGateway skips unreadable rows with no
	// breaker) would publish a snapshot without the guardrails.
	if _, perr := c.listPolicies(ctx); perr != nil {
		return nil, perr
	}
	c.logger.Warn("bulk snapshot collect hit corrupt persisted config; falling back to per-gateway collect",
		slog.String("component", component),
		slog.String("error", err.Error()))
	return c.collectGatewaysEach(ctx, gateways)
}

// collectAllBulk loads the five gateway-scoped entity tables with one paged
// scan each and groups the rows by gateway in memory. All snapshot data is
// sorted before encoding, so grouping order never affects version hashes.
func (c *Compiler) collectAllBulk(ctx context.Context) (map[ids.GatewayID]*readmodel.Data, error) {
	var (
		consumers     []*consumerdomain.Consumer
		registries    []*registrydomain.Registry
		policies      []*policydomain.Policy
		auths         []*authdomain.Auth
		grants        []*storeaccessdomain.Grant
		storePolicies []*storeaccessdomain.Policy
		budgets       []*keygroupdomain.Budget
		everyone      []*storeaccessdomain.Everyone
		agentAccess   []*storeaccessdomain.AgentAccess
		oauthClients  []*oauthclientdomain.Client
	)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() (err error) {
		consumers, err = listAll(gctx, "consumers", func(ctx context.Context, page int) ([]*consumerdomain.Consumer, int, error) {
			return c.consumers.List(ctx, consumerdomain.ListFilter{Page: listing.Page{Number: page, Size: compilerBulkPageSize}})
		})
		return err
	})
	g.Go(func() (err error) {
		registries, err = listAll(gctx, "registries", func(ctx context.Context, page int) ([]*registrydomain.Registry, int, error) {
			return c.registries.List(ctx, registrydomain.ListFilter{Page: page, Size: compilerBulkPageSize})
		})
		return err
	})
	g.Go(func() (err error) {
		policies, err = c.listPolicies(gctx)
		return err
	})
	g.Go(func() (err error) {
		auths, err = listAll(gctx, "auths", func(ctx context.Context, page int) ([]*authdomain.Auth, int, error) {
			return c.auths.List(ctx, authdomain.ListFilter{Page: listing.Page{Number: page, Size: compilerBulkPageSize}})
		})
		return err
	})
	if c.grants != nil {
		g.Go(func() (err error) {
			grants, err = listAll(gctx, "store grants", func(ctx context.Context, page int) ([]*storeaccessdomain.Grant, int, error) {
				return c.grants.List(ctx, page, compilerBulkPageSize)
			})
			return err
		})
	}
	if c.storePolicies != nil {
		g.Go(func() (err error) {
			storePolicies, err = listAll(gctx, "store policies", func(ctx context.Context, page int) ([]*storeaccessdomain.Policy, int, error) {
				return c.storePolicies.ListPolicies(ctx, page, compilerBulkPageSize)
			})
			return err
		})
	}
	if c.storeEveryone != nil {
		g.Go(func() (err error) {
			everyone, err = listAll(gctx, "store everyone", func(ctx context.Context, page int) ([]*storeaccessdomain.Everyone, int, error) {
				return c.storeEveryone.ListEveryone(ctx, page, compilerBulkPageSize)
			})
			return err
		})
	}
	if c.storeAgents != nil {
		g.Go(func() (err error) {
			agentAccess, err = listAll(gctx, "store agent access", func(ctx context.Context, page int) ([]*storeaccessdomain.AgentAccess, int, error) {
				return c.storeAgents.ListAgentAccess(ctx, page, compilerBulkPageSize)
			})
			return err
		})
	}
	if c.keyGroupBudgets != nil {
		g.Go(func() (err error) {
			budgets, err = listAll(gctx, "key group budgets", func(ctx context.Context, page int) ([]*keygroupdomain.Budget, int, error) {
				return c.keyGroupBudgets.List(ctx, page, compilerBulkPageSize)
			})
			return err
		})
	}
	if c.oauthClients != nil {
		g.Go(func() (err error) {
			oauthClients, err = listAll(gctx, "oauth clients", func(ctx context.Context, page int) ([]*oauthclientdomain.Client, int, error) {
				return c.oauthClients.List(ctx, page, compilerBulkPageSize)
			})
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	byGateway := make(map[ids.GatewayID]*readmodel.Data)
	groupByGateway(byGateway, consumers, func(x *consumerdomain.Consumer) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x consumerdomain.Consumer) { data.Consumers = append(data.Consumers, x) })
	groupByGateway(byGateway, registries, func(x *registrydomain.Registry) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x registrydomain.Registry) { data.Registries = append(data.Registries, x) })
	groupByGateway(byGateway, policies, func(x *policydomain.Policy) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x policydomain.Policy) { data.Policies = append(data.Policies, x) })
	groupByGateway(byGateway, auths, func(x *authdomain.Auth) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x authdomain.Auth) { data.Auths = append(data.Auths, x) })
	groupByGateway(byGateway, grants, func(x *storeaccessdomain.Grant) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x storeaccessdomain.Grant) { data.StoreGrants = append(data.StoreGrants, x) })
	groupByGateway(byGateway, storePolicies, func(x *storeaccessdomain.Policy) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x storeaccessdomain.Policy) {
		data.StorePolicies = append(data.StorePolicies, x)
	})
	groupByGateway(byGateway, budgets, func(x *keygroupdomain.Budget) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x keygroupdomain.Budget) {
		data.KeyGroupBudgets = append(data.KeyGroupBudgets, x)
	})
	groupByGateway(byGateway, everyone, func(x *storeaccessdomain.Everyone) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x storeaccessdomain.Everyone) {
		data.StoreEveryone = append(data.StoreEveryone, x)
	})
	groupByGateway(byGateway, agentAccess, func(x *storeaccessdomain.AgentAccess) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x storeaccessdomain.AgentAccess) {
		data.StoreAgentAccess = append(data.StoreAgentAccess, x)
	})
	groupByGateway(byGateway, oauthClients, func(x *oauthclientdomain.Client) ids.GatewayID { return x.GatewayID }, func(data *readmodel.Data, x oauthclientdomain.Client) {
		data.OAuthClients = append(data.OAuthClients, x)
	})
	for _, data := range byGateway {
		for i := range data.Registries {
			c.attachSharedOAuth(&data.Registries[i])
		}
	}
	return byGateway, nil
}

func groupByGateway[T any](
	buckets map[ids.GatewayID]*readmodel.Data,
	items []*T,
	gatewayID func(*T) ids.GatewayID,
	appendItem func(*readmodel.Data, T),
) {
	for _, item := range items {
		if item == nil {
			continue
		}
		id := gatewayID(item)
		bucket, ok := buckets[id]
		if !ok {
			bucket = &readmodel.Data{}
			buckets[id] = bucket
		}
		appendItem(bucket, *item)
	}
}

// maxUnreadablePolicyPercent is how much of the policies table may be
// unreadable before the compile fails. A few corrupt rows are skipped so the rest
// keep enforcing; a larger share (or every row) is a systemic bug, for instance a
// deploy that changed how settings, stages or mcp_scope decode, and publishing a
// snapshot without those policies would drop their guardrails on every data
// plane. Failing the compile instead leaves running pods on their last known
// good snapshot. The share is global across all tenants, not per tenant. On a
// small table the share rounds down to nothing, so one row is always tolerated
// (see checkUnreadablePolicies).
const maxUnreadablePolicyPercent = 10

// ErrUnreadablePolicies marks the mass-skip failure. It always travels wrapped
// together with commonerrors.ErrCorruptData.
var ErrUnreadablePolicies = errors.New("too many unreadable policies")

// checkUnreadablePolicies fails when the repository skipped too many of the
// total rows it matched. Skipped rows are the ones counted by total but missing
// from the pages. The repository counts and selects in separate statements, so a
// concurrent write can skew skipped slightly; that is accepted. An OFFSET shift
// from concurrent deletes can false-trip, in the safe direction (the last known
// good snapshot is kept and the compile is retried). It trips when no
// row is readable, or when skipped exceeds max(1, total*percent/100): the floor
// keeps a small install from failing on a single bad row (1 of 5 is skipped, 2 of
// 5 trips).
func checkUnreadablePolicies(readable, total int) error {
	skipped := total - readable
	if skipped <= 0 {
		return nil
	}
	limit := max(1, total*maxUnreadablePolicyPercent/100)
	if readable == 0 || skipped > limit {
		return fmt.Errorf("configsnapshot: %d of %d policies are unreadable (limit %d); refusing to publish a snapshot without their guardrails: %w: %w",
			skipped, total, limit, ErrUnreadablePolicies, commonerrors.ErrCorruptData)
	}
	return nil
}

// listPolicies pages every policy and applies the mass-skip breaker.
func (c *Compiler) listPolicies(ctx context.Context) ([]*policydomain.Policy, error) {
	policies, total, err := listAllSkipping(ctx, "policies", func(ctx context.Context, page int) ([]*policydomain.Policy, int, error) {
		return c.policies.List(ctx, policydomain.ListFilter{Page: listing.Page{Number: page, Size: compilerBulkPageSize}})
	})
	if err != nil {
		return nil, err
	}
	if err := checkUnreadablePolicies(len(policies), total); err != nil {
		return nil, err
	}
	return policies, nil
}

// listAll pages one entity table to exhaustion via fetch(page).
func listAll[T any](ctx context.Context, entity string, fetch func(ctx context.Context, page int) ([]T, int, error)) ([]T, error) {
	out := make([]T, 0)
	for page := 1; ; page++ {
		items, _, err := fetch(ctx, page)
		if err != nil {
			if errors.Is(err, commonerrors.ErrNotFound) {
				return out, nil
			}
			return nil, fmt.Errorf("configsnapshot: list %s: %w", entity, err)
		}
		out = append(out, items...)
		if len(items) < compilerBulkPageSize {
			return out, nil
		}
	}
}

// listAllSkipping is listAll for a table whose repository skips rows it cannot
// read (policies, RUN-1663), and also returns the total the last page reported.
// A full page can then come back short, so a short page ends the walk only once
// the total is exhausted too.
func listAllSkipping[T any](ctx context.Context, entity string, fetch func(ctx context.Context, page int) ([]T, int, error)) ([]T, int, error) {
	out := make([]T, 0)
	for page := 1; ; page++ {
		items, total, err := fetch(ctx, page)
		if err != nil {
			if errors.Is(err, commonerrors.ErrNotFound) {
				return out, 0, nil
			}
			return nil, 0, fmt.Errorf("configsnapshot: list %s: %w", entity, err)
		}
		out = append(out, items...)
		if len(items) < compilerBulkPageSize && page*compilerBulkPageSize >= total {
			return out, total, nil
		}
	}
}

// collectGatewaysEach loads each gateway's config concurrently, bounded by
// compilerConcurrency. A nil entry marks a gateway skipped for corrupt
// persisted config; any other collect error fails the whole compile. Callers
// append the results in slice order, so the compiled snapshot stays
// byte-identical to a serial collect and version hashes remain stable.
func (c *Compiler) collectGatewaysEach(ctx context.Context, gateways []gatewaydomain.Gateway) ([]*readmodel.Data, error) {
	results := make([]*readmodel.Data, len(gateways))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(compilerConcurrency)
	for i := range gateways {
		g.Go(func() error {
			var gwData readmodel.Data
			if err := c.collectGateway(gctx, gateways[i].ID, &gwData); err != nil {
				if errors.Is(err, commonerrors.ErrCorruptData) {
					c.logger.Warn("skipping gateway with corrupt persisted config from snapshot",
						slog.String("component", component),
						slog.String("gateway_id", gateways[i].ID.String()),
						slog.String("error", err.Error()))
					return nil
				}
				return err
			}
			results[i] = &gwData
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return results, nil
}

func (c *Compiler) collectGateway(ctx context.Context, gatewayID ids.GatewayID, data *readmodel.Data) error {
	return c.collectGatewayData(ctx, gatewayID, data, false)
}

// collectGatewayData loads one gateway's config. strictPolicies reads the
// gateway's policies with their unreadable-row count and applies the mass-skip
// breaker to them, for callers that read a gateway on its own without the
// whole-table check the bulk path runs.
func (c *Compiler) collectGatewayData(ctx context.Context, gatewayID ids.GatewayID, data *readmodel.Data, strictPolicies bool) error {
	consumers, err := c.consumers.ListByGateway(ctx, gatewayID)
	if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
		return fmt.Errorf("configsnapshot: list consumers for gateway %s: %w", gatewayID, err)
	}
	for _, cs := range consumers {
		if cs == nil {
			continue
		}
		data.Consumers = append(data.Consumers, *cs)
	}

	registries, err := c.listRegistries(ctx, gatewayID)
	if err != nil {
		return err
	}
	data.Registries = append(data.Registries, registries...)
	for i := range data.Registries {
		c.attachSharedOAuth(&data.Registries[i])
	}

	policies, err := c.listGatewayPolicies(ctx, gatewayID, strictPolicies)
	if err != nil {
		return err
	}
	for _, p := range policies {
		if p == nil {
			continue
		}
		data.Policies = append(data.Policies, *p)
	}

	auths, err := c.listAuths(ctx, gatewayID)
	if err != nil {
		return err
	}
	data.Auths = append(data.Auths, auths...)

	if c.grants != nil {
		grants, err := c.grants.ListByGateway(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return fmt.Errorf("configsnapshot: list store grants for gateway %s: %w", gatewayID, err)
		}
		for _, g := range grants {
			if g == nil {
				continue
			}
			data.StoreGrants = append(data.StoreGrants, *g)
		}
	}
	if c.storePolicies != nil {
		storePolicies, err := c.storePolicies.ListPoliciesByGateway(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return fmt.Errorf("configsnapshot: list store policies for gateway %s: %w", gatewayID, err)
		}
		for _, p := range storePolicies {
			if p == nil {
				continue
			}
			data.StorePolicies = append(data.StorePolicies, *p)
		}
	}
	if c.storeEveryone != nil {
		everyone, err := c.storeEveryone.GetEveryone(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return fmt.Errorf("configsnapshot: get store everyone for gateway %s: %w", gatewayID, err)
		}
		if everyone != nil {
			data.StoreEveryone = append(data.StoreEveryone, *everyone)
		}
	}
	if c.storeAgents != nil {
		rows, err := c.storeAgents.ListAgentAccessByGateway(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return fmt.Errorf("configsnapshot: list store agent access for gateway %s: %w", gatewayID, err)
		}
		for _, row := range rows {
			if row != nil {
				data.StoreAgentAccess = append(data.StoreAgentAccess, *row)
			}
		}
	}
	if c.keyGroupBudgets != nil {
		budgets, err := c.keyGroupBudgets.ListByGateway(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return fmt.Errorf("configsnapshot: list key group budgets for gateway %s: %w", gatewayID, err)
		}
		for _, b := range budgets {
			if b == nil {
				continue
			}
			data.KeyGroupBudgets = append(data.KeyGroupBudgets, *b)
		}
	}
	if c.oauthClients != nil {
		clients, err := c.oauthClients.ListByGateway(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return fmt.Errorf("configsnapshot: list oauth clients for gateway %s: %w", gatewayID, err)
		}
		for _, client := range clients {
			if client != nil {
				data.OAuthClients = append(data.OAuthClients, *client)
			}
		}
	}
	return nil
}

func (c *Compiler) listGatewayPolicies(ctx context.Context, gatewayID ids.GatewayID, strict bool) ([]*policydomain.Policy, error) {
	if !strict {
		policies, err := c.policies.ListByGateway(ctx, gatewayID)
		if err != nil && !errors.Is(err, commonerrors.ErrNotFound) {
			return nil, fmt.Errorf("configsnapshot: list policies for gateway %s: %w", gatewayID, err)
		}
		return policies, nil
	}
	policies, total, err := listAllSkipping(ctx, "policies", func(ctx context.Context, page int) ([]*policydomain.Policy, int, error) {
		return c.policies.List(ctx, policydomain.ListFilter{GatewayID: gatewayID, Page: listing.Page{Number: page, Size: compilerBulkPageSize}})
	})
	if err != nil {
		return nil, err
	}
	if err := checkUnreadablePolicies(len(policies), total); err != nil {
		return nil, err
	}
	return policies, nil
}

// attachSharedOAuth works on the snapshot's own copy of a registry: it swaps in
// a new target rather than writing through the one it shares with the
// repository's result.
func (c *Compiler) attachSharedOAuth(reg *registrydomain.Registry) {
	if c.sharedOAuth == nil || reg == nil || reg.MCPTarget == nil || reg.MCPTarget.Auth == nil {
		return
	}
	auth := reg.MCPTarget.Auth
	if auth.Mode != registrydomain.MCPAuthModeForwarded || auth.Registration == registrydomain.RegistrationAuto || auth.ClientSecret != "" {
		return
	}
	// Strict: a snapshot carries the secret as is, so endpoints a data plane
	// would discover later never qualify.
	creds, ok := mcpoauth.SharedClientFor(c.sharedOAuth, mcpoauth.SharedClientQuery{
		Code:         reg.MCPTarget.Code,
		Provider:     auth.Provider,
		ClientID:     auth.ClientID,
		AuthorizeURL: auth.AuthorizeURL,
		TokenURL:     auth.TokenURL,
		Strict:       true,
	})
	if !ok {
		return
	}
	withSecret := *auth
	withSecret.ClientSecret = creds.ClientSecret
	target := *reg.MCPTarget
	target.Auth = &withSecret
	reg.MCPTarget = &target
}

func (c *Compiler) listRegistries(ctx context.Context, gatewayID ids.GatewayID) ([]registrydomain.Registry, error) {
	out := make([]registrydomain.Registry, 0)
	for page := 1; ; page++ {
		items, _, err := c.registries.List(ctx, registrydomain.ListFilter{GatewayID: gatewayID, Page: page, Size: compilerGatewayPageSize})
		if err != nil {
			if errors.Is(err, commonerrors.ErrNotFound) {
				return out, nil
			}
			return nil, fmt.Errorf("configsnapshot: list registries for gateway %s: %w", gatewayID, err)
		}
		for _, r := range items {
			if r == nil {
				continue
			}
			out = append(out, *r)
		}
		if len(items) < compilerGatewayPageSize {
			return out, nil
		}
	}
}

func (c *Compiler) listAuths(ctx context.Context, gatewayID ids.GatewayID) ([]authdomain.Auth, error) {
	out := make([]authdomain.Auth, 0)
	for page := 1; ; page++ {
		items, _, err := c.auths.List(ctx, authdomain.ListFilter{GatewayID: gatewayID, Page: listing.Page{Number: page, Size: compilerGatewayPageSize}})
		if err != nil {
			if errors.Is(err, commonerrors.ErrNotFound) {
				return out, nil
			}
			return nil, fmt.Errorf("configsnapshot: list auths for gateway %s: %w", gatewayID, err)
		}
		for _, a := range items {
			if a == nil {
				continue
			}
			out = append(out, *a)
		}
		if len(items) < compilerGatewayPageSize {
			return out, nil
		}
	}
}

func (c *Compiler) collectCatalog(ctx context.Context, data *readmodel.Data) error {
	providers, err := c.catalog.ListProviders(ctx)
	if err != nil {
		if errors.Is(err, commonerrors.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("configsnapshot: list providers: %w", err)
	}
	data.Providers = append(data.Providers, providers...)

	// One models query per provider; run them concurrently and append in
	// provider order so the snapshot bytes stay deterministic.
	modelsByProvider := make([][]catalogdomain.Model, len(providers))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(compilerConcurrency)
	for i := range providers {
		g.Go(func() error {
			models, err := c.catalog.ListModelsByProviderCode(gctx, providers[i].Code)
			if err != nil {
				if errors.Is(err, commonerrors.ErrNotFound) {
					return nil
				}
				return fmt.Errorf("configsnapshot: list models for provider %s: %w", providers[i].Code, err)
			}
			modelsByProvider[i] = models
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	for i := range providers {
		for j := range modelsByProvider[i] {
			data.CatalogModels = append(data.CatalogModels, readmodel.CatalogModel{
				ProviderCode: providers[i].Code,
				Model:        modelsByProvider[i][j],
			})
		}
	}
	return nil
}

func sortData(data *readmodel.Data) {
	sort.SliceStable(data.TenantCaps, func(i, j int) bool { return data.TenantCaps[i].TenantID < data.TenantCaps[j].TenantID })
	sort.SliceStable(data.SessionRevocations, func(i, j int) bool {
		a, b := data.SessionRevocations[i], data.SessionRevocations[j]
		if a.GatewayID != b.GatewayID {
			return a.GatewayID < b.GatewayID
		}
		if a.Org != b.Org {
			return a.Org < b.Org
		}
		return a.Subject < b.Subject
	})
	sort.SliceStable(data.Gateways, func(i, j int) bool { return data.Gateways[i].ID.String() < data.Gateways[j].ID.String() })
	sort.SliceStable(data.Consumers, func(i, j int) bool { return data.Consumers[i].ID.String() < data.Consumers[j].ID.String() })
	sort.SliceStable(data.Registries, func(i, j int) bool { return data.Registries[i].ID.String() < data.Registries[j].ID.String() })
	sort.SliceStable(data.Policies, func(i, j int) bool { return data.Policies[i].ID.String() < data.Policies[j].ID.String() })
	sort.SliceStable(data.Auths, func(i, j int) bool { return data.Auths[i].ID.String() < data.Auths[j].ID.String() })
	sort.SliceStable(data.StoreGrants, func(i, j int) bool {
		a, b := data.StoreGrants[i], data.StoreGrants[j]
		if a.GatewayID != b.GatewayID {
			return a.GatewayID.String() < b.GatewayID.String()
		}
		if a.CatalogCode != b.CatalogCode {
			return a.CatalogCode < b.CatalogCode
		}
		return a.RegistryID.String() < b.RegistryID.String()
	})
	sort.SliceStable(data.StorePolicies, func(i, j int) bool {
		a, b := data.StorePolicies[i], data.StorePolicies[j]
		if a.GatewayID != b.GatewayID {
			return a.GatewayID.String() < b.GatewayID.String()
		}
		if a.PrincipalType != b.PrincipalType {
			return a.PrincipalType < b.PrincipalType
		}
		return a.PrincipalID < b.PrincipalID
	})
	sort.SliceStable(data.StoreEveryone, func(i, j int) bool {
		return data.StoreEveryone[i].GatewayID.String() < data.StoreEveryone[j].GatewayID.String()
	})
	sort.SliceStable(data.StoreAgentAccess, func(i, j int) bool {
		a, b := data.StoreAgentAccess[i], data.StoreAgentAccess[j]
		if a.GatewayID != b.GatewayID {
			return a.GatewayID.String() < b.GatewayID.String()
		}
		if a.PrincipalType != b.PrincipalType {
			return a.PrincipalType < b.PrincipalType
		}
		return a.PrincipalID < b.PrincipalID
	})
	sort.SliceStable(data.KeyGroupBudgets, func(i, j int) bool {
		a, b := data.KeyGroupBudgets[i], data.KeyGroupBudgets[j]
		if a.GatewayID != b.GatewayID {
			return a.GatewayID.String() < b.GatewayID.String()
		}
		return a.GroupID < b.GroupID
	})
	sort.SliceStable(data.OAuthClients, func(i, j int) bool {
		a, b := data.OAuthClients[i], data.OAuthClients[j]
		if a.GatewayID != b.GatewayID {
			return a.GatewayID.String() < b.GatewayID.String()
		}
		return a.ClientID < b.ClientID
	})
	sort.SliceStable(data.Providers, func(i, j int) bool { return data.Providers[i].Code < data.Providers[j].Code })
	sort.SliceStable(data.CatalogModels, func(i, j int) bool {
		if data.CatalogModels[i].ProviderCode != data.CatalogModels[j].ProviderCode {
			return data.CatalogModels[i].ProviderCode < data.CatalogModels[j].ProviderCode
		}
		if data.CatalogModels[i].Model.Slug != data.CatalogModels[j].Model.Slug {
			return data.CatalogModels[i].Model.Slug < data.CatalogModels[j].Model.Slug
		}
		return data.CatalogModels[i].Model.ID.String() < data.CatalogModels[j].Model.ID.String()
	})
	sort.SliceStable(data.PlaygroundTokenKeys, func(i, j int) bool {
		if data.PlaygroundTokenKeys[i].KID != data.PlaygroundTokenKeys[j].KID {
			return data.PlaygroundTokenKeys[i].KID < data.PlaygroundTokenKeys[j].KID
		}
		return data.PlaygroundTokenKeys[i].PEM < data.PlaygroundTokenKeys[j].PEM
	})
}
