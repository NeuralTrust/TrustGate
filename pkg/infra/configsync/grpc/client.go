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

package grpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/secretstore"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	usagedomain "github.com/NeuralTrust/TrustGate/pkg/domain/usage"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

// Client is the data-plane end of the config-sync transport. It implements
// configsync.ConfigFetcher (Fetch via GetSnapshot) and configsync.StreamTransport
// (Watch/Ack via the long-lived Sync stream), reconnecting the Sync stream on
// break.
type Client struct {
	conn       *grpc.ClientConn
	cli        snapshotpb.ConfigSyncClient
	instanceID string
	endpoint   string
	logger     *slog.Logger

	// streamCtx owns the lifecycle of the long-lived Sync stream so it is not
	// bound to any single Watch/Ack caller's context; cancelling it (via Close)
	// tears the stream down for shutdown.
	streamCtx    context.Context
	streamCancel context.CancelFunc

	mu                  sync.Mutex
	stream              snapshotpb.ConfigSync_SyncClient
	streamCancelCurrent context.CancelFunc
	lastApplied         string
	recvMu              sync.Mutex
	// sendSlot serialises sends on the stream; a one-slot channel rather than
	// a mutex so a caller can stop waiting when its context ends.
	sendSlot chan struct{}

	usageSink    UsageSink
	acceptsUsage atomic.Bool

	heartbeat *snapshotpb.Heartbeat
	// secretStores reports the secret stores this plane loaded, read at each
	// heartbeat; nil reports none.
	secretStores func() []secretstore.Status
	// secretRefs reports the outcome of the references this plane resolved,
	// read at each heartbeat; nil reports none.
	secretRefs        func() secretstore.RefHealth
	heartbeatInterval time.Duration

	layered   bool
	fragments fragmentCache

	sealingKeys         SealingKeyStore
	sealingTriedVersion string
	sealingFetchOnce    sync.Once
	sealingFetches      metric.Int64Counter
}

// UsageSink receives the usage snapshots and changes the control plane
// pushes on the Sync stream.
type UsageSink interface {
	ApplySnapshot(snapshot usagedomain.Snapshot)
	ApplyChanges(states []usagedomain.TenantState)
}

// SetUsageSink routes usage messages to sink. Without one they are dropped,
// which is what a data plane that does not enforce usage wants.
func (c *Client) SetUsageSink(sink UsageSink) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	c.usageSink = sink
	c.acceptsUsage.Store(sink != nil)
}

// recvLimit lifts gRPC's 4 MiB receive default: the control plane sends every
// exhausted tenant in one usage message when the stream opens, and a message
// over the limit would break the whole stream, config notices included.
func recvLimit(maxBytes int) grpc.DialOption {
	return grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxBytes))
}

// NewClient dials the control plane with TLS (or dev-insecure), per-RPC bearer
// credentials, keepalive tuning and the configured receive limit.
func NewClient(cfg config.ConfigSyncConfig, logger *slog.Logger) (*Client, error) {
	creds, err := clientTransportCredentials(cfg)
	if err != nil {
		return nil, err
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithPerRPCCredentials(newBearerPerRPCCredentials(cfg)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                cfg.GRPCKeepaliveTime,
			Timeout:             cfg.GRPCKeepaliveTimeout,
			PermitWithoutStream: true,
		}),
		recvLimit(cfg.MaxRecvBytes()),
	}
	conn, err := grpc.NewClient(cfg.GRPCEndpoint, opts...)
	if err != nil {
		return nil, fmt.Errorf("configsync: dial %q: %w", cfg.GRPCEndpoint, err)
	}
	c := newClient(conn, cfg.InstanceID, logger)
	c.endpoint = cfg.GRPCEndpoint
	c.heartbeatInterval = cfg.HeartbeatEvery()
	c.layered = cfg.LayeredPull
	return c, nil
}

// Endpoint returns the control-plane gRPC address the client dials.
func (c *Client) Endpoint() string {
	return c.endpoint
}

// ClientConn exposes the underlying connection so sibling services (e.g. the
// StoreInstallations persistence channel) can be multiplexed over the same
// egress-only dial instead of opening a second connection.
func (c *Client) ClientConn() *grpc.ClientConn {
	return c.conn
}

func newClient(conn *grpc.ClientConn, instanceID string, logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.Default()
	}
	streamCtx, streamCancel := context.WithCancel(context.Background())
	return &Client{
		conn:         conn,
		cli:          snapshotpb.NewConfigSyncClient(conn),
		instanceID:   instanceID,
		logger:       logger,
		streamCtx:    streamCtx,
		streamCancel: streamCancel,
		sendSlot:     make(chan struct{}, 1),
	}
}

// lockSend takes the send slot, or returns ctx's error if ctx ends first.
func (c *Client) lockSend(ctx context.Context) error {
	select {
	case c.sendSlot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) unlockSend() { <-c.sendSlot }

// Close cancels the Sync stream context and tears down the underlying
// connection, unblocking any in-flight stream receive.
func (c *Client) Close() error {
	c.streamCancel()
	return c.conn.Close()
}

// Fetch pulls the current snapshot: as a manifest plus the fragments the data
// plane does not hold yet when layered pull is on and the control plane serves
// it, and as one blob via GetSnapshot otherwise.
func (c *Client) Fetch(ctx context.Context, etag string) ([]byte, string, bool, error) {
	started := time.Now()
	var (
		raw         []byte
		version     string
		notModified bool
		err         error
	)
	if c.layered {
		raw, version, notModified, err = c.fetchLayeredOrSnapshot(ctx, etag, started)
	} else {
		raw, version, notModified, err = c.fetchSnapshotLogged(ctx, etag, started, "")
	}
	if err == nil && !notModified {
		c.ensureSealingKeys(ctx, raw, version)
	}
	return raw, version, notModified, fetchErr(err)
}

// fetchSnapshotLogged pulls the single blob and logs the pull; fallbackReason
// names why a layered pull gave way to it, when one did.
func (c *Client) fetchSnapshotLogged(ctx context.Context, etag string, started time.Time, fallbackReason string) ([]byte, string, bool, error) {
	raw, version, notModified, err := c.fetchSnapshot(ctx, etag)
	if err != nil {
		return nil, "", false, err
	}
	if notModified {
		c.logUpToDate("full", version)
	} else {
		c.logFullPull(version, len(raw), started, fallbackReason)
	}
	return raw, version, notModified, nil
}

func (c *Client) fetchSnapshot(ctx context.Context, etag string) ([]byte, string, bool, error) {
	// An early return must end the server stream, or it stays open until the
	// worker stops.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := c.cli.GetSnapshot(ctx, &snapshotpb.GetSnapshotRequest{AppliedVersion: etag, InstanceId: c.instanceID, AcceptsSecretRefs: true, AcceptsSealedCredentials: c.acceptsSealed()})
	if err != nil {
		return nil, "", false, fmt.Errorf("configsync: get snapshot: %w", err)
	}
	first, err := stream.Recv()
	if err != nil {
		return nil, "", false, fmt.Errorf("configsync: read snapshot header: %w", err)
	}
	header := first.GetHeader()
	if header == nil {
		return nil, "", false, fmt.Errorf("configsync: first snapshot chunk is not a header")
	}
	if header.GetNotModified() {
		return nil, header.GetVersion(), true, nil
	}
	total := header.GetTotalBytes()
	if total < 0 || total > maxSnapshotBytes {
		return nil, "", false, fmt.Errorf("configsync: snapshot header size %d out of bounds", total)
	}
	buf := make([]byte, 0, total)
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", false, fmt.Errorf("configsync: read snapshot chunk: %w", err)
		}
		buf = append(buf, msg.GetData()...)
		if int64(len(buf)) > maxSnapshotBytes {
			return nil, "", false, fmt.Errorf("configsync: snapshot body exceeds %d bytes", int64(maxSnapshotBytes))
		}
	}
	if int64(len(buf)) != total {
		return nil, "", false, fmt.Errorf("configsync: snapshot body length %d != header total %d", len(buf), total)
	}
	return buf, header.GetVersion(), false, nil
}

// Watch blocks for the next VersionNotice on the Sync stream, reopening the
// stream (and re-sending Hello) when it is not yet established or has broken.
func (c *Client) Watch(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	stream, err := c.ensureStream(ctx)
	if err != nil {
		return "", err
	}
	for {
		type recvResult struct {
			msg *snapshotpb.ServerMessage
			err error
		}
		result := make(chan recvResult, 1)
		go func() {
			msg, err := stream.Recv()
			result <- recvResult{msg: msg, err: err}
		}()
		select {
		case <-ctx.Done():
			c.resetStream(stream)
			<-result
			return "", ctx.Err()
		case received := <-result:
			if received.err != nil {
				c.resetStream(stream)
				if err := ctx.Err(); err != nil {
					return "", err
				}
				return "", streamErr("watch recv", received.err)
			}
			if notice := received.msg.GetNotice(); notice != nil {
				return notice.GetVersion(), nil
			}
			if usage := received.msg.GetUsage(); usage != nil && c.usageSink != nil {
				c.usageSink.ApplySnapshot(usageSnapshotFromProto(usage))
			}
			if changes := received.msg.GetUsageChanges(); changes != nil && c.usageSink != nil {
				states, dropped := usageChangesFromProto(changes)
				if dropped > 0 {
					c.logger.WarnContext(ctx, "configsync: dropped usage changes that cannot be applied", slog.Int("dropped", dropped))
				}
				c.usageSink.ApplyChanges(states)
			}
		}
	}
}

// Ack reports the applied version to the control plane over the Sync stream.
func (c *Client) Ack(ctx context.Context, appliedVersion string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.lockSend(ctx); err != nil {
		return err
	}
	defer c.unlockSend()
	if err := ctx.Err(); err != nil {
		return err
	}
	stream, err := c.ensureStream(ctx)
	if err != nil {
		return err
	}
	ack := &snapshotpb.ClientMessage{Msg: &snapshotpb.ClientMessage_Ack{Ack: &snapshotpb.Ack{AppliedVersion: appliedVersion}}}
	result := make(chan error, 1)
	go func() { result <- stream.Send(ack) }()
	select {
	case <-ctx.Done():
		c.resetStream(stream)
		<-result
		return ctx.Err()
	case err := <-result:
		if err != nil {
			c.resetStream(stream)
			return fmt.Errorf("configsync: ack send: %w", err)
		}
	}
	c.mu.Lock()
	c.lastApplied = appliedVersion
	c.mu.Unlock()
	return nil
}

func (c *Client) ensureStream(ctx context.Context) (snapshotpb.ConfigSync_SyncClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.stream != nil {
		return c.stream, nil
	}
	streamCtx, streamCancel := context.WithCancel(c.streamCtx)
	stream, err := c.cli.Sync(streamCtx)
	if err != nil {
		streamCancel()
		return nil, streamErr("open sync stream", err)
	}
	hello := &snapshotpb.ClientMessage{Msg: &snapshotpb.ClientMessage_Hello{Hello: &snapshotpb.Hello{
		InstanceId:               c.instanceID,
		LastAppliedVersion:       c.lastApplied,
		AcceptsUsage:             c.acceptsUsage.Load(),
		AcceptsUsageChanges:      c.acceptsUsage.Load(),
		AcceptsManagedLimit:      c.acceptsUsage.Load(),
		AcceptsLayered:           c.layered,
		AcceptsSecretRefs:        true,
		AcceptsSealedCredentials: c.sealingKeys != nil,
	}}}
	helloResult := make(chan error, 1)
	go func() { helloResult <- stream.Send(hello) }()
	select {
	case <-ctx.Done():
		streamCancel()
		<-helloResult
		return nil, ctx.Err()
	case err := <-helloResult:
		if err == nil {
			break
		}
		streamCancel()
		return nil, streamErr("send hello", err)
	}
	if hb := c.currentHeartbeatLocked(); hb != nil {
		heartbeat := &snapshotpb.ClientMessage{Msg: &snapshotpb.ClientMessage_Heartbeat{Heartbeat: hb}}
		heartbeatResult := make(chan error, 1)
		go func() { heartbeatResult <- stream.Send(heartbeat) }()
		select {
		case <-ctx.Done():
			streamCancel()
			<-heartbeatResult
			return nil, ctx.Err()
		case err := <-heartbeatResult:
			if err != nil {
				streamCancel()
				return nil, streamErr("send heartbeat", err)
			}
		}
	}
	c.stream = stream
	c.streamCancelCurrent = streamCancel
	return stream, nil
}

func (c *Client) resetStream(stream snapshotpb.ConfigSync_SyncClient) {
	c.mu.Lock()
	if c.stream != stream {
		c.mu.Unlock()
		return
	}
	cancel := c.streamCancelCurrent
	c.stream = nil
	c.streamCancelCurrent = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// streamErr wraps a broken Sync-stream error under op, tagging it with
// configsync.ErrTransportUnavailable when the disconnect is expected and
// self-healing so the worker logs a reconnect at WARN instead of ERROR.
func streamErr(op string, err error) error {
	if recoverableStreamErr(err) {
		return fmt.Errorf("configsync: %s: %w: %w", op, configsync.ErrTransportUnavailable, err)
	}
	if status.Code(err) == codes.Unauthenticated {
		return fmt.Errorf("configsync: %s: %w: %w", op, configsync.ErrTransportUnauthenticated, err)
	}
	return fmt.Errorf("configsync: %s: %w", op, err)
}

// fetchErr marks a transient transport failure of a pull as
// ErrTransportUnavailable, as streamErr does for the stream.
func fetchErr(err error) error {
	if err == nil || errors.Is(err, configsync.ErrTransportUnavailable) || !recoverableStreamErr(err) {
		return err
	}
	return fmt.Errorf("%w: %w", configsync.ErrTransportUnavailable, err)
}

// recoverableStreamErr reports whether a Sync-stream error is an expected,
// self-healing disconnect: a control-plane restart/rollout (graceful GOAWAY
// surfaces as codes.Unavailable), a cancelled stream, or a clean EOF.
func recoverableStreamErr(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return true
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.Canceled:
		return true
	default:
		return false
	}
}
