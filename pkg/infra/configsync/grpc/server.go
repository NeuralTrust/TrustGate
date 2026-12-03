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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

const defaultGracefulStopTimeout = 5 * time.Second

// Server serves Config Sync on the private socket and an optional public TLS socket.
type Server struct {
	*listenerServer
	public              *listenerServer
	gracefulStopTimeout time.Duration
}

type listenerServer struct {
	srv    *grpc.Server
	lis    net.Listener
	name   string
	logger *slog.Logger
}

// ServiceRegistration registers one more service on the listener, behind the same
// auth interceptors as the rest.
type ServiceRegistration func(grpc.ServiceRegistrar)

// NewServer binds the configured sockets and registers all Config Sync services on each.
func NewServer(cfg config.ConfigSyncConfig, svc snapshotpb.ConfigSyncServer, installations snapshotpb.StoreInstallationsServer, auth *AuthInterceptor, logger *slog.Logger, extra ...ServiceRegistration) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	creds, err := serverTransportCredentials(cfg)
	if err != nil {
		return nil, err
	}
	mode := cfg.GRPCPublicMode
	switch mode {
	case "":
		mode = config.ConfigSyncPublicEnforce
	case config.ConfigSyncPublicObserve, config.ConfigSyncPublicEnforce:
	default:
		return nil, errors.New("configsync: CONFIG_SYNC_GRPC_PUBLIC_MODE must be observe or enforce")
	}
	if cfg.GRPCPublicListenAddr != "" {
		if creds == nil {
			return nil, errors.New("configsync: public listener requires CONFIG_SYNC_GRPC_TLS_CERT and CONFIG_SYNC_GRPC_TLS_KEY")
		}
		if mode == config.ConfigSyncPublicEnforce && !cfg.AcceptsSignedTokens() {
			return nil, errors.New("configsync: public enforcement requires signed or composite authentication")
		}
	}
	opts := []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    cfg.GRPCKeepaliveTime,
			Timeout: cfg.GRPCKeepaliveTimeout,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             cfg.GRPCKeepaliveTime / 2,
			PermitWithoutStream: true,
		}),
	}
	if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}
	counter, err := otel.Meter("trustgate/configsync").Int64Counter(listenerAdmissionsMetric, metric.WithDescription("Config Sync listener decisions after token verification"))
	if err != nil {
		logger.Warn("config-sync listener metrics unavailable", slog.Any("error", err))
	}
	listen := func(addr, mode string) (*listenerServer, error) {
		listenerAuth := *auth
		listenerAuth.listener = listenerPolicy{mode: mode, counter: counter}
		name := listenerAuth.listener.name()
		lis, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("configsync: listen on %s socket %q: %w", name, addr, err)
		}
		socketOpts := append(opts,
			grpc.ChainUnaryInterceptor(listenerAuth.UnaryServerInterceptor()),
			grpc.ChainStreamInterceptor(listenerAuth.StreamServerInterceptor()))
		gsrv := grpc.NewServer(socketOpts...)
		snapshotpb.RegisterConfigSyncServer(gsrv, svc)
		for _, register := range extra {
			register(gsrv)
		}
		if installations != nil {
			snapshotpb.RegisterStoreInstallationsServer(gsrv, installations)
			if operations, ok := installations.(installationOperationsServer); ok {
				registerInstallationOperationsServer(gsrv, operations)
			}
		}
		return &listenerServer{srv: gsrv, lis: lis, name: name, logger: logger}, nil
	}
	private, err := listen(cfg.GRPCListenAddr, "")
	if err != nil {
		return nil, err
	}
	server := &Server{listenerServer: private, gracefulStopTimeout: defaultGracefulStopTimeout}
	if cfg.GRPCPublicListenAddr != "" {
		server.public, err = listen(cfg.GRPCPublicListenAddr, mode)
		if err != nil {
			return nil, errors.Join(err, private.shutdown(defaultGracefulStopTimeout))
		}
	}
	return server, nil
}

// Run serves until Shutdown is called, mapping the graceful-stop signal to a
// clean nil return.
func (s *Server) Run() error {
	if s.public == nil {
		return s.serve()
	}
	var group errgroup.Group
	for _, l := range []*listenerServer{s.listenerServer, s.public} {
		group.Go(func() error {
			if err := l.serve(); err != nil {
				s.srv.Stop()
				s.public.srv.Stop()
				return err
			}
			return nil
		})
	}
	return group.Wait()
}

func (s *listenerServer) serve() error {
	s.logger.Info("config-sync gRPC server listening",
		slog.String("component", component), slog.String("listener", s.name), slog.String("addr", s.lis.Addr().String()))
	if err := s.srv.Serve(s.lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("configsync: serve %s: %w", s.name, err)
	}
	return nil
}

// Shutdown drains all configured sockets concurrently and releases their ports.
func (s *Server) Shutdown() error {
	if s.public == nil {
		return s.shutdown(s.gracefulStopTimeout)
	}
	var group errgroup.Group
	group.Go(func() error { return s.shutdown(s.gracefulStopTimeout) })
	group.Go(func() error { return s.public.shutdown(s.gracefulStopTimeout) })
	return group.Wait()
}

func (s *listenerServer) shutdown(timeout time.Duration) error {
	timer := time.AfterFunc(timeout, func() {
		s.logger.Warn("config-sync gRPC graceful shutdown timed out", slog.String("component", component), slog.String("listener", s.name))
		s.srv.Stop()
	})
	defer timer.Stop()
	s.srv.GracefulStop()
	if err := s.lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("configsync: close %s socket: %w", s.name, err)
	}
	return nil
}
