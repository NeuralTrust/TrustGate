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

package proxy

import (
	"context"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
)

// probeHold carries, through one request's failover loop, the readmission
// probe slot of the route being called. Every route is admitted right before
// its first attempt; a slot whose call ends with no success or failure
// recorded is released when the loop moves on or returns.
type probeHold struct {
	lb     *loadbalancer.LoadBalancer
	ticket loadbalancer.ProbeTicket
	open   bool
}

func (p *probeHold) admit(ctx context.Context, route routingdomain.Route, lastResort bool) bool {
	p.settle(ctx)
	if p.lb == nil {
		return true
	}
	ticket, admitted := p.lb.AdmitCall(ctx, route, lastResort)
	p.ticket, p.open = ticket, ticket.Held()
	return admitted
}

func (p *probeHold) succeeded(ctx context.Context, bk *domain.Registry) {
	if p.lb == nil {
		return
	}
	p.lb.ReportProbeSuccess(ctx, bk, p.ticket)
	p.open = false
}

func (p *probeHold) failed(ctx context.Context, bk *domain.Registry, reason error) {
	if p.lb == nil {
		return
	}
	p.lb.ReportFailure(ctx, bk, reason)
	p.open = false
}

func (p *probeHold) settle(ctx context.Context) {
	if p.open {
		p.lb.ReleaseProbe(ctx, p.ticket)
	}
	p.ticket, p.open = loadbalancer.ProbeTicket{}, false
}
