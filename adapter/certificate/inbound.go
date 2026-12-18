package certificate

import (
	"context"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

type inboundKey struct{}

// InboundProviders collects only the inline providers created by one inbound.
// A failed constructor must not leave anything in the box's provider list.
type InboundProviders struct {
	manager   *Manager
	providers []adapter.CertificateProviderService
}

func (p *InboundProviders) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, inboundKey{}, p)
}

// Start catches up a runtime inbound before it begins accepting connections.
// At box startup the certificate manager runs these stages itself.
func (p *InboundProviders) Start() error {
	m := p.manager
	if m == nil {
		return nil
	}
	m.access.Lock()
	scope, stage := m.scope, m.stage
	m.access.Unlock()
	if scope == nil {
		return E.New("certificate provider manager not started")
	}
	for _, current := range adapter.ListStartStages {
		if current > stage {
			break
		}
		if err := startProviders(scope, p.providers, current); err != nil {
			return err
		}
	}
	return nil
}

// Register publishes the accepted inbound's providers for route references.
func (p *InboundProviders) Register() {
	if m := p.manager; m != nil {
		m.access.Lock()
		m.providers = append(m.providers, p.providers...)
		m.access.Unlock()
	}
}

func (p *InboundProviders) Close() error {
	if p.manager == nil {
		return nil
	}
	m := p.manager
	providers := p.providers
	*p = InboundProviders{}
	m.access.Lock()
	scope := m.scope
	// CertificateProviders hands out the last snapshot to readers.
	m.providers = slices.DeleteFunc(slices.Clone(m.providers), func(provider adapter.CertificateProviderService) bool {
		return slices.Contains(providers, provider)
	})
	m.access.Unlock()
	if scope == nil {
		return nil
	}
	var err error
	for _, provider := range slices.Backward(providers) {
		err = E.Errors(err, scope.CloseChild(provider))
	}
	return err
}
