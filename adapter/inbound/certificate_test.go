package inbound_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/httpclient"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testProvider struct {
	certificate.Adapter
	stages []adapter.StartStage
	closed int
	fail   error
}

func (p *testProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	panic("unexpected handshake")
}

func (p *testProvider) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	p.stages = append(p.stages, stage)
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error { p.closed++; return nil })
	}
	if stage == adapter.StartStateStart {
		return p.fail
	}
	return nil
}

func TestInboundCertificateProvider(t *testing.T) {
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), outbound.NewManager(nil, nil, option.OutboundReference{Tag: ""}))
	logger := log.NewNOPFactory().Logger()
	clients := httpclient.NewManager(ctx, logger, nil, "")
	// Each inline provider resolves a private transport, just like ACME.
	// Its detour stays visible to routing only while the provider is live.
	checkClients := func(want int) {
		t.Helper()
		refs, _ := clients.References()
		require.Len(t, refs, want)
	}
	registry := certificate.NewRegistry()
	certificate.Register(registry, "test", func(ctx context.Context, logger log.ContextLogger, tag string, p *testProvider) (adapter.CertificateProviderService, error) {
		if tag == "" {
			var client option.HTTPClientOptions
			client.Detour = option.OutboundReference{Tag: "provider-out"}
			if _, err := clients.ResolveTransport(ctx, logger, client); err != nil {
				return nil, err
			}
		}
		p.Adapter = certificate.NewAdapter("test", tag)
		return p, nil
	})
	providers := certificate.NewManager(registry)
	ctx = service.ContextWith[adapter.CertificateProviderManager](ctx, providers)
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	inbounds := inbound.NewRegistry()
	http.RegisterInbound(inbounds)
	manager := inbound.NewManager(inbounds, nil)
	create := func(tag string, provider *option.CertificateProviderOptions, invalid bool) error {
		var opts option.HTTPInboundOptions
		opts.TLS = &option.InboundTLSOptions{Enabled: true, CertificateProvider: provider, Insecure: invalid}
		return manager.Create(ctx, nil, logger, tag, C.TypeHTTP, &opts)
	}
	inline := func(p *testProvider) *option.CertificateProviderOptions {
		return &option.CertificateProviderOptions{Type: "test", Options: &p}
	}
	shared, first := new(testProvider), new(testProvider)
	require.NoError(t, providers.Create(ctx, logger, "shared", "test", &shared))
	require.NoError(t, create("one", inline(first), false))
	require.Empty(t, first.stages)
	require.ErrorContains(t, create("one", inline(new(testProvider)), false), "duplicate inbound tag")
	require.NoError(t, create("unused", inline(new(testProvider)), false))
	require.NoError(t, manager.Remove("unused"))
	require.Len(t, providers.CertificateProviders(), 2)
	checkClients(1)
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("providers", providers, stage))
		require.NoError(t, scope.Start("inbounds", manager, stage))
	}
	require.Equal(t, adapter.ListStartStages, first.stages)
	require.NoError(t, create("two", &option.CertificateProviderOptions{Tag: "shared"}, false))
	require.NoError(t, manager.Remove("two"))
	require.Zero(t, shared.closed)

	previous := providers.CertificateProviders()
	second := new(testProvider)
	require.NoError(t, create("one", inline(second), false))
	require.Equal(t, 1, first.closed)
	require.Equal(t, adapter.ListStartStages, second.stages)
	require.Len(t, providers.CertificateProviders(), 2)
	require.Same(t, first, previous[1])
	require.Error(t, create("one", inline(new(testProvider)), true))
	require.Len(t, providers.CertificateProviders(), 2)
	require.Zero(t, second.closed)
	checkClients(1)
	require.NoError(t, manager.Remove("one"))
	require.Equal(t, 1, second.closed)
	checkClients(0)
	require.Len(t, providers.CertificateProviders(), 1)

	failed := &testProvider{fail: errors.New("provider failed")}
	require.ErrorIs(t, create("one", inline(failed), false), failed.fail)
	require.Equal(t, 1, failed.closed)
	require.Empty(t, manager.Inbounds())
	require.Len(t, providers.CertificateProviders(), 1)
	// The provider can start successfully and still need cleanup if the
	// listener cannot bind.
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer busy.Close()
	blocked := new(testProvider)
	var opts option.HTTPInboundOptions
	opts.ListenPort = uint16(busy.Addr().(*net.TCPAddr).Port)
	opts.TLS = &option.InboundTLSOptions{Enabled: true, CertificateProvider: inline(blocked)}
	addrInUse := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		// Winsock returns WSAEADDRINUSE, distinct from Go's synthetic EADDRINUSE.
		addrInUse = syscall.Errno(10048)
	}
	require.ErrorIs(t, manager.Create(ctx, nil, logger, "one", C.TypeHTTP, &opts), addrInUse)
	require.Equal(t, adapter.ListStartStages, blocked.stages)
	require.Equal(t, 1, blocked.closed)
	checkClients(0)
	require.Len(t, providers.CertificateProviders(), 1)

	last := new(testProvider)
	require.NoError(t, create("one", inline(last), false))
	require.NoError(t, manager.Close())
	checkClients(0)
	require.Equal(t, 1, last.closed)
	require.Len(t, providers.CertificateProviders(), 1)
	require.Zero(t, shared.closed)
	require.NoError(t, scope.Close())
	require.Equal(t, 1, shared.closed)
	require.Equal(t, 1, last.closed)
}
