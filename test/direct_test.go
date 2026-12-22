package main

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// Since this is a feature one-off added by outsiders, I won't address these anymore.
func _TestProxyProtocol(t *testing.T) {
	startInstance(t, option.Options{
		Inbounds: []option.Inbound{
			{
				Type: C.TypeMixed,
				Tag:  "mixed-in",
				Options: &option.HTTPMixedInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
						ListenPort: clientPort,
					},
				},
			},
			{
				Type: C.TypeDirect,
				Options: &option.DirectInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:        common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
						ListenPort:    serverPort,
						ProxyProtocol: true,
					},
				},
			},
		},
		Outbounds: []option.Outbound{
			{
				Type: C.TypeDirect,
			},
			{
				Type: C.TypeDirect,
				Tag:  "proxy-out",
				Options: &option.DirectOutboundOptions{
					OverrideAddress: "127.0.0.1",
					OverridePort:    serverPort,
					ProxyProtocol:   2,
				},
			},
		},
		Route: &option.RouteOptions{
			Rules: []option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"mixed-in"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,

							RouteOptions: option.RouteActionOptions{
								Outbound: option.OutboundReference{Tag: "proxy-out"},
							},
						},
					},
				},
			},
		},
	})
	testSuit(t, clientPort, testPort)
}

func TestDirectUDPOverridePort(t *testing.T) {
	for _, testCase := range []struct {
		name          string
		overrideHost  string
		unmapDisabled bool
		resolve       bool
		fakeIP        bool
	}{
		{name: "mapped"},
		{name: "unmapped", unmapDisabled: true},
		{name: "unmapped after resolve", unmapDisabled: true, resolve: true},
		{name: "mapped address and port", overrideHost: "override.test"},
		{name: "unmapped address and port", overrideHost: "override.test", unmapDisabled: true},
		{name: "fakeip", unmapDisabled: true, fakeIP: true},
		{name: "fakeip with domain mapping", fakeIP: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			echo := startUDPEcho(t)
			original, err := net.ListenUDP("udp4", &net.UDPAddr{IP: echo.IP})
			require.NoError(t, err)
			defer original.Close()
			originalPort := uint16(original.LocalAddr().(*net.UDPAddr).Port)
			const domain = "loopback.test"
			hosts := new(badjson.TypedMap[string, badoption.Listable[netip.Addr]])
			resolveHost := domain
			if testCase.overrideHost != "" {
				resolveHost = testCase.overrideHost
			}
			hosts.Put(resolveHost, []netip.Addr{localIP})
			servers := []option.DNSServerOptions{{Type: C.DNSTypeHosts, Tag: "hosts", Options: &option.HostsDNSServerOptions{Predefined: hosts}}}
			if testCase.fakeIP {
				servers = append(servers, option.DNSServerOptions{
					Type: C.DNSTypeFakeIP, Tag: "fakeip", Options: &option.FakeIPDNSServerOptions{
						Inet4Range: common.Ptr(badoption.Prefix(netip.MustParsePrefix("198.18.0.0/15"))),
					},
				})
			}
			udpRule := func(action option.RuleAction) option.Rule {
				return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{Network: []string{N.NetworkUDP}},
					RuleAction:     action,
				}}
			}
			var rules []option.Rule
			if testCase.resolve {
				rules = append(rules, udpRule(option.RuleAction{Action: C.RuleActionTypeResolve}))
			}
			rules = append(rules, udpRule(option.RuleAction{
				Action: C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{
					Outbound: option.OutboundReference{Tag: "direct"},
					RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
						OverrideAddress:           testCase.overrideHost,
						OverridePort:              uint16(echo.Port),
						UDPDisableDomainUnmapping: testCase.unmapDisabled,
					},
				},
			}))
			_, instanceCtx := startInstanceWithContext(t, option.Options{
				DNS:      &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{Servers: servers}},
				Inbounds: []option.Inbound{mixedInbound(clientPort)},
				Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{
					DialerOptions: option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{
						DomainResolver: &option.DomainResolveOptions{Server: "hosts"},
					}},
				}}},
				Route: &option.RouteOptions{Rules: rules},
			})
			destination := M.Socksaddr{Fqdn: domain, Port: originalPort}
			if testCase.fakeIP {
				fakeTransport := service.FromContext[adapter.DNSTransportManager](instanceCtx).FakeIP()
				address, err := fakeTransport.Store().Create(domain, false)
				require.NoError(t, err)
				destination = M.SocksaddrFrom(address, originalPort)
			}
			client := socks.NewClient(N.SystemDialer, M.SocksaddrFrom(localIP, clientPort), socks.Version5, "", "")
			conn, err := client.ListenPacket(t.Context(), destination)
			require.NoError(t, err)
			defer conn.Close()
			packet := buf.NewSize(512)
			defer packet.Release()
			readReply := func(payload string, wantSource M.Socksaddr) {
				t.Helper()
				packet.Reset()
				source, err := bufio.NewPacketConn(conn).ReadPacket(packet)
				require.NoError(t, err)
				require.Equal(t, payload, string(packet.Bytes()))
				require.Equal(t, wantSource, source)
			}
			exchange := func(target M.Socksaddr, payload string, wantSource M.Socksaddr) {
				t.Helper()
				require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
				_, err := conn.WriteTo([]byte(payload), target)
				require.NoError(t, err)
				readReply(payload, wantSource)
			}
			wantSource := destination
			if testCase.unmapDisabled && !testCase.fakeIP {
				wantSource = M.SocksaddrFromNet(echo).Unwrap()
			}
			exchange(destination, "override", wantSource)
			if testCase.overrideHost != "" {
				alternate := startUDPEcho(t)
				target := M.Socksaddr{Fqdn: domain, Port: uint16(alternate.Port)}
				wantSource := target
				if testCase.unmapDisabled {
					wantSource = M.SocksaddrFromNet(alternate).Unwrap()
				}
				exchange(target, "alternate port", wantSource)
			}
			if testCase.fakeIP {
				target := M.SocksaddrFrom(localIP, originalPort)
				require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
				_, err := conn.WriteTo([]byte("direct"), target)
				require.NoError(t, err)
				require.NoError(t, original.SetReadDeadline(time.Now().Add(3*time.Second)))
				buffer := make([]byte, 64)
				n, peer, err := original.ReadFromUDP(buffer)
				require.NoError(t, err, "a direct datagram must reach the original port")
				_, err = original.WriteToUDP(buffer[:n], peer)
				require.NoError(t, err)
				readReply("direct", target)
				exchange(destination, "fakeip after direct", destination)
			}
		})
	}
}
