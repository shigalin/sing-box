package main

import (
	std_bufio "bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/masque"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

const (
	masqueServerAddress = "10.8.0.1"
	masqueSiteAddress   = "10.9.0.5"
)

type masqueEnvironment struct {
	serverPort      uint16
	serverProxyPort uint16
	clientProxyPort uint16
}

func startMASQUE(t *testing.T, serverVersions []int, clientVersion int, disableVersionFallback bool, mtu uint32, serverRoutes []netip.Prefix, clientRoutes []netip.Prefix) masqueEnvironment {
	t.Helper()
	environment := masqueEnvironment{
		serverProxyPort: reserveLoopbackTCPPort(t),
		clientProxyPort: reserveLoopbackTCPPort(t),
	}
	masquePort := reserveEchoPort(t)
	environment.serverPort = masquePort
	_, certPem, keyPem := createSelfSignedCertificate(t, "example.org")
	users := []option.VPNServerUser{{Username: "sekai", Password: "password"}}
	startInstance(t, masqueInstanceOptions(C.TypeMASQUEServer, &option.MASQUEServerEndpointOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: masquePort,
		},
		MASQUEEndpointOptions: option.MASQUEEndpointOptions{MTU: mtu},
		Users:                 users,
		Version:               serverVersions,
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				ServerName:      "example.org",
				CertificatePath: certPem,
				KeyPath:         keyPem,
			},
		},
		Address:         []netip.Prefix{netip.MustParsePrefix(masqueServerAddress + "/24")},
		AdvertiseRoutes: serverRoutes,
	}, environment.serverProxyPort, ""))
	startInstance(t, masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: masquePort,
		},
		MASQUEEndpointOptions: option.MASQUEEndpointOptions{MTU: mtu},
		Username:              users[0].Username,
		Password:              users[0].Password,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:         true,
				ServerName:      "example.org",
				CertificatePath: certPem,
			},
		},
		Version:                clientVersion,
		DisableVersionFallback: disableVersionFallback,
		AdvertiseRoutes:        clientRoutes,
	}, environment.clientProxyPort, "127.0.0.1"))
	waitForVPNClientReady(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
	return environment
}

func masqueInstanceOptions(endpointType string, endpointOptions any, proxyPort uint16, overrideAddress string) option.Options {
	return option.Options{
		Endpoints: []option.Endpoint{
			{
				Type:    endpointType,
				Tag:     "masque",
				Options: endpointOptions,
			},
		},
		Inbounds: []option.Inbound{
			{
				Type: C.TypeSOCKS,
				Tag:  "socks-in",
				Options: &option.SocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: proxyPort,
					},
				},
			},
		},
		Outbounds: []option.Outbound{
			{
				Type: C.TypeDirect,
				Tag:  "direct",
			},
		},
		Route: &option.RouteOptions{
			Rules: []option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"socks-in"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: "masque",
							},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							Inbound: []string{"masque"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: "direct",
								RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
									OverrideAddress: overrideAddress,
								},
							},
						},
					},
				},
			},
		},
	}
}

type masqueDetourInbound struct {
	inbound.Adapter
	network  string
	metadata adapter.InboundContext
}

func (i *masqueDetourInbound) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (i *masqueDetourInbound) NewConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	i.network = N.NetworkTCP
	i.metadata = metadata
	onClose(conn.Close())
}

func (i *masqueDetourInbound) NewPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	i.network = N.NetworkUDP
	i.metadata = metadata
	onClose(conn.Close())
}

func TestMASQUEServerDetour(t *testing.T) {
	const inboundTag = "detour-in"
	for _, testCase := range []struct {
		name    string
		detour  string
		verdict tun.FlowAction
	}{
		{"detour", inboundTag, tun.ActionAccept},
		{"no-detour", "", tun.ActionReject},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := include.Context(t.Context())
			detour := &masqueDetourInbound{Adapter: inbound.NewAdapter("test-detour", inboundTag)}
			registry := service.FromContext[adapter.InboundRegistry](ctx).(*inbound.Registry)
			inbound.Register(registry, detour.Type(), func(context.Context, adapter.Router, log.ContextLogger, string, struct{}) (adapter.Inbound, error) {
				return detour, nil
			})
			instance, err := box.New(box.Options{
				Context: ctx,
				Options: option.Options{
					Inbounds: []option.Inbound{{Type: detour.Type(), Tag: inboundTag}},
					Endpoints: []option.Endpoint{{Type: C.TypeMASQUEServer, Tag: "masque", Options: &option.MASQUEServerEndpointOptions{
						ListenOptions: option.ListenOptions{Detour: testCase.detour},
						Version:       []int{1},
						Address:       []netip.Prefix{netip.MustParsePrefix(masqueServerAddress + "/24")},
					}}},
					Route: &option.RouteOptions{Rules: []option.Rule{{DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{Inbound: []string{"masque"}},
						RuleAction: option.RuleAction{
							Action:        C.RuleActionTypeReject,
							RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDefault},
						},
					}}}},
				},
			})
			require.NoError(t, err)
			t.Cleanup(func() { instance.Close() })
			endpoint, loaded := instance.Endpoint().Get("masque")
			require.True(t, loaded)
			server := endpoint.(*masque.ServerEndpoint)
			source := M.ParseSocksaddr("10.8.0.2:12345")
			destination := M.ParseSocksaddr(masqueSiteAddress + ":1234")
			for _, network := range []struct {
				name     string
				protocol uint8
			}{
				{N.NetworkTCP, uint8(header.TCPProtocolNumber)},
				{N.NetworkUDP, uint8(header.UDPProtocolNumber)},
			} {
				t.Run(network.name, func(t *testing.T) {
					verdict := server.JudgeFlow(network.protocol, source.AddrPort(), destination.AddrPort(), nil)
					assert.Equal(t, testCase.verdict, verdict.Action, "pre-match verdict")

					conn, peer := net.Pipe()
					defer peer.Close()
					defer conn.Close()
					var closed bool
					var closeErr error
					onClose := func(err error) { closed, closeErr = true, err }
					if network.name == N.NetworkTCP {
						server.NewConnectionEx(t.Context(), conn, source, destination, onClose)
					} else {
						server.NewPacketConnectionEx(t.Context(), bufio.NewUnbindPacketConnWithAddr(conn, destination), source, destination, onClose)
					}
					require.True(t, closed)
					if testCase.detour == "" {
						require.Error(t, closeErr)
						require.Empty(t, detour.network)
						return
					}
					require.NoError(t, closeErr)
					require.Equal(t, network.name, detour.network)
					require.Equal(t, "masque", detour.metadata.LastInbound)
					require.Equal(t, source, detour.metadata.Source)
					require.Equal(t, destination, detour.metadata.Destination)
				})
			}
		})
	}
}

func TestMASQUEClientVersionAvailability(t *testing.T) {
	for _, testCase := range []struct {
		name            string
		version         int
		disableFallback bool
		requiresQUIC    bool
		requiresHTTP2   bool
		alpn            []string
	}{
		{name: "default-with-fallback"},
		{name: "default-without-fallback", disableFallback: true, requiresQUIC: true},
		{name: "explicit-http3", version: 3, requiresQUIC: true},
		{name: "http2-with-fallback", version: 2},
		{name: "http2-without-fallback", version: 2, disableFallback: true, requiresHTTP2: true},
		{name: "http2-with-fallback-and-h2-only-alpn", version: 2, alpn: []string{"h2"}, requiresHTTP2: true},
		{name: "http2-with-fallback-and-http1-alpn", version: 2, alpn: []string{"h2", "http/1.1"}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			instance, err := box.New(box.Options{
				Context: include.Context(t.Context()),
				Options: option.Options{
					Endpoints: []option.Endpoint{{Type: C.TypeMASQUEClient, Tag: "masque", Options: &option.MASQUEClientEndpointOptions{
						ServerOptions:          option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
						Version:                testCase.version,
						DisableVersionFallback: testCase.disableFallback,
						OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
							TLS: &option.OutboundTLSOptions{Enabled: true, ALPN: testCase.alpn},
						},
					}}},
				},
			})
			if instance != nil {
				t.Cleanup(func() { instance.Close() })
			}
			if testCase.requiresQUIC && transportHTTP.NewHTTP3Client == nil {
				require.ErrorIs(t, err, C.ErrQUICNotIncluded)
			} else if testCase.requiresHTTP2 && !expectMASQUEClientHTTP2 {
				require.ErrorContains(t, err, "HTTP/2 extended CONNECT")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestMASQUEHTTP1TunnelRejectsH2ALPN(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	address := M.ParseSocksaddr(server.Listener.Addr().String())
	client, err := transportHTTP.NewClientWithTLS(t.Context(), log.StdLogger(), N.SystemDialer,
		option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
		option.OutboundTLSOptions{Enabled: true, Insecure: true, ALPN: []string{"h2"}},
		nil, transportHTTP.ClientOptions{Version: 1})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	request, err := transportHTTP.NewClientTunnelRequest("connect-ip", "/connect", "")
	require.NoError(t, err)
	_, err = client.OpenTunnel(ctx, request)
	require.ErrorContains(t, err, "HTTP/1.1 tunnel cannot use negotiated ALPN h2")
}

func TestMASQUEHTTP2ServerAvailability(t *testing.T) {
	if expectMASQUEClientHTTP2 {
		testMASQUEHTTP2ServerAvailability(t, true)
		return
	}
	const childExpectation = "SING_BOX_TEST_MASQUE_HTTP2_SERVER"
	if expected := os.Getenv(childExpectation); expected != "" {
		testMASQUEHTTP2ServerAvailability(t, expected == "enabled")
		return
	}
	// Go reads GODEBUG during initialization. Exercise each setting in a fresh process.
	for _, testCase := range []struct{ name, godebug string }{
		{"disabled", ""},
		{"enabled", "http2xconnect=1"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			executable, err := os.Executable()
			require.NoError(t, err)
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestMASQUEHTTP2ServerAvailability$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), childExpectation+"="+testCase.name, "GODEBUG="+testCase.godebug)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
		})
	}
}

func testMASQUEHTTP2ServerAvailability(t *testing.T, wantExtendedConnect bool) {
	t.Helper()
	_, certPath, keyPath := createSelfSignedCertificate(t, "example.org")
	port := reserveLoopbackTCPPort(t)
	options := &option.MASQUEServerEndpointOptions{
		Version: []int{2},
		Address: []netip.Prefix{netip.MustParsePrefix(masqueServerAddress + "/24")},
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(localIP)),
			ListenPort: port,
		},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
			Enabled:         true,
			CertificatePath: certPath,
			KeyPath:         keyPath,
		}},
	}
	newServer := func() (*box.Box, error) {
		server, err := box.New(box.Options{
			Context: include.Context(t.Context()),
			Options: option.Options{Endpoints: []option.Endpoint{{Type: C.TypeMASQUEServer, Options: options}}},
		})
		if server != nil {
			t.Cleanup(func() { require.NoError(t, server.Close()) })
		}
		return server, err
	}
	server, err := newServer()
	if !wantExtendedConnect {
		require.ErrorContains(t, err, "HTTP/2 extended CONNECT")
		// HTTP/3 must not let an h2-only ALPN fall back to defaults on TCP.
		if transportHTTP.ConfigureHTTP3ListenerFunc != nil {
			options.Version = []int{1, 2, 3}
			options.TLS.ALPN = []string{"h2"}
			_, err = newServer()
			require.ErrorContains(t, err, "HTTP/2 extended CONNECT")
		}
		options.Version = []int{1, 2}
		options.TLS.ALPN = []string{"h2", "http/1.1"}
		server, err = newServer()
	}
	require.NoError(t, err)
	require.NoError(t, server.Start())
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort(localIP.String(), strconv.Itoa(int(port))), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	require.NoError(t, err)
	defer conn.Close()
	if !wantExtendedConnect {
		require.Equal(t, "http/1.1", conn.ConnectionState().NegotiatedProtocol)
		return
	}
	require.Equal(t, "h2", conn.ConnectionState().NegotiatedProtocol)
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = io.WriteString(conn, http2.ClientPreface)
	require.NoError(t, err)
	framer := http2.NewFramer(conn, conn)
	require.NoError(t, framer.WriteSettings())
	frame, err := framer.ReadFrame()
	require.NoError(t, err)
	settings, ok := frame.(*http2.SettingsFrame)
	require.True(t, ok, "first frame is %T", frame)
	value, advertised := settings.Value(http2.SettingEnableConnectProtocol)
	require.True(t, advertised, "HTTP/2 server must advertise extended CONNECT")
	require.Equal(t, uint32(1), value)
}

func TestHTTP3ServerAvailability(t *testing.T) {
	_, certPath, keyPath := createSelfSignedCertificate(t, "example.org")
	tlsOptions := option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
		Enabled:         true,
		CertificatePath: certPath,
		KeyPath:         keyPath,
	}}
	for _, testCase := range []struct {
		name         string
		options      option.Options
		requiresQUIC bool
	}{
		{
			name: "explicit HTTP inbound",
			options: option.Options{Inbounds: []option.Inbound{{Type: C.TypeHTTP, Options: &option.HTTPInboundOptions{
				Version:                    []int{1, 3},
				InboundTLSOptionsContainer: tlsOptions,
			}}}},
			requiresQUIC: true,
		},
		{
			name: "explicit MASQUE server",
			options: option.Options{Endpoints: []option.Endpoint{{Type: C.TypeMASQUEServer, Options: &option.MASQUEServerEndpointOptions{
				Version:                    []int{3},
				Address:                    []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")},
				InboundTLSOptionsContainer: tlsOptions,
			}}}},
			requiresQUIC: true,
		},
		{
			name: "default MASQUE server",
			options: option.Options{Endpoints: []option.Endpoint{{Type: C.TypeMASQUEServer, Options: &option.MASQUEServerEndpointOptions{
				Address:                    []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")},
				InboundTLSOptionsContainer: tlsOptions,
			}}}},
		},
		{
			name: "default MASQUE server without TLS",
			options: option.Options{Endpoints: []option.Endpoint{{Type: C.TypeMASQUEServer, Options: &option.MASQUEServerEndpointOptions{
				Address: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")},
			}}}},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			instance, err := box.New(box.Options{Context: include.Context(t.Context()), Options: testCase.options})
			if instance != nil {
				t.Cleanup(func() { require.NoError(t, instance.Close()) })
			}
			if testCase.requiresQUIC && transportHTTP.ConfigureHTTP3ListenerFunc == nil {
				require.ErrorIs(t, err, C.ErrQUICNotIncluded)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestMASQUESelfToSelf(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		version int
	}{
		{"HTTP3", 3},
		{"HTTP2", 2},
		{"HTTP1", 1},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if testCase.version == 2 && !expectMASQUEClientHTTP2 {
				t.Skip("HTTP/2 extended CONNECT is unavailable for clients in this build")
			}
			environment := startMASQUE(t, []int{testCase.version}, testCase.version, true, 0, nil, nil)
			testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
		})
	}
}

func TestMASQUEVersionFallback(t *testing.T) {
	environment := startMASQUE(t, []int{1, 2}, 0, false, 0, nil, nil)
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
}

func TestMASQUEHTTP2ConnectMode(t *testing.T) {
	address := netip.MustParsePrefix("10.8.0.2/32")
	destination := netip.MustParseAddrPort("192.0.2.1:1234")
	for _, mode := range []string{"plain", "extended"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				assert.Equal(t, 2, request.ProtoMajor)
				assert.Equal(t, http.MethodConnect, request.Method)
				if mode == "plain" {
					assert.Equal(t, "example.org:443", request.Host)
					assert.Empty(t, request.URL.Path)
					assert.Empty(t, request.Header.Get(":protocol"))
					assert.Empty(t, request.Header.Get("Capsule-Protocol"))
				} else {
					assert.Equal(t, "example.org", request.Host)
					assert.Equal(t, "/vpn", request.URL.Path)
					assert.Equal(t, "example-ip", request.Header.Get(":protocol"))
					assert.Equal(t, "?1", request.Header.Get("Capsule-Protocol"))
					writer.Header().Set("Capsule-Protocol", "?1")
				}
				assert.Equal(t, "example-ip", request.Header.Get("X-Connect-Proto"))
				writer.(http.Flusher).Flush()

				capsuleType, reader, err := http3.NewCapsuleParser(request.Body).Next()
				if !assert.NoError(t, err) || !assert.Zero(t, capsuleType) {
					return
				}
				packet, err := io.ReadAll(reader)
				if !assert.NoError(t, err) {
					return
				}
				payload, isUDP := endpointUDPPayload(packet)
				if !assert.True(t, isUDP) {
					return
				}
				ipHeader := header.IPv4(packet)
				assert.Equal(t, address.Addr(), ipHeader.SourceAddr())
				source := netip.AddrPortFrom(ipHeader.SourceAddr(), header.UDP(ipHeader.Payload()).SourcePort())
				response := newIPv4UDPPacket(destination, source, payload)
				assert.NoError(t, http3.WriteCapsule(quicvarint.NewWriter(writer), 0, response))
				writer.(http.Flusher).Flush()
				<-request.Context().Done()
			}))
			server.EnableHTTP2 = true
			require.NoError(t, http2.ConfigureServer(server.Config, nil))
			server.StartTLS()
			t.Cleanup(server.Close)

			instance := startInstance(t, masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: uint16(server.Listener.Addr().(*net.TCPAddr).Port),
				},
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
				},
				Headers: badoption.HTTPHeader{
					"Host":            {"example.org"},
					"X-Connect-Proto": {"example-ip"},
				},
				Version:                 2,
				DisableVersionFallback:  true,
				Path:                    "/vpn",
				Protocol:                "example-ip",
				HTTP2ConnectMode:        mode,
				CapsuleIncludeContextID: common.Ptr(false),
				Address:                 []netip.Prefix{address},
				OnDemand:                true,
			}, reserveLoopbackTCPPort(t), ""))
			endpoint, loaded := instance.Endpoint().Get("masque")
			require.True(t, loaded)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := endpoint.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNetIP(destination))
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			require.NoError(t, writeAndReadPacketEcho(conn, []byte("ping")))
		})
	}
}

func TestMASQUEAdvertiseRoutes(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, nil, []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")})
	readinessPort := reserveEchoPort(t)
	closeEcho := startReadinessEcho(t, readinessPort)
	waitForVPNRemoteReady(t, environment.serverProxyPort, masqueSiteAddress, readinessPort, 30*time.Second)
	closeEcho()
	testSuitVPN(t, environment.serverProxyPort, reserveEchoPort(t), masqueSiteAddress)
}

func TestMASQUENoRoute(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}, nil)
	for _, proxyPort := range []uint16{environment.clientProxyPort, environment.serverProxyPort} {
		dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", proxyPort), socks.Version5, "", "")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("10.10.0.1", 80))
		if err == nil {
			conn.Close()
		}
		require.Error(t, err)
		require.NoError(t, ctx.Err())
		cancel()
	}
}

func TestMASQUEPacketTooBig(t *testing.T) {
	environment := startMASQUE(t, nil, 3, true, 1500, nil, nil)
	testSuitVPN(t, environment.clientProxyPort, reserveEchoPort(t), masqueServerAddress)
}

func TestMASQUEReconnectBackoff(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var accepted atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
	})
	startInstance(t, masqueInstanceOptions(C.TypeMASQUEClient, &option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: uint16(listener.Addr().(*net.TCPAddr).Port),
		},
		Version: 1,
	}, reserveLoopbackTCPPort(t), ""))
	time.Sleep(2500 * time.Millisecond)
	require.Positive(t, accepted.Load())
	require.LessOrEqual(t, accepted.Load(), int32(3))
}

func TestMASQUEStuckClient(t *testing.T) {
	environment := startMASQUE(t, nil, 0, false, 0, nil, nil)
	stuckConn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(environment.serverPort)), &tls.Config{
		ServerName:         "example.org",
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stuckConn.Close()
	})
	_, err = stuckConn.Write([]byte("GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\nAuthorization: Basic " + base64.StdEncoding.EncodeToString([]byte("sekai:password")) + "\r\n\r\n"))
	require.NoError(t, err)
	reader := std_bufio.NewReader(stuckConn)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, response.StatusCode)
	require.Equal(t, uint64(1), readVarint(t, reader))
	capsuleLength := readVarint(t, reader)
	capsule := make([]byte, capsuleLength)
	_, err = io.ReadFull(reader, capsule)
	require.NoError(t, err)
	require.Equal(t, byte(4), capsule[1])
	stuckAddress := netip.AddrFrom4([4]byte(capsule[2:6]))

	dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", environment.serverProxyPort), socks.Version5, "", "")
	floodConn, err := dialer.DialContext(context.Background(), N.NetworkUDP, M.SocksaddrFrom(stuckAddress, 9))
	require.NoError(t, err)
	t.Cleanup(func() {
		floodConn.Close()
	})
	floodDone := make(chan struct{})
	go func() {
		defer close(floodDone)
		payload := make([]byte, 1200)
		for range 4096 {
			_, writeErr := floodConn.Write(payload)
			if writeErr != nil {
				return
			}
		}
	}()
	select {
	case <-floodDone:
	case <-time.After(10 * time.Second):
	}

	echoPort := reserveEchoPort(t)
	closeEcho := startReadinessEcho(t, echoPort)
	defer closeEcho()
	require.NoError(t, probeVPNTCPWithTimeout(environment.clientProxyPort, masqueServerAddress, echoPort, 5*time.Second))
}
