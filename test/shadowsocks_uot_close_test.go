package main

import (
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"

	"github.com/stretchr/testify/require"
)

func TestShadowsocks2022UoTClose(t *testing.T) {
	for _, name := range []string{"single", "multi-user"} {
		t.Run(name, func(t *testing.T) {
			const methodName = "2022-blake3-aes-128-gcm"
			serverKey := mkBase64(t, 16)
			clientKey := serverKey
			options := &option.ShadowsocksInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
					ListenPort: serverPort,
				},
				Method:   methodName,
				Password: serverKey,
			}
			if name == "multi-user" {
				userKey := mkBase64(t, 16)
				options.Users = []option.ShadowsocksUser{{Name: "user", Password: userKey}}
				clientKey += ":" + userKey
			}
			startInstance(t, option.Options{
				Inbounds:  []option.Inbound{{Type: C.TypeShadowsocks, Options: options}},
				Outbounds: []option.Outbound{{Type: C.TypeDirect}},
			})
			udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer udp.Close()
			require.NoError(t, udp.SetDeadline(time.Now().Add(5*time.Second)))
			destination := M.SocksaddrFromNet(udp.LocalAddr())
			method, err := shadowaead_2022.NewWithPassword(methodName, clientKey, nil)
			require.NoError(t, err)
			for range 10 {
				raw, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)})
				require.NoError(t, err)
				defer raw.Close()
				require.NoError(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
				stream := method.DialEarlyConn(raw, uot.RequestDestination(uot.Version))
				conn, err := (&uot.Client{}).DialConn(stream, false, destination)
				require.NoError(t, err)
				_, err = conn.WriteTo([]byte("ping"), udp.LocalAddr())
				require.NoError(t, err)
				buf := make([]byte, 32)
				n, source, err := udp.ReadFromUDP(buf)
				require.NoError(t, err)
				require.Equal(t, "ping", string(buf[:n]))
				_, err = udp.WriteToUDP([]byte("pong"), source)
				require.NoError(t, err)
				// A response can be in flight as the client tears down the stream.
				// Read first so the test also proves that the UoT response is usable.
				n, _, err = conn.ReadFrom(buf)
				require.NoError(t, err)
				require.Equal(t, "pong", string(buf[:n]))
				require.NoError(t, raw.Close())
			}
		})
	}
}
