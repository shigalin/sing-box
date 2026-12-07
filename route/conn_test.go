package route_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestTLSFragmentHalfClose(t *testing.T) {
	clientHello := captureClientHello(t)
	for _, mode := range []struct {
		name     string
		fragment option.TLSFragment
	}{
		{name: "disabled"},
		{name: "segment", fragment: C.TLSFragmentSegment},
		{name: "record", fragment: C.TLSFragmentRecord},
		{name: "disorder", fragment: C.TLSFragmentDisorder},
	} {
		t.Run(mode.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			inboundListener := listenTCP(t, deadline)
			targetListener := listenTCP(t, deadline)

			client, err := net.DialTCP("tcp4", nil, inboundListener.Addr().(*net.TCPAddr))
			require.NoError(t, err)
			defer client.Close()
			require.NoError(t, client.SetDeadline(deadline))
			inbound, err := inboundListener.AcceptTCP()
			require.NoError(t, err)
			defer inbound.Close()

			manager := route.NewConnectionManager(ctx, log.NewNOPFactory().Logger())
			manager.NewConnection(ctx, N.SystemDialer, inbound, adapter.InboundContext{
				Destination:              M.SocksaddrFromNet(targetListener.Addr()),
				TLSFragment:              mode.fragment,
				TLSFragmentFallbackDelay: time.Millisecond,
			}, nil)
			target, err := targetListener.AcceptTCP()
			require.NoError(t, err)
			defer target.Close()
			require.NoError(t, target.SetDeadline(deadline))

			_, err = client.Write(clientHello)
			require.NoError(t, err)
			require.NoError(t, client.CloseWrite())
			upload, err := io.ReadAll(target)
			require.NoError(t, err)
			if mode.fragment == C.TLSFragmentRecord {
				require.Greater(t, len(upload), len(clientHello), "record splitting adds a header")
			} else {
				require.Equal(t, clientHello, upload)
			}

			const reply = "response after upload EOF"
			_, err = io.WriteString(target, reply)
			require.NoError(t, err)
			closeErr := target.CloseWrite()
			download, err := io.ReadAll(client)
			require.NoError(t, err)
			require.Equal(t, reply, string(download))
			require.NoError(t, closeErr)
		})
	}
}

func captureClientHello(t *testing.T) []byte {
	t.Helper()
	reader, writer := net.Pipe()
	defer reader.Close()
	defer writer.Close()
	require.NoError(t, reader.SetReadDeadline(time.Now().Add(5*time.Second)))
	go tls.Client(writer, &tls.Config{ServerName: "review.example.test"}).Handshake()
	header := make([]byte, 5)
	_, err := io.ReadFull(reader, header)
	require.NoError(t, err)
	payload := make([]byte, binary.BigEndian.Uint16(header[3:]))
	_, err = io.ReadFull(reader, payload)
	require.NoError(t, err)
	return append(header, payload...)
}

func listenTCP(t *testing.T, deadline time.Time) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	require.NoError(t, listener.SetDeadline(deadline))
	return listener
}
