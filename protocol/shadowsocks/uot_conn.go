package shadowsocks

import (
	"errors"
	"net"
	"sync"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

func protectUoTConn(conn net.Conn, method string, destination string) net.Conn {
	if (destination != uot.MagicAddress && destination != uot.LegacyMagicAddress) || !common.Contains(shadowaead_2022.List, method) {
		return conn
	}
	// Both SS2022 services pass a serverConn exposing its transport and
	// vectorised writer to the inbound handler.
	stream, ok := conn.(interface {
		net.Conn
		N.VectorisedWriter
		common.WithUpstream
	})
	if !ok {
		return conn
	}
	transport, ok := stream.Upstream().(net.Conn)
	if !ok {
		return conn
	}
	return &ss2022UoTConn{Conn: conn, transport: transport, writer: stream}
}

type ss2022UoTConn struct {
	net.Conn
	transport net.Conn
	writer    N.VectorisedWriter

	writeAccess sync.Mutex
	closed      bool
	closeOnce   sync.Once
}

func (c *ss2022UoTConn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *ss2022UoTConn) WriteVectorised(buffers []*buf.Buffer) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.closed {
		buf.ReleaseMulti(buffers)
		return net.ErrClosed
	}
	return c.writer.WriteVectorised(buffers)
}

func (c *ss2022UoTConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		// Closing the transport first unblocks an in-flight response write.
		// SS2022 Close reads the writer that the first response initializes.
		err = c.transport.Close()
		c.writeAccess.Lock()
		defer c.writeAccess.Unlock()
		c.closed = true
		if closeErr := c.Conn.Close(); closeErr != nil && !E.IsClosed(closeErr) {
			err = errors.Join(err, closeErr)
		}
	})
	return err
}

func (c *ss2022UoTConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *ss2022UoTConn) Upstream() any {
	return c.Conn
}
