package route

import (
	"net"
	"os"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// translatePacketAddress maps the host on every port and the port on one endpoint.
func translatePacketAddress(address, from, to M.Socksaddr) M.Socksaddr {
	if address.Addr != from.Addr || address.Fqdn != from.Fqdn {
		return address
	}
	if address.Port != from.Port {
		to.Port = address.Port
	}
	return to
}

type packetAddressNATConn struct {
	N.NetPacketConn
	origin, destination M.Socksaddr
	unidirectional      bool
}

func (c *packetAddressNATConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, address, err := c.NetPacketConn.ReadFrom(p)
	if err != nil || c.unidirectional {
		return n, address, err
	}
	source := M.SocksaddrFromNet(address)
	mapped := translatePacketAddress(source, c.destination, c.origin)
	if mapped == source {
		return n, address, nil
	}
	if mapped.IsIP() {
		return n, mapped.UDPAddr(), nil
	}
	return n, mapped, nil
}

func (c *packetAddressNATConn) WriteTo(p []byte, address net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(address)
	mapped := translatePacketAddress(destination, c.origin, c.destination)
	if mapped == destination {
		return c.NetPacketConn.WriteTo(p, address)
	}
	return c.NetPacketConn.WriteTo(p, mapped.UDPAddr())
}

func (c *packetAddressNATConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	address, err := c.NetPacketConn.ReadPacket(buffer)
	if err == nil && !c.unidirectional {
		address = translatePacketAddress(address, c.destination, c.origin)
	}
	return address, err
}

func (c *packetAddressNATConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.NetPacketConn.WritePacket(buffer, translatePacketAddress(destination, c.origin, c.destination))
}

func (c *packetAddressNATConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &packetAddressNATBatchWriter{c, writer}, true
}

func (c *packetAddressNATConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	return bufio.CreateConnectedPacketBatchWriter(c.NetPacketConn)
}

func (c *packetAddressNATConn) Upstream() any {
	return c.NetPacketConn
}

type packetAddressNATBatchWriter struct {
	*packetAddressNATConn
	writer N.PacketBatchWriter
}

func (w *packetAddressNATBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, destination := range destinations {
		destinations[index] = translatePacketAddress(destination, w.origin, w.destination)
	}
	return w.writer.WritePacketBatch(buffers, destinations)
}
