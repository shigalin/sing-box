package v2raygrpclite

import (
	std_bufio "bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/varbin"
)

// kanged from: https://github.com/Qv2ray/gun-lite

var _ net.Conn = (*GunConn)(nil)

type GunConn struct {
	rawReader     io.ReadCloser
	reader        *std_bufio.Reader
	writer        io.Writer
	flusher       http.Flusher
	controller    *http.ResponseController
	writeAccess   sync.Mutex
	writing       bool
	serverClosed  bool
	readRemaining uint64
}

func newGunConn(reader io.ReadCloser, writer io.Writer, flusher http.Flusher) *GunConn {
	return &GunConn{
		rawReader: reader,
		reader:    std_bufio.NewReader(reader),
		writer:    writer,
		flusher:   flusher,
	}
}

func newServerGunConn(reader io.ReadCloser, writer http.ResponseWriter) *GunConn {
	conn := newGunConn(reader, writer, writer.(http.Flusher))
	conn.controller = http.NewResponseController(writer)
	return conn
}

func (c *GunConn) Read(b []byte) (n int, err error) {
	n, err = c.read(b)
	return n, baderror.WrapH2(err)
}

func (c *GunConn) read(b []byte) (n int, err error) {
	for c.readRemaining == 0 {
		header, err := c.reader.Peek(5)
		if err != nil {
			return 0, err
		}
		if binary.BigEndian.Uint32(header[1:]) == 0 {
			c.reader.Discard(5)
			continue
		}
		_, err = c.reader.Discard(6)
		if err != nil {
			return 0, err
		}
		c.readRemaining, err = binary.ReadUvarint(c.reader)
		if err != nil {
			return 0, err
		}
	}
	if uint64(len(b)) > c.readRemaining {
		b = b[:c.readRemaining]
	}

	n, err = c.reader.Read(b)
	c.readRemaining -= uint64(n)
	return
}

func (c *GunConn) writeFramed(data []byte) error {
	if c.controller != nil {
		c.writeAccess.Lock()
		if c.serverClosed {
			c.writeAccess.Unlock()
			return net.ErrClosed
		}
		c.writing = true
		c.writeAccess.Unlock()
	}
	_, err := c.writer.Write(data)
	if err == nil && c.flusher != nil {
		c.flusher.Flush()
	}
	if c.controller != nil {
		c.writeAccess.Lock()
		c.writing = false
		closed := c.serverClosed
		c.writeAccess.Unlock()
		if err != nil && closed {
			return net.ErrClosed
		}
	}
	return baderror.WrapH2(err)
}

func (c *GunConn) Write(b []byte) (n int, err error) {
	varLen := varbin.UvarintLen(uint64(len(b)))
	buffer := buf.NewSize(6 + varLen + len(b))
	defer buffer.Release()
	header := buffer.Extend(6 + varLen)
	header[0] = 0x00
	binary.BigEndian.PutUint32(header[1:5], uint32(1+varLen+len(b)))
	header[5] = 0x0A
	binary.PutUvarint(header[6:], uint64(len(b)))
	common.Must1(buffer.Write(b))
	if err = c.writeFramed(buffer.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *GunConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	dataLen := buffer.Len()
	varLen := varbin.UvarintLen(uint64(dataLen))
	header := buffer.ExtendHeader(6 + varLen)
	header[0] = 0x00
	binary.BigEndian.PutUint32(header[1:5], uint32(1+varLen+dataLen))
	header[5] = 0x0A
	binary.PutUvarint(header[6:], uint64(dataLen))
	return c.writeFramed(buffer.Bytes())
}

func (c *GunConn) FrontHeadroom() int {
	return 6 + binary.MaxVarintLen64
}

func (c *GunConn) Close() error {
	var err error
	if c.controller != nil {
		c.writeAccess.Lock()
		c.serverClosed = true
		writing := c.writing
		c.writeAccess.Unlock()
		if writing {
			if deadlineErr := c.controller.SetWriteDeadline(time.Now()); deadlineErr != nil && !errors.Is(deadlineErr, http.ErrNotSupported) {
				err = deadlineErr
			}
		}
	}
	return E.Errors(err, c.rawReader.Close())
}

func (c *GunConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *GunConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *GunConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *GunConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *GunConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *GunConn) NeedAdditionalReadDeadline() bool {
	return true
}
