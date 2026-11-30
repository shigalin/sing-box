package listener

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"

	"golang.org/x/sys/unix"
)

// The xboard-node inbounds set the count. Others keep the default of Go, 9.
func TestListenTCPKeepAliveCount(t *testing.T) {
	for count, want := range map[int]int{0: 9, 27: 27} {
		listener := New(Options{
			Context: context.Background(),
			Logger:  log.NewNOPFactory().Logger(),
			Listen: option.ListenOptions{
				Listen:               common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				TCPKeepAlive:         badoption.Duration(30 * time.Second),
				TCPKeepAliveInterval: badoption.Duration(10 * time.Second),
				TCPKeepAliveCount:    count,
			},
		})
		tcpListener, err := listener.ListenTCP()
		if err != nil {
			t.Fatal(err)
		}
		client, err := net.Dial("tcp", tcpListener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tcpListener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		rawConn, err := conn.(syscall.Conn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		for name, check := range map[string][2]int{
			"idle":     {unix.TCP_KEEPIDLE, 30},
			"interval": {unix.TCP_KEEPINTVL, 10},
			"count":    {unix.TCP_KEEPCNT, want},
		} {
			var value int
			var getErr error
			err = rawConn.Control(func(fd uintptr) {
				value, getErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, check[0])
			})
			if err != nil || getErr != nil {
				t.Fatal(err, getErr)
			}
			if value != check[1] {
				t.Errorf("count %d: %s = %d, want %d", count, name, value, check[1])
			}
		}
		conn.Close()
		client.Close()
		tcpListener.Close()
	}
}
