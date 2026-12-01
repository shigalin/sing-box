package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
)

func TestTCPTransportRetriesReadErrorOnReusedConn(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		firstConn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		firstRequest, readErr := ReadMessage(firstConn)
		if readErr != nil {
			firstConn.Close()
			serverDone <- readErr
			return
		}
		firstResponse := new(mDNS.Msg)
		firstResponse.SetReply(firstRequest)
		writeErr := WriteMessage(firstConn, firstRequest.Id, firstResponse)
		if writeErr != nil {
			firstConn.Close()
			serverDone <- writeErr
			return
		}
		_, readErr = ReadMessage(firstConn)
		firstConn.Close()
		if readErr != nil {
			serverDone <- readErr
			return
		}
		secondConn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer secondConn.Close()
		secondRequest, readErr := ReadMessage(secondConn)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		secondResponse := new(mDNS.Msg)
		secondResponse.SetReply(secondRequest)
		serverDone <- WriteMessage(secondConn, secondRequest.Id, secondResponse)
	}()

	multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		},
		write: func(conn net.Conn, message *mDNS.Msg, queryId uint16) error {
			return WriteMessage(conn, queryId, message)
		},
		readNext: func(conn net.Conn) (*mDNS.Msg, error) {
			return ReadMessage(conn)
		},
		retryReadError: true,
	})
	defer multiplexer.Close()

	firstMessage := new(mDNS.Msg)
	firstMessage.SetQuestion("first.example.com.", mDNS.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, err = multiplexer.Exchange(ctx, firstMessage)
	cancel()
	if err != nil {
		t.Fatal("first query failed: ", err)
	}

	secondMessage := new(mDNS.Msg)
	secondMessage.SetQuestion("second.example.com.", mDNS.TypeAAAA)
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	_, err = multiplexer.Exchange(ctx, secondMessage)
	cancel()
	if err != nil {
		t.Fatal("second query failed: ", err)
	}
	select {
	case err = <-serverDone:
		if err != nil {
			t.Fatal("DNS server failed: ", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DNS server did not finish")
	}
}

func newTestTCPTransport(t *testing.T, listener net.Listener) *TCPTransport {
	transportDialer, err := dialer.NewDefault(context.Background(), option.DialerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	transport := NewTCPRaw(boxDNS.NewTransportAdapter(C.DNSTypeTCP, "test", nil), transportDialer, M.SocksaddrFromNet(listener.Addr()))
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	err = transport.Start(adapter.StartStateStart, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		scope.Close()
	})
	return transport
}

func testExchange(transport *TCPTransport, questionName string) error {
	message := new(mDNS.Msg)
	message.SetQuestion(questionName, mDNS.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := transport.Exchange(ctx, message)
	return err
}

func TestTCPTransportSingleQueryServer(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				request, readErr := ReadMessage(conn)
				if readErr != nil {
					return
				}
				response := new(mDNS.Msg)
				response.SetReply(request)
				WriteMessage(conn, request.Id, response)
			}()
		}
	}()

	transport := newTestTCPTransport(t, listener)

	const queryCount = 8
	results := make(chan error, queryCount)
	for range queryCount {
		go func() {
			results <- testExchange(transport, "example.com.")
		}()
	}
	for range queryCount {
		err = <-results
		if err != nil {
			t.Fatal("query failed: ", err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for accepted.Load() < queryCount+1 {
		if time.Now().After(deadline) {
			t.Fatal("expected a probe connection, accepted ", accepted.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if count := accepted.Load(); count != queryCount+1 {
		t.Fatal("expected one connection per query plus probe, accepted ", count)
	}
}

func TestTCPTransportProbeEnablesReuse(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var maxServedOnConn atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				var served int32
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					served++
					for {
						current := maxServedOnConn.Load()
						if served <= current || maxServedOnConn.CompareAndSwap(current, served) {
							break
						}
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					WriteMessage(conn, request.Id, response)
				}
			}()
		}
	}()

	transport := newTestTCPTransport(t, listener)

	deadline := time.Now().Add(3 * time.Second)
	for maxServedOnConn.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("reuse was not enabled after successful probe")
		}
		err = testExchange(transport, "example.com.")
		if err != nil {
			t.Fatal("query failed: ", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	const burstCount = 5
	results := make(chan error, burstCount)
	for range burstCount {
		go func() {
			results <- testExchange(transport, "example.com.")
		}()
	}
	for range burstCount {
		err = <-results
		if err != nil {
			t.Fatal("burst query failed: ", err)
		}
	}
}

func TestTCPTransportDemotesBrokenReuse(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				for served := 0; ; served++ {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					if served >= 2 {
						return
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					WriteMessage(conn, request.Id, response)
				}
			}()
		}
	}()

	transport := newTestTCPTransport(t, listener)

	deadline := time.Now().Add(3 * time.Second)
	for {
		before := accepted.Load()
		err = testExchange(transport, "example.com.")
		if err != nil {
			t.Fatal("query failed: ", err)
		}
		if accepted.Load() == before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("reuse was not enabled after successful probe")
		}
	}

	for range 15 {
		err = testExchange(transport, "example.com.")
		if err != nil {
			t.Fatal("query failed during demotion: ", err)
		}
	}
	if transport.multiplexer.reuseState.Load() != reuseStateUnsupported {
		t.Fatal("expected demotion to single connection mode")
	}

	time.Sleep(100 * time.Millisecond)
	before := accepted.Load()
	const singleCount = 4
	for range singleCount {
		err = testExchange(transport, "example.com.")
		if err != nil {
			t.Fatal("query failed after demotion: ", err)
		}
	}
	if count := accepted.Load() - before; count != singleCount {
		t.Fatal("expected one connection per query after demotion, got ", count)
	}
}

func TestTCPTransportSilentPipelineServer(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				request, readErr := ReadMessage(conn)
				if readErr != nil {
					return
				}
				conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				_, secondErr := ReadMessage(conn)
				if secondErr == nil {
					conn.SetReadDeadline(time.Time{})
					io.Copy(io.Discard, conn)
					return
				}
				var netErr net.Error
				if !errors.As(secondErr, &netErr) || !netErr.Timeout() {
					return
				}
				conn.SetReadDeadline(time.Time{})
				response := new(mDNS.Msg)
				response.SetReply(request)
				WriteMessage(conn, request.Id, response)
			}()
		}
	}()

	transport := newTestTCPTransport(t, listener)

	const queryCount = 5
	results := make(chan error, queryCount)
	for range queryCount {
		go func() {
			results <- testExchange(transport, "example.com.")
		}()
	}
	for range queryCount {
		err = <-results
		if err != nil {
			t.Fatal("query failed: ", err)
		}
	}

	deadline := time.Now().Add(8 * time.Second)
	for transport.multiplexer.reuseState.Load() != reuseStateUnsupported {
		if time.Now().After(deadline) {
			t.Fatal("expected probe timeout to disable reuse")
		}
		time.Sleep(100 * time.Millisecond)
	}
	err = testExchange(transport, "example.com.")
	if err != nil {
		t.Fatal("query failed after probe timeout: ", err)
	}
}

func TestMultiplexerTimeoutInvalidatesConn(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted <- conn
		}
	}()
	multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		},
		write: func(conn net.Conn, message *mDNS.Msg, queryId uint16) error {
			return WriteMessage(conn, queryId, message)
		},
		readNext: func(conn net.Conn) (*mDNS.Msg, error) {
			return ReadMessage(conn)
		},
	})
	defer multiplexer.Close()

	message := new(mDNS.Msg)
	message.SetQuestion("example.com.", mDNS.TypeA)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err = multiplexer.Exchange(ctx, message)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expected deadline exceeded, got ", err)
	}
	if elapsed > 2*time.Second {
		t.Fatal("timeout not enforced, took ", elapsed)
	}

	firstConn := <-accepted
	firstConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = io.Copy(io.Discard, firstConn)
	if err != nil {
		t.Fatal("expected the client side to close the connection, got ", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	multiplexer.Exchange(ctx2, message)
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("expected a fresh connection for the second query")
	}
}

func TestMultiplexerSlowQueryKeepsActiveConn(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted <- conn
			go func() {
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					if request.Question[0].Name == "slow.example.com." {
						continue
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					WriteMessage(conn, request.Id, response)
				}
			}()
		}
	}()
	multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		},
		write: func(conn net.Conn, message *mDNS.Msg, queryId uint16) error {
			return WriteMessage(conn, queryId, message)
		},
		readNext: func(conn net.Conn) (*mDNS.Msg, error) {
			return ReadMessage(conn)
		},
	})
	defer multiplexer.Close()

	slowMessage := new(mDNS.Msg)
	slowMessage.SetQuestion("slow.example.com.", mDNS.TypeA)
	slowCtx, slowCancel := context.WithTimeout(context.Background(), time.Second)
	defer slowCancel()
	slowDone := make(chan error, 1)
	go func() {
		_, slowErr := multiplexer.Exchange(slowCtx, slowMessage)
		slowDone <- slowErr
	}()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("expected a connection for the slow query")
	}

	fastMessage := new(mDNS.Msg)
	fastMessage.SetQuestion("fast.example.com.", mDNS.TypeA)
	exchangeFast := func() {
		fastCtx, fastCancel := context.WithTimeout(context.Background(), time.Second)
		defer fastCancel()
		_, fastErr := multiplexer.Exchange(fastCtx, fastMessage)
		if fastErr != nil {
			t.Fatal("fast query failed: ", fastErr)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if !time.Now().Before(deadline) {
			t.Fatal("slow query did not complete")
		}
		exchangeFast()
		select {
		case slowErr := <-slowDone:
			if !errors.Is(slowErr, context.DeadlineExceeded) {
				t.Fatal("expected deadline exceeded for slow query, got ", slowErr)
			}
			exchangeFast()
			if len(accepted) > 0 {
				t.Fatal("slow query timeout must not replace the active connection")
			}
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestMultiplexerEDNS0TCPKeepalive(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	var keepaliveTimeout atomic.Uint32
	keepaliveTimeout.Store(2)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					opt := request.IsEdns0()
					if opt == nil {
						return
					}
					var sawKeepalive bool
					for _, option := range opt.Option {
						if ka, ok := option.(*mDNS.EDNS0_TCP_KEEPALIVE); ok && ka.Timeout == 0 {
							sawKeepalive = true
						}
					}
					if !sawKeepalive {
						return
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					response.SetEdns0(mDNS.DefaultMsgSize, false)
					responseOpt := response.IsEdns0()
					responseOpt.Option = append(responseOpt.Option, &mDNS.EDNS0_TCP_KEEPALIVE{
						Code:    mDNS.EDNS0TCPKEEPALIVE,
						Timeout: uint16(keepaliveTimeout.Load()),
					})
					WriteMessage(conn, request.Id, response)
				}
			}()
		}
	}()

	multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		},
		retryReadError: true,
		tcpKeepalive:   true,
	})
	defer multiplexer.Close()

	exchange := func() *mDNS.Msg {
		msg := new(mDNS.Msg)
		msg.SetQuestion("example.com.", mDNS.TypeA)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		resp, exErr := multiplexer.Exchange(ctx, msg)
		if exErr != nil {
			t.Fatal(exErr)
		}
		if opt := resp.IsEdns0(); opt != nil {
			for _, option := range opt.Option {
				if _, ok := option.(*mDNS.EDNS0_TCP_KEEPALIVE); ok {
					t.Fatal("expected EDNS0_TCP_KEEPALIVE to be stripped from response")
				}
			}
		}
		return resp
	}

	exchange()
	exchange()
	if got := accepted.Load(); got != 1 {
		t.Fatalf("expected reused connection within keepalive window, accepted %d", got)
	}

	time.Sleep(250 * time.Millisecond)
	exchange()
	if got := accepted.Load(); got != 2 {
		t.Fatalf("expected expired connection to be replaced immediately, accepted %d", got)
	}

	keepaliveTimeout.Store(0)
	exchange()
	if got := accepted.Load(); got != 2 {
		t.Fatalf("expected existing connection to serve query before seeing zero timeout, accepted %d", got)
	}
	exchange()
	if got := accepted.Load(); got != 3 {
		t.Fatalf("expected zero timeout response to disable further reuse of that connection, accepted %d", got)
	}
	exchange()
	if got := accepted.Load(); got != 4 {
		t.Fatalf("expected subsequent zero timeout response to disable further reuse, accepted %d", got)
	}
}

func TestTCPTransportNonEDNS0UpstreamAfterReuse(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var (
		accepted        atomic.Int32
		maxServedOnConn atomic.Int32
		optSeenCount    atomic.Int32
	)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				var served int32
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					served++
					for {
						current := maxServedOnConn.Load()
						if served <= current || maxServedOnConn.CompareAndSwap(current, served) {
							break
						}
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					if request.IsEdns0() != nil {
						optSeenCount.Add(1)
						response.Rcode = mDNS.RcodeFormatError
					}
					if WriteMessage(conn, request.Id, response) != nil {
						return
					}
				}
			}()
		}
	}()

	transport := newTestTCPTransport(t, listener)

	exchange := func(withCallerEDNS0 bool) *mDNS.Msg {
		msg := new(mDNS.Msg)
		msg.SetQuestion("example.com.", mDNS.TypeA)
		if withCallerEDNS0 {
			msg.SetEdns0(mDNS.DefaultMsgSize, false)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		resp, exErr := transport.Exchange(ctx, msg)
		if exErr != nil {
			t.Fatal("query failed: ", exErr)
		}
		return resp
	}

	deadline := time.Now().Add(3 * time.Second)
	for transport.multiplexer.reuseState.Load() != reuseStateSupported {
		if time.Now().After(deadline) {
			t.Fatal("reuse was not enabled after successful probe")
		}
		resp := exchange(false)
		if resp.Rcode != mDNS.RcodeSuccess {
			t.Fatalf("expected NOERROR before reuse, got %s", mDNS.RcodeToString[resp.Rcode])
		}
		time.Sleep(10 * time.Millisecond)
	}

	acceptedBefore := accepted.Load()
	for i := range 5 {
		resp := exchange(false)
		if resp.Rcode != mDNS.RcodeSuccess {
			t.Fatalf("pooled query %d failed with %s", i, mDNS.RcodeToString[resp.Rcode])
		}
	}
	if got := accepted.Load() - acceptedBefore; got != 1 {
		t.Fatalf("expected pooled queries to reuse one connection, accepted %d new connections", got)
	}
	if got := optSeenCount.Load(); got != 1 {
		t.Fatalf("expected at most one OPT attempt before disabling EDNS0 TCP keepalive, saw %d", got)
	}

	// Caller-supplied EDNS0 OPT must still be sent untouched (not stripped).
	resp := exchange(true)
	if resp.Rcode != mDNS.RcodeFormatError {
		t.Fatalf("expected caller-supplied OPT to receive FORMERR, got %s", mDNS.RcodeToString[resp.Rcode])
	}
}

func TestMultiplexerNonEDNS0NotImpFallback(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var optSeenCount atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					if request.IsEdns0() != nil {
						optSeenCount.Add(1)
						response.Rcode = mDNS.RcodeNotImplemented
						WriteMessage(conn, request.Id, response)
						// Also verify recovery when upstream closes after NOTIMP.
						return
					}
					if WriteMessage(conn, request.Id, response) != nil {
						return
					}
				}
			}()
		}
	}()

	multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		},
		retryReadError: true,
		tcpKeepalive:   true,
	})
	defer multiplexer.Close()

	for i := range 3 {
		msg := new(mDNS.Msg)
		msg.SetQuestion("example.com.", mDNS.TypeA)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		resp, exErr := multiplexer.Exchange(ctx, msg)
		cancel()
		if exErr != nil {
			t.Fatalf("query %d failed: %v", i, exErr)
		}
		if resp.Rcode != mDNS.RcodeSuccess {
			t.Fatalf("query %d expected NOERROR, got %s", i, mDNS.RcodeToString[resp.Rcode])
		}
	}
	if got := optSeenCount.Load(); got != 1 {
		t.Fatalf("expected exactly one OPT attempt before fallback, saw %d", got)
	}
}

type closeHookConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *closeHookConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

func TestMultiplexerResetNotClobberedByStaleKeepaliveFormErr(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	gotFirstQuery := make(chan struct{})
	releaseFormErr := make(chan struct{})
	var (
		accepted               atomic.Int32
		postResetKeepaliveSeen atomic.Int32
	)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			connNum := accepted.Add(1)
			go func() {
				defer conn.Close()
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					if connNum == 1 {
						close(gotFirstQuery)
						<-releaseFormErr
						response.Rcode = mDNS.RcodeFormatError
						if WriteMessage(conn, request.Id, response) != nil {
							return
						}
						continue
					}
					if hasEDNS0TCPKeepalive(request) {
						postResetKeepaliveSeen.Add(1)
						response.SetEdns0(mDNS.DefaultMsgSize, false)
						responseOpt := response.IsEdns0()
						responseOpt.Option = append(responseOpt.Option, &mDNS.EDNS0_TCP_KEEPALIVE{
							Code:    mDNS.EDNS0TCPKEEPALIVE,
							Timeout: 20,
						})
					}
					if WriteMessage(conn, request.Id, response) != nil {
						return
					}
				}
			}()
		}
	}()

	var (
		dialCount   atomic.Int32
		multiplexer *queryMultiplexer
	)
	multiplexer = newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			raw, dialErr := net.Dial("tcp", listener.Addr().String())
			if dialErr != nil {
				return nil, dialErr
			}
			if dialCount.Add(1) == 1 {
				return &closeHookConn{
					Conn: raw,
					onClose: func() {
						// Runs inside complete() -> connection.Release(oldConn, true),
						// after take(queryId) succeeded and before FORMERR disables keepalive.
						multiplexer.Reset()
					},
				}, nil
			}
			return raw, nil
		},
		retryReadError: true,
		tcpKeepalive:   true,
	})
	defer multiplexer.Close()

	msgA := new(mDNS.Msg)
	msgA.SetQuestion("a.example.com.", mDNS.TypeA)
	ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelA()
	errA := make(chan error, 1)
	go func() {
		resp, exErr := multiplexer.Exchange(ctxA, msgA)
		if exErr == nil && resp.Rcode != mDNS.RcodeSuccess {
			exErr = errors.New(mDNS.RcodeToString[resp.Rcode])
		}
		errA <- exErr
	}()

	select {
	case <-gotFirstQuery:
	case <-time.After(time.Second):
		t.Fatal("first query did not reach server")
	}

	// Retire the first connection while query A is in flight so Release() closes it
	// synchronously during complete(), firing Reset() right before FORMERR handling.
	multiplexer.connection.access.Lock()
	firstConn := multiplexer.connection.state.shared
	multiplexer.connection.access.Unlock()
	multiplexer.connection.Retire(firstConn)

	close(releaseFormErr)
	select {
	case aErr := <-errA:
		if aErr != nil {
			t.Fatalf("query A failed: %v", aErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("query A did not finish")
	}

	msgB := new(mDNS.Msg)
	msgB.SetQuestion("b.example.com.", mDNS.TypeA)
	ctxB, cancelB := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelB()
	respB, err := multiplexer.Exchange(ctxB, msgB)
	if err != nil {
		t.Fatalf("post-reset query B failed: %v", err)
	}
	if respB.Rcode != mDNS.RcodeSuccess {
		t.Fatalf("expected post-reset query B NOERROR, got %s", mDNS.RcodeToString[respB.Rcode])
	}
	if got := postResetKeepaliveSeen.Load(); got < 2 {
		t.Fatalf("expected post-reset queries to negotiate EDNS0 TCP keepalive, saw %d", got)
	}
}

func TestMultiplexerResetDuringConcurrentDialKeepsPostResetKeepalive(t *testing.T) {
	t.Parallel()
	var (
		multiplexer            *queryMultiplexer
		postResetKeepaliveSeen atomic.Int32
	)
	servePipe := func(server net.Conn, isOldPool bool) {
		defer server.Close()
		for {
			request, readErr := ReadMessage(server)
			if readErr != nil {
				return
			}
			response := new(mDNS.Msg)
			response.SetReply(request)
			if isOldPool {
				response.Rcode = mDNS.RcodeFormatError
			} else if hasEDNS0TCPKeepalive(request) {
				postResetKeepaliveSeen.Add(1)
				response.SetEdns0(mDNS.DefaultMsgSize, false)
				responseOpt := response.IsEdns0()
				responseOpt.Option = append(responseOpt.Option, &mDNS.EDNS0_TCP_KEEPALIVE{
					Code:    mDNS.EDNS0TCPKEEPALIVE,
					Timeout: 20,
				})
			}
			if WriteMessage(server, request.Id, response) != nil {
				return
			}
		}
	}

	var dialCount atomic.Int32
	multiplexer = newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			isOldPool := dialCount.Add(1) == 1
			client, server := net.Pipe()
			go servePipe(server, isOldPool)
			return client, nil
		},
		retryReadError: true,
		tcpKeepalive:   true,
	})
	defer multiplexer.Close()

	// Pause Reset() right before ConnPool.Reset() acquires connection.access.
	multiplexer.connection.access.Lock()
	oldPoolState := multiplexer.connection.state
	resetDone := make(chan struct{})
	go func() {
		defer close(resetDone)
		multiplexer.Reset()
	}()
	time.Sleep(10 * time.Millisecond)

	// Dial and attach a connection to the pre-reset pool state while Reset() is
	// paused before switching ConnPool.state.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), time.Second)
	mConn, err := multiplexer.dialConn(dialCtx)
	dialCancel()
	if err != nil {
		multiplexer.connection.access.Unlock()
		t.Fatal(err)
	}
	sharedCtx, sharedCancel := context.WithCancelCause(oldPoolState.ctx)
	oldPoolState.shared = mConn
	oldPoolState.hasShared = true
	oldPoolState.sharedClaimed = true
	oldPoolState.sharedCtx = sharedCtx
	oldPoolState.all[mConn] = &connPoolEntry{users: 1, cancel: sharedCancel}

	go multiplexer.recvLoop(mConn)

	msgOld := new(mDNS.Msg)
	msgOld.SetQuestion("old.example.com.", mDNS.TypeA)
	oldCtx, oldCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer oldCancel()
	oldDone := make(chan error, 1)
	queryId, _, err := multiplexer.register(oldCtx, sharedCtx, mConn, msgOld, func(resp *mDNS.Msg, cbErr error) {
		if cbErr == nil && resp.Rcode != mDNS.RcodeSuccess {
			cbErr = errors.New(mDNS.RcodeToString[resp.Rcode])
		}
		oldDone <- cbErr
	}, true, false, true)
	if err != nil {
		multiplexer.connection.access.Unlock()
		t.Fatal(err)
	}
	if err = multiplexer.writePooled(mConn, msgOld, queryId, true); err != nil {
		multiplexer.connection.access.Unlock()
		t.Fatal(err)
	}

	// Wait until recvLoop has read FORMERR and taken the query, so complete()
	// is waiting on connection.Release() when Reset() switches the pool.
	deadline := time.Now().Add(time.Second)
	for {
		multiplexer.queryAccess.Lock()
		_, stillPending := multiplexer.queries[queryId]
		multiplexer.queryAccess.Unlock()
		if !stillPending {
			break
		}
		if time.Now().After(deadline) {
			multiplexer.connection.access.Unlock()
			t.Fatal("timed out waiting for FORMERR to enter complete()")
		}
		time.Sleep(time.Millisecond)
	}

	multiplexer.connection.access.Unlock()

	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not finish")
	}
	select {
	case oldErr := <-oldDone:
		if oldErr != nil {
			t.Fatalf("old query retry failed: %v", oldErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("old query did not finish")
	}

	postResetKeepaliveSeen.Store(0)
	msgAfter := new(mDNS.Msg)
	msgAfter.SetQuestion("after.example.com.", mDNS.TypeA)
	ctxAfter, cancelAfter := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelAfter()
	respAfter, err := multiplexer.Exchange(ctxAfter, msgAfter)
	if err != nil {
		t.Fatalf("post-reset query failed: %v", err)
	}
	if respAfter.Rcode != mDNS.RcodeSuccess {
		t.Fatalf("expected post-reset NOERROR, got %s", mDNS.RcodeToString[respAfter.Rcode])
	}
	if got := postResetKeepaliveSeen.Load(); got == 0 {
		t.Fatalf("expected post-reset query to negotiate EDNS0 TCP keepalive, saw %d", got)
	}
}

type blockedWriteConn struct {
	net.Conn

	blockOnWrite int32
	writeCount   atomic.Int32
	writesAfter  atomic.Int32
	writeEntered chan struct{}
	closedCh     chan struct{}
	closeOnce    sync.Once

	access       sync.Mutex
	deadline     time.Time
	deadlineWake chan struct{}
}

func newBlockedWriteConn(conn net.Conn, blockOnWrite int32) *blockedWriteConn {
	return &blockedWriteConn{
		Conn:         conn,
		blockOnWrite: blockOnWrite,
		writeEntered: make(chan struct{}, 1),
		closedCh:     make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
	}
}

func (c *blockedWriteConn) SetWriteDeadline(t time.Time) error {
	c.access.Lock()
	c.deadline = t
	c.access.Unlock()
	select {
	case c.deadlineWake <- struct{}{}:
	default:
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *blockedWriteConn) Write(p []byte) (int, error) {
	n := c.writeCount.Add(1)
	if n > c.blockOnWrite {
		c.writesAfter.Add(1)
	}
	if n != c.blockOnWrite {
		return c.Conn.Write(p)
	}
	select {
	case c.writeEntered <- struct{}{}:
	default:
	}
	for {
		c.access.Lock()
		deadline := c.deadline
		c.access.Unlock()
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(remaining)
			select {
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			case <-c.deadlineWake:
				timer.Stop()
			case <-c.closedCh:
				timer.Stop()
				return 0, net.ErrClosed
			}
			continue
		}
		select {
		case <-c.deadlineWake:
		case <-c.closedCh:
			return 0, net.ErrClosed
		}
	}
}

func (c *blockedWriteConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})
	return c.Conn.Close()
}

func TestMultiplexerCancelBlockedWriteKeepsInFlightQuery(t *testing.T) {
	t.Parallel()

	t.Run("udp_no_retry", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		releaseReplyA := make(chan struct{})
		gotQueryA := make(chan struct{})
		var accepted atomic.Int32
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				connNum := accepted.Add(1)
				go func() {
					defer conn.Close()
					for {
						request, readErr := ReadMessage(conn)
						if readErr != nil {
							return
						}
						if connNum == 1 && request.Question[0].Name == "a.example.com." {
							close(gotQueryA)
							<-releaseReplyA
						}
						response := new(mDNS.Msg)
						response.SetReply(request)
						if WriteMessage(conn, request.Id, response) != nil {
							return
						}
					}
				}()
			}
		}()

		var (
			dialCount atomic.Int32
			firstConn *blockedWriteConn
			connMu    sync.Mutex
		)
		multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
			dial: func(ctx context.Context) (net.Conn, error) {
				raw, dialErr := net.Dial("tcp", listener.Addr().String())
				if dialErr != nil {
					return nil, dialErr
				}
				if dialCount.Add(1) == 1 {
					wrapped := newBlockedWriteConn(raw, 2)
					connMu.Lock()
					firstConn = wrapped
					connMu.Unlock()
					return wrapped, nil
				}
				return raw, nil
			},
			write: func(conn net.Conn, message *mDNS.Msg, queryId uint16) error {
				return WriteMessage(conn, queryId, message)
			},
			readNext: func(conn net.Conn) (*mDNS.Msg, error) {
				return ReadMessage(conn)
			},
		})
		defer multiplexer.Close()

		msgA := new(mDNS.Msg)
		msgA.SetQuestion("a.example.com.", mDNS.TypeA)
		ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelA()
		errA := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxA, msgA)
			errA <- exErr
		}()

		select {
		case <-gotQueryA:
		case <-time.After(time.Second):
			t.Fatal("query A did not reach server")
		}

		connMu.Lock()
		wrapped := firstConn
		connMu.Unlock()

		msgB := new(mDNS.Msg)
		msgB.SetQuestion("b.example.com.", mDNS.TypeA)
		ctxB, cancelB := context.WithCancel(context.Background())
		errB := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxB, msgB)
			errB <- exErr
		}()

		select {
		case <-wrapped.writeEntered:
		case <-time.After(time.Second):
			t.Fatal("query B did not enter blocked Write")
		}

		cancelB()
		select {
		case bErr := <-errB:
			if !errors.Is(bErr, context.Canceled) {
				t.Fatalf("expected query B to fail with context.Canceled, got %v", bErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query B did not finish after cancel")
		}

		close(releaseReplyA)
		select {
		case aErr := <-errA:
			if aErr != nil {
				t.Fatalf("expected query A to succeed after canceling query B, got %v", aErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query A did not finish")
		}

		select {
		case <-wrapped.closedCh:
		case <-time.After(time.Second):
			t.Fatal("expected retired first connection to be closed after query A finished")
		}

		msgC := new(mDNS.Msg)
		msgC.SetQuestion("c.example.com.", mDNS.TypeA)
		ctxC, cancelC := context.WithTimeout(context.Background(), time.Second)
		defer cancelC()
		if _, err = multiplexer.Exchange(ctxC, msgC); err != nil {
			t.Fatalf("expected subsequent query C to succeed on fresh connection, got %v", err)
		}
		if got := dialCount.Load(); got != 2 {
			t.Fatalf("expected fresh connection for query C, dialed %d times", got)
		}
	})

	t.Run("tcp_queued_writer_skips_aborted_conn", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		releaseReplyA := make(chan struct{})
		gotQueryA := make(chan struct{})
		var accepted atomic.Int32
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				connNum := accepted.Add(1)
				go func() {
					defer conn.Close()
					for {
						request, readErr := ReadMessage(conn)
						if readErr != nil {
							return
						}
						if connNum == 1 && request.Question[0].Name == "a.example.com." {
							close(gotQueryA)
							<-releaseReplyA
						}
						response := new(mDNS.Msg)
						response.SetReply(request)
						if WriteMessage(conn, request.Id, response) != nil {
							return
						}
					}
				}()
			}
		}()

		var (
			dialCount atomic.Int32
			firstConn *blockedWriteConn
			connMu    sync.Mutex
		)
		multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
			dial: func(ctx context.Context) (net.Conn, error) {
				raw, dialErr := net.Dial("tcp", listener.Addr().String())
				if dialErr != nil {
					return nil, dialErr
				}
				if dialCount.Add(1) == 1 {
					wrapped := newBlockedWriteConn(raw, 2)
					connMu.Lock()
					firstConn = wrapped
					connMu.Unlock()
					return wrapped, nil
				}
				return raw, nil
			},
			retryReadError: true,
			tcpKeepalive:   true,
		})
		defer multiplexer.Close()

		msgA := new(mDNS.Msg)
		msgA.SetQuestion("a.example.com.", mDNS.TypeA)
		ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelA()
		errA := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxA, msgA)
			errA <- exErr
		}()

		select {
		case <-gotQueryA:
		case <-time.After(time.Second):
			t.Fatal("query A did not reach server")
		}

		connMu.Lock()
		wrapped := firstConn
		connMu.Unlock()

		msgB := new(mDNS.Msg)
		msgB.SetQuestion("b.example.com.", mDNS.TypeA)
		ctxB, cancelB := context.WithCancel(context.Background())
		errB := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxB, msgB)
			errB <- exErr
		}()

		select {
		case <-wrapped.writeEntered:
		case <-time.After(time.Second):
			t.Fatal("query B did not enter blocked Write")
		}

		// Queue query C on the same connection while B holds writeAccess.
		msgC := new(mDNS.Msg)
		msgC.SetQuestion("c.example.com.", mDNS.TypeA)
		ctxC, cancelC := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelC()
		errC := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxC, msgC)
			errC <- exErr
		}()
		deadline := time.Now().Add(time.Second)
		for {
			multiplexer.queryAccess.Lock()
			count := len(multiplexer.queries)
			multiplexer.queryAccess.Unlock()
			if count >= 3 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("expected 3 registered queries, got %d", count)
			}
			time.Sleep(5 * time.Millisecond)
		}

		cancelB()
		select {
		case bErr := <-errB:
			if !errors.Is(bErr, context.Canceled) {
				t.Fatalf("expected query B to fail with context.Canceled, got %v", bErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query B did not finish after cancel")
		}

		select {
		case cErr := <-errC:
			if cErr != nil {
				t.Fatalf("expected queued query C to succeed on fresh connection, got %v", cErr)
			}
		case <-time.After(time.Second):
			t.Fatal("queued query C did not finish")
		}
		if got := wrapped.writesAfter.Load(); got != 0 {
			t.Fatalf("expected queued query C not to write to aborted connection, got %d writes", got)
		}

		close(releaseReplyA)
		select {
		case aErr := <-errA:
			if aErr != nil {
				t.Fatalf("expected query A to succeed, got %v", aErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query A did not finish")
		}

		select {
		case <-wrapped.closedCh:
		case <-time.After(time.Second):
			t.Fatal("expected retired first connection to be closed after query A finished")
		}
	})

	t.Run("tcp_server_closes_after_aborted_write", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		dropFirstConn := make(chan struct{})
		gotQueryA := make(chan struct{})
		var accepted atomic.Int32
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				connNum := accepted.Add(1)
				go func() {
					defer conn.Close()
					for {
						request, readErr := ReadMessage(conn)
						if readErr != nil {
							return
						}
						if connNum == 1 {
							close(gotQueryA)
							<-dropFirstConn
							return
						}
						response := new(mDNS.Msg)
						response.SetReply(request)
						if WriteMessage(conn, request.Id, response) != nil {
							return
						}
					}
				}()
			}
		}()

		var (
			dialCount atomic.Int32
			firstConn *blockedWriteConn
			connMu    sync.Mutex
		)
		multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
			dial: func(ctx context.Context) (net.Conn, error) {
				raw, dialErr := net.Dial("tcp", listener.Addr().String())
				if dialErr != nil {
					return nil, dialErr
				}
				if dialCount.Add(1) == 1 {
					wrapped := newBlockedWriteConn(raw, 2)
					connMu.Lock()
					firstConn = wrapped
					connMu.Unlock()
					return wrapped, nil
				}
				return raw, nil
			},
			retryReadError: true,
			tcpKeepalive:   true,
		})
		defer multiplexer.Close()

		msgA := new(mDNS.Msg)
		msgA.SetQuestion("a.example.com.", mDNS.TypeA)
		ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelA()
		errA := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxA, msgA)
			errA <- exErr
		}()

		select {
		case <-gotQueryA:
		case <-time.After(time.Second):
			t.Fatal("query A did not reach server")
		}

		connMu.Lock()
		wrapped := firstConn
		connMu.Unlock()

		msgB := new(mDNS.Msg)
		msgB.SetQuestion("b.example.com.", mDNS.TypeA)
		ctxB, cancelB := context.WithCancel(context.Background())
		errB := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxB, msgB)
			errB <- exErr
		}()

		select {
		case <-wrapped.writeEntered:
		case <-time.After(time.Second):
			t.Fatal("query B did not enter blocked Write")
		}

		cancelB()
		select {
		case bErr := <-errB:
			if !errors.Is(bErr, context.Canceled) {
				t.Fatalf("expected query B to fail with context.Canceled, got %v", bErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query B did not finish after cancel")
		}

		close(dropFirstConn)
		select {
		case aErr := <-errA:
			if aErr != nil {
				t.Fatalf("expected query A to retry and succeed when server dropped tainted conn, got %v", aErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query A did not finish")
		}
	})

	t.Run("deadline_exceeded_blocked_write_keeps_inflight_query", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		releaseReplyA := make(chan struct{})
		gotQueryA := make(chan struct{})
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				go func() {
					defer conn.Close()
					for {
						request, readErr := ReadMessage(conn)
						if readErr != nil {
							return
						}
						if request.Question[0].Name == "a.example.com." {
							close(gotQueryA)
							<-releaseReplyA
						}
						response := new(mDNS.Msg)
						response.SetReply(request)
						if WriteMessage(conn, request.Id, response) != nil {
							return
						}
					}
				}()
			}
		}()

		var (
			dialCount atomic.Int32
			firstConn *blockedWriteConn
			connMu    sync.Mutex
		)
		multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
			dial: func(ctx context.Context) (net.Conn, error) {
				raw, dialErr := net.Dial("tcp", listener.Addr().String())
				if dialErr != nil {
					return nil, dialErr
				}
				if dialCount.Add(1) == 1 {
					wrapped := newBlockedWriteConn(raw, 2)
					connMu.Lock()
					firstConn = wrapped
					connMu.Unlock()
					return wrapped, nil
				}
				return raw, nil
			},
			write: func(conn net.Conn, message *mDNS.Msg, queryId uint16) error {
				return WriteMessage(conn, queryId, message)
			},
			readNext: func(conn net.Conn) (*mDNS.Msg, error) {
				return ReadMessage(conn)
			},
		})
		defer multiplexer.Close()

		msgA := new(mDNS.Msg)
		msgA.SetQuestion("a.example.com.", mDNS.TypeA)
		ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelA()
		errA := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxA, msgA)
			errA <- exErr
		}()

		select {
		case <-gotQueryA:
		case <-time.After(time.Second):
			t.Fatal("query A did not reach server")
		}

		connMu.Lock()
		wrapped := firstConn
		connMu.Unlock()

		msgB := new(mDNS.Msg)
		msgB.SetQuestion("b.example.com.", mDNS.TypeA)
		ctxB, cancelB := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancelB()
		errB := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxB, msgB)
			errB <- exErr
		}()

		select {
		case <-wrapped.writeEntered:
		case <-time.After(time.Second):
			t.Fatal("query B did not enter blocked Write")
		}

		select {
		case bErr := <-errB:
			if !errors.Is(bErr, context.DeadlineExceeded) {
				t.Fatalf("expected query B to fail with context.DeadlineExceeded, got %v", bErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query B did not time out")
		}

		close(releaseReplyA)
		select {
		case aErr := <-errA:
			if aErr != nil {
				t.Fatalf("expected query A to succeed after query B write timeout, got %v", aErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query A did not finish")
		}

		select {
		case <-wrapped.closedCh:
		case <-time.After(time.Second):
			t.Fatal("expected retired first connection to be closed after query A finished")
		}
	})

	t.Run("tcp_server_closes_before_canceled_write_returns", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		dropFirstConn := make(chan struct{})
		gotQueryA := make(chan struct{})
		var accepted atomic.Int32
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				connNum := accepted.Add(1)
				go func() {
					defer conn.Close()
					for {
						request, readErr := ReadMessage(conn)
						if readErr != nil {
							return
						}
						if connNum == 1 {
							close(gotQueryA)
							<-dropFirstConn
							return
						}
						response := new(mDNS.Msg)
						response.SetReply(request)
						if WriteMessage(conn, request.Id, response) != nil {
							return
						}
					}
				}()
			}
		}()

		writeEntered := make(chan struct{}, 1)
		pastDeadlineSet := make(chan struct{}, 1)
		releaseWriteReturn := make(chan struct{})
		var dialCount atomic.Int32
		multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
			dial: func(ctx context.Context) (net.Conn, error) {
				raw, dialErr := net.Dial("tcp", listener.Addr().String())
				if dialErr != nil {
					return nil, dialErr
				}
				if dialCount.Add(1) == 1 {
					return &delayedCancelWriteConn{
						Conn:               raw,
						blockOnWrite:       2,
						writeEntered:       writeEntered,
						pastDeadlineSet:    pastDeadlineSet,
						releaseWriteReturn: releaseWriteReturn,
					}, nil
				}
				return raw, nil
			},
			retryReadError: true,
			tcpKeepalive:   true,
		})
		defer multiplexer.Close()
		defer func() {
			select {
			case <-releaseWriteReturn:
			default:
				close(releaseWriteReturn)
			}
		}()

		msgA := new(mDNS.Msg)
		msgA.SetQuestion("a.example.com.", mDNS.TypeA)
		ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelA()
		errA := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxA, msgA)
			errA <- exErr
		}()

		select {
		case <-gotQueryA:
		case <-time.After(time.Second):
			t.Fatal("query A did not reach server")
		}

		msgB := new(mDNS.Msg)
		msgB.SetQuestion("b.example.com.", mDNS.TypeA)
		ctxB, cancelB := context.WithCancel(context.Background())
		errB := make(chan error, 1)
		go func() {
			_, exErr := multiplexer.Exchange(ctxB, msgB)
			errB <- exErr
		}()

		select {
		case <-writeEntered:
		case <-time.After(time.Second):
			t.Fatal("query B did not enter blocked Write")
		}

		cancelB()
		select {
		case <-pastDeadlineSet:
		case <-time.After(time.Second):
			t.Fatal("expected cancel to set past write deadline")
		}

		// Server closes the connection while query B's Write has not returned yet.
		close(dropFirstConn)
		select {
		case aErr := <-errA:
			if aErr != nil {
				t.Fatalf("expected query A to retry and succeed when server closed before canceled write returned, got %v", aErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query A did not finish")
		}
		if got := dialCount.Load(); got != 2 {
			t.Fatalf("expected query A to redial, got %d dials", got)
		}

		close(releaseWriteReturn)
		select {
		case bErr := <-errB:
			if !errors.Is(bErr, context.Canceled) {
				t.Fatalf("expected query B to fail with context.Canceled, got %v", bErr)
			}
		case <-time.After(time.Second):
			t.Fatal("query B did not finish")
		}
	})
}

type delayedCancelWriteConn struct {
	net.Conn

	blockOnWrite       int32
	writeCount         atomic.Int32
	writeEntered       chan struct{}
	pastDeadlineSet    chan struct{}
	releaseWriteReturn chan struct{}
}

func (c *delayedCancelWriteConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		select {
		case c.pastDeadlineSet <- struct{}{}:
		default:
		}
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *delayedCancelWriteConn) Write(p []byte) (int, error) {
	if c.writeCount.Add(1) != c.blockOnWrite {
		return c.Conn.Write(p)
	}
	select {
	case c.writeEntered <- struct{}{}:
	default:
	}
	<-c.releaseWriteReturn
	return 0, os.ErrDeadlineExceeded
}
