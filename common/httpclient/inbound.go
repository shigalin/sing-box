package httpclient

import (
	"context"
	"net/http"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
)

type inboundKey struct{}

// InboundTransports tracks the HTTP clients resolved by one inbound and
// its inline certificate providers during construction.
type InboundTransports struct {
	clients []*inboundTransport
}

func (t *InboundTransports) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, inboundKey{}, t)
}

type inboundTransport struct {
	adapter.HTTPTransport
	manager  *Manager
	access   sync.Mutex
	retired  bool
	requests int
}

func (t *InboundTransports) Close() {
	for _, client := range t.clients {
		if dedicated, ok := client.HTTPTransport.(*ManagedTransport); ok {
			m := client.manager
			m.access.Lock()
			if index := slices.Index(m.managedTransports, dedicated); index >= 0 {
				m.managedTransports = slices.Delete(m.managedTransports, index, index+1)
			}
			m.access.Unlock()
		}
		client.access.Lock()
		client.retired = true
		client.closeIfIdle()
		client.access.Unlock()
	}
	t.clients = nil
}

// Don't drop the last shared reference between acquiring it and building
// the connection pool. ManagedTransport drains open response bodies itself.
func (c *inboundTransport) closeIfIdle() {
	if c.retired && c.requests == 0 {
		c.CloseIdleConnections()
	}
}

// ACME can still delete DNS challenge records after cancellation. Let those
// requests finish without keeping a rebuilt pool or shared reference alive.
func (c *inboundTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	c.access.Lock()
	c.requests++
	c.access.Unlock()
	defer func() {
		c.access.Lock()
		c.requests--
		c.closeIfIdle()
		c.access.Unlock()
	}()
	return c.HTTPTransport.RoundTrip(request)
}

func (c *inboundTransport) Reset() {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.retired {
		c.HTTPTransport.Reset()
	}
}
