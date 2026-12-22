package reuse

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

type ReadState struct {
	readAccess sync.Mutex
	closed     atomic.Bool
	EOF        bool
	failed     bool

	access sync.Mutex
	watch  *watch
}

func (s *ReadState) Begin() error {
	s.readAccess.Lock()
	if s.closed.Load() {
		s.readAccess.Unlock()
		return net.ErrClosed
	}
	if s.EOF {
		s.readAccess.Unlock()
		return io.EOF
	}
	return nil
}

func (s *ReadState) End(err error) {
	if err != nil {
		s.EOF = errors.Is(err, io.EOF)
		s.failed = !s.EOF
	}
	s.readAccess.Unlock()
}

func (s *ReadState) NotifyClose(transport *Conn, reader RecordReader, callback func()) {
	s.access.Lock()
	if s.closed.Load() {
		s.access.Unlock()
		callback()
		return
	}
	if s.watch == nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.watch = &watch{done: make(chan struct{}), ctx: ctx, cancel: cancel}
		s.readAccess.Lock()
		if s.EOF {
			transport.watch = s.watch
			go s.watch.read(transport.Conn)
			s.readAccess.Unlock()
		} else {
			go s.drain(transport, reader)
		}
	}
	context.AfterFunc(s.watch.ctx, callback)
	s.access.Unlock()
}

func (s *ReadState) drain(transport *Conn, reader RecordReader) {
	for {
		record, err := reader.NextRecord()
		if err != nil {
			if errors.Is(err, io.EOF) {
				transport.watch = s.watch
				go s.watch.read(transport.Conn)
			} else {
				s.watch.cancel()
			}
			s.End(err)
			return
		}
		record.Release()
	}
}

func (s *ReadState) Finish() bool {
	s.access.Lock()
	s.closed.Store(true)
	if s.watch != nil {
		s.watch.cancel()
	}
	s.access.Unlock()
	if !s.readAccess.TryLock() {
		return false
	}
	defer s.readAccess.Unlock()
	return !s.failed
}
