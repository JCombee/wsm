package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
)

// NewLocalClient returns a client that talks to this server's CLI handler
// inside the process, over in-memory pipes and without any socket. The
// admin MCP uses it, so that its tools run the same handlers, with the
// same validation, as the CLI (ADR 0033). The returned function stops it.
func (s *Server) NewLocalClient() (*Client, func()) {
	l := newPipeListener()
	srv := &http.Server{Handler: s.Handler()}
	go srv.Serve(l)
	c := NewClientDialer(l.dial)
	return c, func() { srv.Close(); l.Close() }
}

// pipeListener is a net.Listener whose connections come from dial.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.done:
		client.Close()
		server.Close()
		return nil, errors.New("the local API is closed")
	case <-ctx.Done():
		client.Close()
		server.Close()
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "local" }
