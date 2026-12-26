package SSH

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/gliderlabs/ssh"
	log "github.com/sirupsen/logrus"
)

// serveSSH is a test seam for injecting Serve failures.
var serveSSH = (*ssh.Server).Serve

// sshServer is one listening service with the connections it accepted.
//
// It replaces ssh.Server.Shutdown, which must not be used here: the library
// counts a connection only after its handshake, so Shutdown can wait on the
// count while a connection that was already accepted is still being added to
// it. That is a data race, and Shutdown may return with the connection open.
// Here a connection counts from the moment it is accepted, and nothing waits
// on the count before the accept loop has ended.
type sshServer struct {
	net.Listener
	// served is closed when the accept loop has ended.
	served chan struct{}
	// open counts the accepted connections that are not closed yet. Wait for
	// served before waiting for it.
	open sync.WaitGroup

	mu     sync.Mutex
	conns  map[*trackedConn]struct{}
	closed bool
}

// trackedConn tells its server when it is closed. The library closes every
// connection it was given, also when the handshake fails.
type trackedConn struct {
	net.Conn
	server *sshServer
	once   sync.Once
}

// startServer serves SSH on ln in the background.
func startServer(server *ssh.Server, ln net.Listener) *sshServer {
	s := &sshServer{
		Listener: ln,
		served:   make(chan struct{}),
		conns:    make(map[*trackedConn]struct{}),
	}
	go func() {
		defer close(s.served)
		err := serveSSH(server, s)
		// Stopping closes the listener, so a closed listener is a normal stop.
		if errors.Is(err, ssh.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			log.Debugf("SSH server on %s stopped: %s", ln.Addr(), err.Error())
		} else if err != nil {
			log.Errorf("error during init SSH Protocol: %s", err.Error())
		}
	}()
	return s
}

// Accept is called by the accept loop only.
func (s *sshServer) Accept() (net.Conn, error) {
	conn, err := s.Listener.Accept()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	tracked := &trackedConn{Conn: conn, server: s}
	s.conns[tracked] = struct{}{}
	s.open.Add(1)
	return tracked, nil
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.server.mu.Lock()
		delete(c.server.conns, c)
		c.server.mu.Unlock()
		c.server.open.Done()
	})
	return err
}

// stopListening closes the listener. A listener that is already closed is not
// an error.
func (s *sshServer) stopListening() error {
	if err := s.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// drain waits until every connection has ended. Connections still open when
// ctx is done are closed. The listener must be closed first.
func (s *sshServer) drain(ctx context.Context) {
	drained := make(chan struct{})
	go func() {
		<-s.served
		s.open.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-ctx.Done():
		s.closeConns()
	}
}

// closeConns closes every open connection, and any that is still accepted.
func (s *sshServer) closeConns() {
	s.mu.Lock()
	s.closed = true
	conns := make([]*trackedConn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}
