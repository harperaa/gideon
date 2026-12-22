package FTP

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

var errNoDataSlot = errors.New("too many data connections")

// dataChannel is one passive data connection: first a listener, then the
// connection the client made to it. The listener closes as soon as the client
// is connected or the accept timeout expires, so ports are never held for long.
type dataChannel struct {
	port     int
	listener *net.TCPListener
	// accepted is closed when the listener is.
	accepted chan struct{}

	mu     sync.Mutex
	conn   net.Conn
	closed bool

	closeOnce sync.Once
	release   func()
}

// openData listens for one data connection from peer on the local address the
// client is already connected to.
func (srv *server) openData(ctx context.Context, local, peer netip.Addr) (*dataChannel, error) {
	select {
	case srv.dataSlots <- struct{}{}:
	default:
		return nil, errNoDataSlot
	}
	listener, err := srv.listenPassive(local)
	if err != nil {
		<-srv.dataSlots
		return nil, err
	}
	_ = listener.SetDeadline(time.Now().Add(srv.dataTimeout))

	d := &dataChannel{
		port:     listener.Addr().(*net.TCPAddr).Port,
		listener: listener,
		accepted: make(chan struct{}),
	}
	stop := context.AfterFunc(ctx, d.interrupt)
	d.release = func() {
		stop()
		<-srv.dataSlots
	}
	go d.accept(peer)
	return d, nil
}

// listenPassive binds a port of the passive range, starting at a random one.
func (srv *server) listenPassive(local netip.Addr) (*net.TCPListener, error) {
	count := srv.lastPassive - srv.firstPassive + 1
	start := rand.IntN(count)
	var err error
	for i := range count {
		port := srv.firstPassive + (start+i)%count
		address := net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, uint16(port)))
		var listener *net.TCPListener
		if listener, err = net.ListenTCP("tcp", address); err == nil {
			return listener, nil
		}
	}
	return nil, fmt.Errorf("no passive port available: %w", err)
}

// accept waits for a connection from peer. Connections from other addresses are
// closed, so that nobody can take over the transfer of another client.
func (d *dataChannel) accept(peer netip.Addr) {
	defer close(d.accepted)
	defer d.listener.Close()
	for {
		conn, err := d.listener.Accept()
		if err != nil {
			return
		}
		if from := addrOf(conn.RemoteAddr()); from != peer {
			_ = conn.Close()
			log.Debugf("FTP data connection from %s refused, the session belongs to %s", from, peer)
			continue
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.closed {
			_ = conn.Close()
		} else {
			d.conn = conn
		}
		return
	}
}

// wait returns the client's connection, or nil when it did not connect in time.
func (d *dataChannel) wait() net.Conn {
	<-d.accepted
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	return d.conn
}

// interrupt closes the listener and the connection without waiting.
func (d *dataChannel) interrupt() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	_ = d.listener.Close()
	if d.conn != nil {
		_ = d.conn.Close()
	}
}

// close ends the data connection and frees its slot.
func (d *dataChannel) close() {
	d.closeOnce.Do(func() {
		d.interrupt()
		<-d.accepted
		d.release()
	})
}

// transferConn applies the idle timeout to every read and write of a transfer,
// within the end of the session.
type transferConn struct {
	conn net.Conn
	idle time.Duration
	end  time.Time
}

func (t transferConn) deadline() time.Time {
	return earliest(time.Now().Add(t.idle), t.end)
}

func (t transferConn) Read(p []byte) (int, error) {
	if err := t.conn.SetReadDeadline(t.deadline()); err != nil {
		return 0, err
	}
	return t.conn.Read(p)
}

func (t transferConn) Write(p []byte) (int, error) {
	if err := t.conn.SetWriteDeadline(t.deadline()); err != nil {
		return 0, err
	}
	return t.conn.Write(p)
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
