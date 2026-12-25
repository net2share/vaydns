package main

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"slices"
	"sync"

	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// maxPendingSessions is how many sessions may wait for their handshake at once.
// Each holds a few hundred kilobytes. Past the limit, the oldest makes room.
const maxPendingSessions = 256

// sessionAddr is the address of a KCP session: a ClientID and a KCP
// conversation number. A client that reconnects, or another one that drew the
// same ClientID, uses a new number and so gets a session of its own.
type sessionAddr struct {
	clientID turbotunnel.ClientID
	conv     uint32
}

func (a sessionAddr) Network() string { return a.clientID.Network() }

func (a sessionAddr) String() string {
	var conv [4]byte
	binary.BigEndian.PutUint32(conv[:], a.conv)
	return a.clientID.String() + "-" + hex.EncodeToString(conv[:])
}

// queueKCP queues a KCP packet from clientID for the session it belongs to.
func queueKCP(ttConn *turbotunnel.QueuePacketConn, p []byte, clientID turbotunnel.ClientID) {
	if len(p) < kcp.IKCP_OVERHEAD {
		return
	}
	ttConn.QueueIncoming(p, sessionAddr{clientID, binary.LittleEndian.Uint32(p)})
}

// sessionPacketConn is what KCP reads from and writes to. Answers go by
// ClientID, whatever the session.
type sessionPacketConn struct {
	*turbotunnel.QueuePacketConn
}

func (c sessionPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if a, ok := addr.(sessionAddr); ok {
		addr = a.clientID
	}
	return c.QueuePacketConn.WriteTo(p, addr)
}

// sessionTable tracks the sessions of a server.
type sessionTable struct {
	mu          sync.Mutex
	pending     []*kcp.UDPSession                        // waiting for the handshake, oldest first
	established map[turbotunnel.ClientID]*kcp.UDPSession // the client has sent encrypted data
}

func newSessionTable() *sessionTable {
	return &sessionTable{established: make(map[turbotunnel.ClientID]*kcp.UDPSession)}
}

// addPending records a new session, and closes the oldest pending one if there
// are too many.
func (t *sessionTable) addPending(conn *kcp.UDPSession) {
	var oldest *kcp.UDPSession
	t.mu.Lock()
	if len(t.pending) >= maxPendingSessions {
		oldest = t.pending[0]
		t.pending = slices.Delete(t.pending, 0, 1)
	}
	t.pending = append(t.pending, conn)
	t.mu.Unlock()
	if oldest != nil {
		oldest.Close()
	}
}

// removePending reports whether conn was still pending, rather than closed to
// make room.
func (t *sessionTable) removePending(conn *kcp.UDPSession) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	i := slices.Index(t.pending, conn)
	if i < 0 {
		return false
	}
	t.pending = slices.Delete(t.pending, i, i+1)
	return true
}

// establish makes conn the session of its ClientID, closing the one before it.
func (t *sessionTable) establish(conn *kcp.UDPSession) {
	addr, ok := conn.RemoteAddr().(sessionAddr)
	if !ok {
		return
	}
	t.mu.Lock()
	previous := t.established[addr.clientID]
	t.established[addr.clientID] = conn
	t.mu.Unlock()
	if previous != nil && previous != conn {
		previous.Close()
	}
}

// remove forgets a session that ended.
func (t *sessionTable) remove(conn *kcp.UDPSession) {
	addr, ok := conn.RemoteAddr().(sessionAddr)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.established[addr.clientID] == conn {
		delete(t.established, addr.clientID)
	}
}

// firstReadConn calls onRead once, when the first data arrives. On a Noise
// channel that is data the client has encrypted for this very session.
type firstReadConn struct {
	io.ReadWriteCloser
	once   sync.Once
	onRead func()
}

func (c *firstReadConn) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	if n > 0 {
		c.once.Do(c.onRead)
	}
	return n, err
}
