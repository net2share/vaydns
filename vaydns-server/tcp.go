package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jellydator/ttlcache/v3"
	log "github.com/sirupsen/logrus"
)

const (
	// How many TCP connections from resolvers can be open. If there are more,
	// the network with the most loses the one without a query for the longest
	// time. So a single network cannot drive out the others.
	maxTCPConns = 512

	// How long a TCP connection can be without a query, and how long a resolver
	// may take to receive a response. Clients that have nothing to do poll
	// every 10 seconds.
	tcpTimeout = 30 * time.Second

	// How many responses can wait on a TCP connection. More of them are lost.
	maxTCPResponses = 128

	// How many bytes of responses can wait on all TCP connections together. By
	// the numbers above alone, it could be more than 100 MB. 16 MiB are more
	// than 13,000 responses of the usual size, far more than resolvers that
	// read theirs leave waiting. Above it, only tcpFewResponses can wait on each
	// connection, so that those still get theirs.
	maxTCPWaiting   = 16 << 20
	tcpFewResponses = 8

	// How much the kernel may keep of the responses on a TCP connection. By
	// default, that can be several megabytes. Linux doubles this number.
	tcpWriteBuffer = 128 << 10

	// How long to tell resolvers to use TCP for large responses after one of
	// their network has done so, and how often to try whether it works.
	tcpWorksTime = 10 * time.Minute
	tcpTryTime   = time.Minute
)

// tcpWaiting is how many bytes of responses wait on all TCP connections.
var tcpWaiting atomic.Int64

// tcpQueries receives DNS queries over TCP (RFC 7766). Resolvers use TCP after a
// truncated response, and some of them after timeouts.
type tcpQueries struct {
	listener net.Listener
	maxConns int
	timeout  time.Duration
	queries  chan tcpQuery
	closed   chan struct{}

	mu    sync.Mutex
	conns map[*tcpConn]time.Time // of the last query

	// The networks of resolvers that have used TCP (true) or have been told to
	// (false).
	networks *ttlcache.Cache[netip.Prefix, bool]
	askers   *ttlcache.Cache[netip.Prefix, *tcpNetwork]
	used     atomic.Bool // whether any query has come over TCP
	tries    int
	firstTry time.Time
	warn     sync.Once
}

type tcpQuery struct {
	message []byte
	conn    *tcpConn
}

func newTCPQueries(listener net.Listener, maxConns int, timeout time.Duration) *tcpQueries {
	t := &tcpQueries{
		listener: listener,
		maxConns: maxConns,
		timeout:  timeout,
		queries:  make(chan tcpQuery),
		closed:   make(chan struct{}),
		conns:    make(map[*tcpConn]time.Time),
		networks: ttlcache.New(ttlcache.WithCapacity[netip.Prefix, bool](1<<14),
			ttlcache.WithDisableTouchOnHit[netip.Prefix, bool]()),
		askers: ttlcache.New(ttlcache.WithCapacity[netip.Prefix, *tcpNetwork](1<<14),
			ttlcache.WithTTL[netip.Prefix, *tcpNetwork](tcpWorksTime)),
	}
	go t.accept()
	return t
}

// tcpNetwork is a network that asks over TCP, or that was told to.
type tcpNetwork struct {
	overUDP bool // whether it was told to, so that we know that it also asks over UDP
	// Until then, those that were told to use TCP for questions that this one has asked over TCP. It can be of the same large resolver,
	// or of another one that always uses TCP, to which the client has sent the same question. The first one asks over UDP soon, too.
	told []netip.Prefix
}

// maxTold is how many networks a tcpNetwork remembers at most. If a resolver has more, the others are learnt with their next try.
const maxTold = 64

// asker returns what we know about a network. The caller holds mu.
func (t *tcpQueries) asker(network netip.Prefix) *tcpNetwork {
	if item := t.askers.Get(network); item != nil {
		return item.Value()
	}
	return t.askers.Set(network, &tcpNetwork{}, ttlcache.DefaultTTL).Value()
}

// tells records that a network is told to use TCP.
func (t *tcpQueries) tells(network netip.Prefix) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.asker(network)
	for _, told := range a.told {
		t.works(told)
	}
	a.overUDP, a.told = true, nil
}

// proves records that the network from has asked over TCP what the network told was told to ask there. It returns whether this shows that
// told can use TCP. If not, it can still do so later, see tcpNetwork.
func (t *tcpQueries) proves(from, told netip.Prefix) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.asker(from)
	if a.overUDP {
		t.works(told)
	} else if len(a.told) < maxTold && !slices.Contains(a.told, told) {
		a.told = append(a.told, told)
	}
	return a.overUDP
}

// works records that resolvers in a network can use TCP.
func (t *tcpQueries) works(network netip.Prefix) { t.networks.Set(network, true, tcpWorksTime) }

// worksFor returns whether the resolver at addr can use TCP.
func (t *tcpQueries) worksFor(addr net.Addr) bool {
	if t == nil {
		return false
	}
	network := t.networks.Get(networkOf(addr))
	return network != nil && network.Value()
}

// shouldTry returns whether to tell the resolver at addr to use TCP although it
// has not done so yet. If a firewall blocks TCP, the resolver waits for many
// seconds, and its client too, so this happens once a minute.
func (t *tcpQueries) shouldTry(addr net.Addr) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.networks.Has(networkOf(addr)) {
		return false
	}
	t.networks.Set(networkOf(addr), false, tcpTryTime)
	if t.tries++; t.tries == 1 {
		t.firstTry = time.Now()
	} else if t.tries >= 3 && time.Since(t.firstTry) > 10*time.Second && !t.used.Load() {
		t.warn.Do(func() {
			log.Warnf("resolvers need DNS over TCP for large responses, but no query has arrived over TCP; is port 53 open for TCP?")
		})
	}
	return true
}

// networkOf returns the network of a resolver. A large resolver has many
// addresses, and can use another one for TCP.
func networkOf(addr net.Addr) netip.Prefix {
	ip := ipOf(addr)
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	network, _ := ip.Prefix(bits)
	return network
}

// ipOf returns the address of a resolver, without the port.
func ipOf(addr net.Addr) netip.Addr {
	if conn, ok := addr.(*tcpConn); ok {
		addr = conn.RemoteAddr()
	}
	if a, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

func (t *tcpQueries) Close() {
	close(t.closed)
	t.listener.Close()
	t.mu.Lock()
	defer t.mu.Unlock()
	for conn := range t.conns {
		conn.Close()
	}
}

// ReadFrom returns one query, like a net.PacketConn. The response goes to its
// address, which is a *tcpConn.
func (t *tcpQueries) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case query := <-t.queries:
		return copy(p, query.message), query.conn, nil
	case <-t.closed:
		return 0, nil, net.ErrClosed
	}
}

func (t *tcpQueries) accept() {
	for {
		c, err := t.listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			log.Warnf("accept DNS over TCP: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if c, ok := c.(*net.TCPConn); ok { // the kernel may take several megabytes
			c.SetWriteBuffer(tcpWriteBuffer)
		}
		conn := &tcpConn{Conn: c, timeout: t.timeout, responses: make(chan []byte, maxTCPResponses)}
		t.add(conn)
		go t.receive(conn)
	}
}

func (t *tcpQueries) add(conn *tcpConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.conns[conn] = time.Now()
	if len(t.conns) > t.maxConns {
		count := make(map[netip.Prefix]int)
		for c := range t.conns {
			count[networkOf(c.RemoteAddr())]++
		}
		oldest, most := conn, 0
		for c, last := range t.conns {
			n := count[networkOf(c.RemoteAddr())]
			if n > most || n == most && last.Before(t.conns[oldest]) {
				oldest, most = c, n
			}
		}
		oldest.Close()
		delete(t.conns, oldest)
	}
}

// receive reads queries until the connection ends.
func (t *tcpQueries) receive(conn *tcpConn) {
	done := make(chan struct{})
	go conn.send(done)
	defer func() {
		close(done)
		conn.Close()
		t.mu.Lock()
		defer t.mu.Unlock()
		delete(t.conns, conn)
	}()
	for {
		conn.SetReadDeadline(time.Now().Add(t.timeout))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		if binary.BigEndian.Uint16(size[:]) > maxQuery {
			return
		}
		message := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, message); err != nil {
			return
		}
		t.used.Store(true)
		t.works(networkOf(conn.RemoteAddr()))
		t.mu.Lock()
		if _, ok := t.conns[conn]; ok {
			t.conns[conn] = time.Now()
		}
		t.mu.Unlock()
		select {
		case t.queries <- tcpQuery{message, conn}:
		case <-t.closed:
			return
		}
	}
}

// tcpConn is a TCP connection from a resolver, and the address of its queries.
type tcpConn struct {
	net.Conn
	timeout   time.Duration
	responses chan []byte

	mu    sync.Mutex
	ended bool // no more responses are sent
}

func (c *tcpConn) Network() string { return "tcp" }
func (c *tcpConn) String() string  { return c.RemoteAddr().String() }

// respond sends a DNS message. It does not wait for a resolver that is slow.
func (c *tcpConn) respond(message []byte) {
	b := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(message)), uint16(len(message)))
	b = append(b, message...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || tcpWaiting.Load() >= maxTCPWaiting && len(c.responses) >= tcpFewResponses {
		return // lost, like a UDP packet
	}
	select {
	case c.responses <- b:
		tcpWaiting.Add(int64(len(b)))
	default: // lost too
	}
}

func (c *tcpConn) send(done <-chan struct{}) {
	defer c.end()
	for {
		select {
		case b := <-c.responses:
			tcpWaiting.Add(-int64(len(b)))
			c.SetWriteDeadline(time.Now().Add(c.timeout))
			if _, err := c.Write(b); err != nil {
				c.Close()
				return
			}
		case <-done:
			return
		}
	}
}

// end drops the responses that still wait.
func (c *tcpConn) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	for len(c.responses) > 0 {
		tcpWaiting.Add(-int64(len(<-c.responses)))
	}
}
