// Package client provides a reusable DNS tunnel client library.
//
// It provides configuration options for VayDNS features (DoH/DoT transports,
// per-query UDP, forged response filtering, rate limiting, dnstt wire
// compatibility, etc.).
//
// Basic usage (xray-core compatible), without the handling of errors:
//
//	r, _ := client.NewResolver(client.ResolverTypeUDP, "8.8.8.8:53")
//	ts, _ := client.NewTunnelServer("t.example.com", "pubkey-hex")
//	t, _ := client.NewTunnel(r, ts)
//	t.InitiateResolverConnection()
//	t.InitiateDNSPacketConn(ts.Addr)
//	t.InitiateKCPConn(ts.MTU)
//	t.InitiateNoiseChannel()
//	t.InitiateSmuxSession()
//	stream, _ := t.OpenStream() // returns net.Conn
//	defer t.Close()
package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

// Default timeouts for VayDNS mode.
const (
	DefaultIdleTimeout          = 10 * time.Second
	DefaultKeepAlive            = 2 * time.Second
	DefaultOpenStreamTimeout    = 10 * time.Second
	DefaultReconnectDelay       = 1 * time.Second
	DefaultReconnectMaxDelay    = 30 * time.Second
	DefaultSessionCheckInterval = 500 * time.Millisecond
	DefaultUDPResponseTimeout   = 500 * time.Millisecond
	DefaultUDPWorkers           = 100
	DefaultMaxStreams           = 0 // unlimited
	DefaultHandshakeTimeout     = 15 * time.Second
)

// Default timeouts for dnstt compatibility mode.
const (
	DnsttIdleTimeout = 2 * time.Minute
	DnsttKeepAlive   = 10 * time.Second
)

// ResolverType identifies the DNS transport to use.
type ResolverType string

const (
	ResolverTypeUDP ResolverType = "udp"
	ResolverTypeTCP ResolverType = "tcp"
	ResolverTypeDOT ResolverType = "dot"
	ResolverTypeDOH ResolverType = "doh"
)

// Resolver holds DNS resolver configuration.
type Resolver struct {
	ResolverType ResolverType
	ResolverAddr string // UDP and TCP: "1.1.1.1:53", DoT: "resolver:853", DoH: "https://resolver/dns-query"

	// Fingerprints says what connections to a DoH or DoT resolver look like: a list
	// of TLS fingerprints with optional weights, such as "3*Chrome,2*Firefox". One of
	// them is chosen at random. When the TLS handshake with it fails, the client tries
	// another one. See FingerprintNames for the names.
	//
	// Empty means DefaultFingerprints. "none" means the TLS of Go, which observers can
	// tell apart from that of a browser. Only then, DoH uses a copy of
	// http.DefaultTransport, and so the proxy from the environment and what else is
	// set there.
	Fingerprints string

	// UTLSClientHelloID is a single TLS fingerprint for DoH and DoT. It has no effect
	// if Fingerprints is set. nil means the default of Fingerprints, and
	// &utls.HelloGolang the TLS of Go.
	//
	// Deprecated: Use Fingerprints.
	UTLSClientHelloID *utls.ClientHelloID

	// RoundTripper overrides the HTTP transport for DoH. If set, Fingerprints and
	// UTLSClientHelloID have no effect for DoH.
	RoundTripper http.RoundTripper

	// DialerControl, if set, is called for every socket to the resolver before it is
	// used or connected, for example to set SO_MARK or to protect it from a VPN. If it
	// returns an error, the socket is not used. Calls can overlap. It is not called for
	// the connections of RoundTripper, nor when the system looks up a host name.
	DialerControl func(network, address string, c syscall.RawConn) error

	// DialContext, if set, opens every connection to the resolver: for the network
	// "udp", or "tcp" for the other types, also below TLS and HTTP. The address is that
	// of ResolverAddr, and may have a host name. For "udp", every Write must send one
	// message without waiting for long, and every Read return one. The proxy of the
	// environment is not used.
	//
	// ctx is only for opening the connection. It ends after 30 seconds, or 10 for
	// "udp", or when the tunnel is closed, and also as soon as DialContext has
	// returned. Calls can overlap. DialContext cannot be combined with DialerControl
	// or, for DoH, with RoundTripper.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// Open, if set, opens a transport of the program that is used instead of ours. It
	// replaces the whole resolver, so all other fields must be empty: use
	// Resolver{Open: ...}, not NewResolver.
	//
	// The connection carries whole DNS messages: WriteTo sends a query to any resolver,
	// without waiting for the answer, and ReadFrom returns the next answer. The
	// addresses mean nothing. See Connect for how to use our transports in it.
	//
	// ctx ends when the tunnel is closed, not when Open returns. The tunnel closes the
	// connection, which must end a ReadFrom that waits. When it reconnects, it calls
	// Open again. An error of ReadFrom or WriteTo ends the session, except for a
	// timeout or a syscall.Errno such as ENETUNREACH: these can pass.
	Open func(ctx context.Context) (net.PacketConn, error)

	// UDP transport settings (only apply to ResolverTypeUDP).
	UDPWorkers      int           // concurrent UDP workers (0 or less = DefaultUDPWorkers)
	UDPSharedSocket bool          // use single shared socket instead of per-query
	UDPTimeout      time.Duration // per-query response timeout (0 or less = DefaultUDPResponseTimeout)
	UDPAcceptErrors bool          // accept the first response, also an error or an empty one (default: filter)

	// UDPQueriesPerSocket is how many queries a worker sends from one socket,
	// and so from one source port, before it opens a new one (0 = 1). With -1
	// a worker keeps its socket until the socket fails, and does not pause after
	// a query without answer: only for a resolver on the same computer. It has
	// no effect with UDPSharedSocket.
	UDPQueriesPerSocket int
}

// NewResolver creates a Resolver with the given type and address.
func NewResolver(resolverType ResolverType, resolverAddr string) (Resolver, error) {
	switch resolverType {
	case ResolverTypeUDP, ResolverTypeTCP, ResolverTypeDOT, ResolverTypeDOH:
	default:
		return Resolver{}, fmt.Errorf("unsupported resolver type: %s", resolverType)
	}
	return Resolver{
		ResolverType: resolverType,
		ResolverAddr: resolverAddr,
	}, nil
}

// checkAddr returns an error if the address can never work, for example because
// the port is missing. Without this check it would be retried forever.
func (r *Resolver) checkAddr() error {
	invalid := func(err error) error {
		if strings.Contains(r.ResolverAddr, "@") {
			return errors.New("invalid ResolverAddr, hidden because it may contain a password")
		}
		return fmt.Errorf("invalid ResolverAddr %q: %w", r.ResolverAddr, err)
	}
	network, host, port := "tcp", "", ""
	needHost := true // for TLS; otherwise an empty host is this computer
	if r.ResolverType == ResolverTypeDOH {
		u, err := url.Parse(r.ResolverAddr)
		if err != nil {
			return invalid(fmt.Errorf("%w; expected a URL such as https://HOST/PATH", errors.Unwrap(err)))
		}
		if r.RoundTripper != nil {
			return nil // It may support other URLs.
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return invalid(errors.New("expected a URL such as https://HOST/PATH"))
		}
		whole, _ := netip.ParseAddr(u.Host)      // an IPv6 address if the brackets are missing
		u.Host = strings.TrimSuffix(u.Host, ":") // as http.NewRequest does
		needHost = u.Scheme == "https" || u.Host == ""
		host, port = u.Hostname(), u.Port()
		if port == "" {
			port = "443" // or 80, both are valid
		}
		// Without brackets, the last part of an IPv6 address is the port.
		if _, err := netip.ParseAddr(host); err != nil && host != "" && (whole.Is6() || strings.Contains(host, ":")) {
			return invalid(errors.New("an IPv6 address must be in brackets"))
		}
	} else {
		switch r.ResolverType {
		case ResolverTypeUDP:
			network, needHost = "udp", false
		case ResolverTypeTCP:
			needHost = false
		}
		var err error
		host, port, err = net.SplitHostPort(r.ResolverAddr)
		if err != nil {
			return invalid(err)
		}
	}
	if host == "" && needHost {
		return invalid(errors.New("missing host"))
	}
	n, err := net.LookupPort(network, port)
	if err != nil {
		return invalid(err)
	}
	if n == 0 {
		return invalid(errors.New("the port is missing or 0"))
	}
	return nil
}

// TunnelServer holds tunnel server configuration (domain + public key).
type TunnelServer struct {
	Addr               dns.Name
	PubKey             string // hex digits
	decodedNoisePubKey []byte // by NewTunnelServer, for programs that clear PubKey after it

	// MTU is the most data that KCP may put into a query, at least 25 (default: 0 or
	// less = as much as fits). InitiateKCPConn replaces it by the number that is in
	// use.
	MTU int

	// DnsttCompat enables the original dnstt wire format (8-byte ClientID,
	// padding prefixes). When true, ClientIDSize is forced to 8.
	DnsttCompat bool

	// ClientIDSize is the ClientID size in bytes (default: DefaultClientIDSize).
	// The server must use the same; before v0.3.0, the default was 2. Ignored when
	// DnsttCompat is true.
	ClientIDSize int

	// MaxQnameLen is the maximum QNAME wire length (default: DefaultMaxQnameLen, or 253
	// with DnsttCompat). There is no difference between 253 and more.
	MaxQnameLen int

	// MaxNumLabels is the maximum number of data labels (default: 0 or less =
	// unlimited).
	MaxNumLabels int

	// RPS limits outgoing DNS queries per second (default: 0 or less = unlimited).
	RPS float64

	// RecordType selects the DNS record type for downstream data.
	// Supported values: "txt" (default), "null", "cname", "a", "aaaa", "mx", "ns",
	// "srv", "caa". With DnsttCompat, it is always "txt".
	RecordType string
}

// NewTunnelServer creates a TunnelServer from a domain string and hex-encoded
// public key.
func NewTunnelServer(addr string, pubKeyString string) (TunnelServer, error) {
	domain, err := dns.ParseName(addr)
	if err == nil && addr == "" {
		err = errors.New("the domain is missing")
	} else if err == nil {
		err = checkDomain(domain)
	}
	if err != nil {
		return TunnelServer{}, fmt.Errorf("invalid domain %+q: %w", addr, err)
	}

	pubkey, err := noise.DecodeKey(pubKeyString)
	if err != nil {
		return TunnelServer{}, fmt.Errorf("pubkey format error: %w", err)
	}

	return TunnelServer{
		Addr:               domain,
		PubKey:             pubKeyString,
		decodedNoisePubKey: pubkey,
	}, nil
}

// decodePubKey returns PubKey as bytes, or if it is empty, that of NewTunnelServer.
func (ts *TunnelServer) decodePubKey() ([]byte, error) {
	if ts.PubKey == "" && ts.decodedNoisePubKey != nil {
		return ts.decodedNoisePubKey, nil
	}
	return noise.DecodeKey(ts.PubKey)
}

// decodedPubKey is decodePubKey after checkNoise has made sure that there is a key.
func (ts *TunnelServer) decodedPubKey() []byte {
	key, _ := ts.decodePubKey()
	return key
}

// wireConfig returns the WireConfig derived from the TunnelServer settings.
func (ts *TunnelServer) wireConfig() turbotunnel.WireConfig {
	if ts.DnsttCompat {
		return turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}
	}
	return turbotunnel.WireConfig{ClientIDSize: positiveOr(ts.ClientIDSize, DefaultClientIDSize)}
}

// whatToCheck returns what may be wrong if the client has never reached the server.
func (ts *TunnelServer) whatToCheck() string {
	const same = "check that the server is running and has the same domain, public key"
	if ts.DnsttCompat {
		return same + " and dnstt compatibility"
	}
	return fmt.Sprintf(same+", record type and client ID size %d (the default is %d, and 2 before v0.3.0), and no dnstt compatibility",
		ts.wireConfig().ClientIDSize, DefaultClientIDSize)
}

// effectiveMaxQnameLen returns the max QNAME length, applying dnstt defaults.
func (ts *TunnelServer) effectiveMaxQnameLen() int {
	if ts.MaxQnameLen > 0 {
		return ts.MaxQnameLen
	}
	if ts.DnsttCompat {
		return 253
	}
	return DefaultMaxQnameLen
}

// Tunnel represents a DNS tunnel connection. Create with NewTunnel, then
// either call the step-by-step Initiate* methods (for embedding in frameworks
// like xray-core) or call ListenAndServe for a fully managed session.
type Tunnel struct {
	Resolver     Resolver
	TunnelServer TunnelServer

	// Session configuration. Zero values use defaults. The four fields for
	// ListenAndServe have no effect on the Initiate* steps.
	IdleTimeout          time.Duration                 // default: 10s (2m with DnsttCompat)
	KeepAlive            time.Duration                 // default: 2s (10s with DnsttCompat); at most IdleTimeout
	OpenStreamTimeout    time.Duration                 // default: 10s
	MaxStreams           int                           // default: 0 or less (unlimited); for ListenAndServe
	ReconnectMinDelay    time.Duration                 // default: 1s; for ListenAndServe
	ReconnectMaxDelay    time.Duration                 // default: 30s, at least ReconnectMinDelay; for ListenAndServe
	SessionCheckInterval time.Duration                 // default: 500ms; for ListenAndServe
	HandshakeTimeout     time.Duration                 // default: 15s
	PacketQueueSize      int                           // default: QueueSize (512)
	KCPWindowSize        int                           // default: PacketQueueSize/2
	QueueOverflowMode    turbotunnel.QueueOverflowMode // default: drop

	mu           sync.Mutex                  // guards the fields below
	listeners    map[*net.TCPListener]func() // of the running calls of ListenAndServe, and how to close them
	transport                                // this and the next three are made by the Initiate methods
	kcpConn      *kcp.UDPSession
	live         *liveness // of kcpConn
	noiseChannel io.ReadWriteCloser
	smuxSession  *smux.Session
	dohLimits    map[string]*dohLimit // by the URL of the resolver
	ctx          context.Context      // until Close, see untilClosed
	cancel       context.CancelCauseFunc

	warned          []string                       // the warnings about settings that have been logged
	setMTU, usedMTU int                            // TunnelServer.MTU before and after InitiateKCPConn has replaced it
	fingerprints    map[[2]string]*fingerprintList // by the ResolverAddr and Fingerprints of the resolver
}

// transport is the connection to the resolver, with the DNS encoding on top.
type transport struct {
	remoteAddr    net.Addr
	forgedStats   *ForgedStats
	isAnswer      *answerFilter // for resolverConn, set by openDNS
	resolverConn  net.PacketConn
	dnsPacketConn *DNSPacketConn
}

// errClosed is the error of calls that Close has ended.
var errClosed = fmt.Errorf("tunnel closed: %w", net.ErrClosed)

// errReplaced is the error of a handshake when another goroutine has called one of the
// steps before it again. It is not net.ErrClosed, because the tunnel is still in use.
var errReplaced = errors.New("the connection was replaced by a newer one")

// NewTunnel creates a Tunnel with the given resolver and server configuration.
// Zero-value fields use sensible defaults. Settings that can never work are an error
// of the call that connects, because they can still be changed until then.
func NewTunnel(resolver Resolver, tunnelServer TunnelServer) (*Tunnel, error) {
	return &Tunnel{
		Resolver:     resolver,
		TunnelServer: tunnelServer,
	}, nil
}

// applyDefaults writes the defaults into the fields. Those that depend on other settings are
// not among them, because these can change before the tunnel connects again.
func (t *Tunnel) applyDefaults() {
	if t.OpenStreamTimeout == 0 {
		t.OpenStreamTimeout = DefaultOpenStreamTimeout
	}
	if t.MaxStreams == 0 {
		t.MaxStreams = DefaultMaxStreams
	}
	if t.ReconnectMinDelay <= 0 {
		t.ReconnectMinDelay = DefaultReconnectDelay
	}
	if t.SessionCheckInterval == 0 {
		t.SessionCheckInterval = DefaultSessionCheckInterval
	}
	if t.HandshakeTimeout == 0 {
		t.HandshakeTimeout = DefaultHandshakeTimeout
	}
}

// effectiveIdleTimeout returns IdleTimeout or its default.
func (t *Tunnel) effectiveIdleTimeout() time.Duration {
	if t.IdleTimeout == 0 && t.TunnelServer.DnsttCompat {
		return DnsttIdleTimeout
	} else if t.IdleTimeout == 0 {
		return DefaultIdleTimeout
	}
	return t.IdleTimeout
}

// effectiveKeepAlive returns KeepAlive or its default.
func (t *Tunnel) effectiveKeepAlive() time.Duration {
	if t.KeepAlive == 0 && t.TunnelServer.DnsttCompat {
		return DnsttKeepAlive
	} else if t.KeepAlive == 0 {
		return DefaultKeepAlive
	}
	return t.KeepAlive
}

// maxSilence returns after how long without data the server counts as dead. Servers before
// v0.2.7 send a keepalive only every 10 s, the default of IdleTimeout.
func (t *Tunnel) maxSilence() time.Duration {
	const longest = 365 * 24 * time.Hour // so that nothing that liveness computes overflows
	return min(t.effectiveIdleTimeout(), longest) * 3 / 2
}

// effectiveReconnectMaxDelay returns ReconnectMaxDelay or its default, but at least
// ReconnectMinDelay.
func (t *Tunnel) effectiveReconnectMaxDelay() time.Duration {
	return max(positiveOr(t.ReconnectMaxDelay, DefaultReconnectMaxDelay), t.ReconnectMinDelay)
}

func (t *Tunnel) effectivePacketQueueSize() int {
	if t.PacketQueueSize > 0 {
		return t.PacketQueueSize
	}
	return turbotunnel.QueueSize
}

func (t *Tunnel) effectiveQueueOverflowMode() turbotunnel.QueueOverflowMode {
	mode, _ := t.parseQueueOverflowMode() // see check
	return mode
}

func (t *Tunnel) effectiveKCPWindowSize() int {
	if t.KCPWindowSize > 0 {
		return t.KCPWindowSize
	}
	ws := t.effectivePacketQueueSize() / 2
	if ws < 1 {
		ws = 1
	}
	return ws
}

// InitiateResolverConnection creates the underlying transport connection
// based on the Resolver configuration. When it is called again, it closes the
// old connection and all layers above it, unless it fails.
func (t *Tunnel) InitiateResolverConnection() error {
	ctx := t.untilClosed()
	if err := t.begin(false); err != nil {
		return err
	}
	var tr transport
	err := t.openResolver(ctx, &tr)
	closeOld := func() {}
	defer func() { closeOld() }() // after t.mu is unlocked
	t.mu.Lock()
	defer t.mu.Unlock()
	if ctx.Err() != nil {
		tr.close()
		return errClosed
	}
	if err != nil {
		return err
	}
	closeOld = t.replace(tr)
	return nil
}

// replace puts tr in the place of t.transport and removes all layers above it. It
// returns a function that closes what is not in use any more. The caller holds t.mu,
// but must unlock it before calling that function: closing can take some time, and a
// log hook of the program may use t.
func (t *Tunnel) replace(tr transport) (closeOld func()) {
	sess, channel, conn, old := t.smuxSession, t.noiseChannel, t.kcpConn, t.transport
	t.smuxSession, t.noiseChannel, t.kcpConn, t.transport = nil, nil, nil, tr
	if old.resolverConn == tr.resolverConn {
		old.resolverConn = nil
	}
	if old.dnsPacketConn == tr.dnsPacketConn {
		old.dnsPacketConn = nil
	}
	return func() {
		if conn != nil {
			log.Debugf("session %08x closed", conn.GetConv())
		}
		switch { // each of them closes those below it
		case sess != nil:
			sess.Close()
		case channel != nil:
			channel.Close()
		case conn != nil:
			conn.Close()
		}
		old.close()
	}
}

// lookup calls resolve, such as net.ResolveUDPAddr, but does not wait longer than until
// ctx is done.
func lookup[A any](ctx context.Context, resolve func(network, address string) (*A, error), network, address string) (*A, error) {
	var addr *A
	var err error
	done := make(chan struct{})
	go func() {
		addr, err = resolve(network, address)
		close(done)
	}()
	select {
	case <-done:
		return addr, err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// openResolver makes a new connection to the resolver and stores it in tr. An
// attempt to connect ends with ctx.
func (t *Tunnel) openResolver(ctx context.Context, tr *transport) error {
	r, stats, isAnswer := t.Resolver, &ForgedStats{}, new(answerFilter)
	conn, addr, err := r.connect(ctx, connectOptions{
		queueSize:    t.effectivePacketQueueSize(),
		overflowMode: t.effectiveQueueOverflowMode(),
		forgedStats:  stats,
		isAnswer:     isAnswer,
		dohLimit:     t.dohLimit,
		fingerprints: t.fingerprintList,
	})
	if err != nil {
		return err
	}
	if conn, ok := conn.(*UDPPacketConn); ok {
		isAnswer = conn.isAnswer // another one if it is from NewUDPPacketConn
	}
	tr.resolverConn, tr.remoteAddr, tr.forgedStats, tr.isAnswer = conn, addr, stats, isAnswer
	return nil
}

// dohLimit returns what the tunnel remembers about the DoH resolver.
func (t *Tunnel) dohLimit(urlString string) *dohLimit {
	t.mu.Lock()
	defer t.mu.Unlock()
	limit := t.dohLimits[urlString]
	if limit == nil {
		limit = &dohLimit{urlString: urlString}
		if t.dohLimits == nil {
			t.dohLimits = make(map[string]*dohLimit)
		}
		t.dohLimits[urlString] = limit
	}
	return limit
}

// connect opens the connection to the resolver, and returns it with the address for its
// WriteTo. ctx is only for connecting. The caller has called checkConnection.
func (r Resolver) connect(ctx context.Context, o connectOptions) (net.PacketConn, net.Addr, error) {
	if r.Open != nil {
		o.opened = new(openedResolvers)
		conn, err := r.Open(context.WithValue(ctx, connectOptionsKey{}, o))
		if err == nil && conn == nil {
			err = errors.New("Open returned neither a connection nor an error")
		}
		if err != nil {
			return nil, nil, err
		}
		if conn, ok := conn.(*UDPPacketConn); ok {
			return conn, conn.remoteAddr, nil // it sends nothing to other addresses
		}
		// Not conn itself, because replace compares connections, and the types of
		// some programs cannot be compared.
		return &resolverConn{conn, turbotunnel.DummyAddr{}, o.opened}, turbotunnel.DummyAddr{}, nil
	}

	r = r.withDefaults() // not before, because Open is set alone
	switch r.ResolverType {
	case ResolverTypeUDP:
		var addr net.Addr = turbotunnel.DummyAddr{}
		if r.DialContext == nil { // otherwise, that has to look up the name
			udpAddr, err := lookup(ctx, net.ResolveUDPAddr, "udp", r.ResolverAddr)
			if err != nil {
				return nil, nil, err
			}
			addr = udpAddr
		}
		open := r.packetDialer()
		if r.UDPSharedSocket {
			conn, err := open(ctx)
			if err != nil {
				return nil, nil, err
			}
			if r.DialContext != nil {
				conn = newRedialingConn(ctx, conn, open)
			} else if r.DialerControl != nil {
				conn = &reopeningConn{PacketConn: conn, open: open, opened: time.Now()}
			}
			return conn, addr, nil
		}
		conn := newUDPPacketConn(ctx, addr, open, r.DialContext != nil, r.UDPWorkers, r.UDPTimeout, !r.UDPAcceptErrors, o)
		conn.perSocket = r.UDPQueriesPerSocket
		return conn, addr, nil

	case ResolverTypeDOH:
		var fingerprints *fingerprintList
		var id *utls.ClientHelloID
		if r.RoundTripper == nil {
			var err error
			if fingerprints, id, err = r.tlsFingerprint(o); err != nil {
				return nil, nil, err
			}
		}
		life, cancel := context.WithCancel(context.WithoutCancel(ctx))
		dial := r.dialer().within(life)
		newPlain := func() http.RoundTripper { return newDoHTransport(nil) }
		if r.DialContext != nil || r.DialerControl != nil {
			newPlain = func() http.RoundTripper {
				tr := newDoHTransport(dial)
				if r.DialContext != nil {
					tr.(*http.Transport).Proxy = nil // it is the way to the resolver
				}
				return tr
			}
		}
		var rts []http.RoundTripper
		var newTransport func() http.RoundTripper
		if r.RoundTripper != nil {
			rts = append(rts, r.RoundTripper)
		} else if fingerprints != nil {
			first := newUTLSRoundTripper(nil, newTLSHello(nil, fingerprints), dial, newPlain)
			newTransport = func() http.RoundTripper { return first.another() }
		} else if id != nil {
			first := newUTLSRoundTripper(nil, newTLSHello(id, nil), dial, newPlain)
			newTransport = func() http.RoundTripper { return first.another() }
		} else {
			newTransport = newPlain
		}
		for newTransport != nil && len(rts) < numDoHConns {
			rts = append(rts, newTransport())
		}
		limit := &dohLimit{urlString: r.ResolverAddr}
		if o.dohLimit != nil {
			limit = o.dohLimit(r.ResolverAddr)
		}
		if left, asked := limit.pause(); asked && left > 0 {
			log.Warnf("%v (%v left)", errPaused, left.Round(time.Second))
		}
		conn := newHTTPPacketConn(rts, limit, numDoHConns, requestsPerConn, o.queueSize, o.overflowMode)
		conn.newTransport = newTransport
		conn.cancelDials = cancel
		return conn, turbotunnel.DummyAddr{}, nil

	case ResolverTypeTCP:
		conn, err := newTLSPacketConn(ctx, r.ResolverAddr, r.dialer(), o.queueSize, o.overflowMode)
		if err != nil {
			if refusesTCP(err) {
				err = fmt.Errorf("%w (does the resolver offer DNS over TCP?)", err)
			}
			return nil, nil, err
		}
		return conn, turbotunnel.DummyAddr{}, nil

	case ResolverTypeDOT:
		dial := r.dialer()
		var dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
		if fingerprints, id, err := r.tlsFingerprint(o); err != nil {
			return nil, nil, err
		} else if fingerprints != nil {
			dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return fingerprints.dial(ctx, dial, network, addr)
			}
		} else if id != nil {
			dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialUTLS(ctx, dial, network, addr, nil, id, true)
			}
		} else {
			dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialTLS(ctx, dial, network, addr)
			}
		}
		conn, err := newTLSPacketConn(ctx, r.ResolverAddr, dialTLSContext, o.queueSize, o.overflowMode)
		if err != nil {
			return nil, nil, err
		}
		return conn, turbotunnel.DummyAddr{}, nil

	default:
		return nil, nil, fmt.Errorf("unsupported resolver type: %s", r.ResolverType)
	}
}

// InitiateDNSPacketConn wraps the resolver connection with DNS encoding. When it is
// called again, it closes the old layer and all above it.
func (t *Tunnel) InitiateDNSPacketConn(domain dns.Name) error {
	closeOld := func() {}
	defer func() { closeOld() }() // after t.mu is unlocked
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.checkDNS(); err != nil {
		return err
	}
	if err := checkDomain(domain); err != nil {
		return err
	}
	if t.resolverConn == nil {
		return errors.New("resolver connection is not initialized")
	}
	tr := t.transport
	t.openDNS(&tr, domain)
	closeOld = t.replace(tr)
	return nil
}

func (t *Tunnel) openDNS(tr *transport, domain dns.Name) {
	var rateLimiter *RateLimiter
	if t.TunnelServer.RPS > 0 {
		rateLimiter = NewRateLimiter(t.TunnelServer.RPS)
	}
	maxQnameLen := t.TunnelServer.effectiveMaxQnameLen()
	rrType, _ := t.TunnelServer.rrType() // see check
	isAnswer := func(resp *dns.Message) bool { return isAnswer(resp, domain, rrType) }
	tr.isAnswer.Store(&isAnswer)
	tr.dnsPacketConn = NewDNSPacketConn(tr.resolverConn, tr.remoteAddr, domain, rateLimiter, maxQnameLen, t.TunnelServer.MaxNumLabels, t.TunnelServer.wireConfig(), tr.forgedStats, rrType, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode())
}

// InitiateKCPConn opens a KCP connection over the DNS packet connection.
// mtu is an upper limit like TunnelServer.MTU, or 0 for none. When it is called again,
// it closes the old connection and all layers above it, unless it fails.
func (t *Tunnel) InitiateKCPConn(mtu int) error {
	mtu, err := t.initiateKCPConn(mtu)
	if err == nil {
		log.Infof("effective MTU %d", mtu)
	}
	return err
}

func (t *Tunnel) initiateKCPConn(mtu int) (int, error) {
	closeOld := func() {}
	defer func() { closeOld() }() // after t.mu is unlocked
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dnsPacketConn == nil {
		return 0, errors.New("DNS packet connection is not initialized")
	}
	mtu, err := t.mtu(t.dnsPacketConn.domain, mtu)
	if err != nil {
		return 0, err
	}
	t.setMTU, t.usedMTU = t.mtuLimit(), mtu
	t.TunnelServer.MTU = mtu

	conn, live, err := t.openKCP(&t.transport, mtu)
	if err != nil {
		return 0, err
	}
	closeOld = t.replace(t.transport)
	t.kcpConn, t.live = conn, live
	return mtu, nil
}

func (t *Tunnel) openKCP(tr *transport, mtu int) (*kcp.UDPSession, *liveness, error) {
	live := newLiveness()
	conn, err := kcp.NewConn2(tr.remoteAddr, nil, 0, 0, livePacketConn{tr.dnsPacketConn, live})
	if err != nil {
		return nil, nil, fmt.Errorf("opening KCP conn: %v", err)
	}
	// KCP reads already, so conv is last: before it is known, nothing counts as data.
	live.setInterval = func(ms int) { conn.SetNoDelay(0, ms, 0, 1) }
	live.setInterval(kcpInterval)
	live.conv.Store(conn.GetConv())
	conn.SetStreamMode(true)
	conn.SetWindowSize(t.effectiveKCPWindowSize(), t.effectiveKCPWindowSize())
	if rc := conn.SetMtu(mtu); !rc {
		conn.Close()
		return nil, nil, fmt.Errorf("failed to set KCP MTU to %d", mtu)
	}
	return conn, live, nil
}

// InitiateNoiseChannel performs the Noise protocol handshake with a timeout.
// The timeout is controlled by HandshakeTimeout (default 15s). A KCP connection
// can have only one Noise channel.
func (t *Tunnel) InitiateNoiseChannel() error {
	ctx := t.untilClosed()
	t.mu.Lock()
	t.applyDefaults()
	err := t.checkNoise()
	conn, resolverConn, used := t.kcpConn, t.resolverConn, t.noiseChannel != nil
	t.mu.Unlock()
	if err != nil {
		return err
	}
	if conn == nil {
		return errors.New("KCP connection is not initialized")
	}
	if used { // another handshake would break the session
		return errors.New("KCP connection already has a noise channel")
	}
	rw, err := noiseHandshake(conn, resolverConn, t.TunnelServer.decodedPubKey(), t.HandshakeTimeout)
	t.mu.Lock()
	replaced := t.kcpConn != conn
	if err == nil && !replaced {
		t.noiseChannel = rw
	}
	t.mu.Unlock()
	if replaced && ctx.Err() != nil {
		return errClosed
	}
	if replaced {
		return errReplaced
	}
	if err != nil {
		return err
	}
	log.Infof("session %08x ready", conn.GetConv())
	return nil
}

// noiseHandshake performs the Noise handshake on conn with a deadline.
// It sets a deadline before the handshake and clears it after, so the
// deadline does not affect subsequent reads/writes on the connection. The error
// wraps errPaused while the client waits for a DoH resolver, that of resolverConn.
func noiseHandshake(conn *kcp.UDPSession, resolverConn net.PacketConn, pubkey []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	rw, err := noise.NewClient(conn, pubkey)
	conn.SetDeadline(time.Time{}) // clear deadline
	if err != nil {
		if c, ok := resolverConn.(interface{ pause() (time.Duration, bool) }); ok {
			if left, asked := c.pause(); asked && left > 0 {
				return nil, fmt.Errorf("noise handshake: %v; %w (%v left)", err, errPaused, left.Round(time.Second))
			}
		}
		return nil, fmt.Errorf("noise handshake: %v", err)
	}
	return rw, nil
}

// smuxConfig returns the configuration for a new smux session.
func (t *Tunnel) smuxConfig() *smux.Config {
	config := smux.DefaultConfig()
	config.Version = 2
	config.KeepAliveInterval = t.effectiveKeepAlive()
	config.KeepAliveTimeout = math.MaxInt64 // liveness.watch ends it instead
	config.MaxStreamBuffer = 1 * 1024 * 1024
	// Data for a program that has stopped reading, such as a paused download,
	// stays in the receive buffer, up to MaxStreamBuffer for each stream. When
	// the buffer is full, all streams are blocked, so there must be room for
	// more than a few of them. The memory is only used while they wait.
	config.MaxReceiveBuffer = 16 * 1024 * 1024
	// Other streams have to wait until a frame is sent. With the default of 32
	// KB, an upload would make every small request wait for seconds. With its
	// header of 8 bytes, a full frame fits into one Noise message of 4096.
	config.MaxFrameSize = 4096 - 8
	return config
}

// InitiateSmuxSession establishes a multiplexed session over the Noise channel,
// which can have only one.
func (t *Tunnel) InitiateSmuxSession() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.checkSmux(); err != nil {
		return err
	}
	if t.noiseChannel == nil {
		return errors.New("noise channel is not initialized")
	}
	if t.smuxSession != nil { // two would take each other's data
		return errors.New("noise channel already has a smux session")
	}

	sess, err := t.openSmux(t.noiseChannel, t.live)
	if err != nil {
		return err
	}
	t.smuxSession = sess
	return nil
}

func (t *Tunnel) openSmux(rw io.ReadWriteCloser, live *liveness) (*smux.Session, error) {
	sess, err := smux.Client(liveChannel{rw, live}, t.smuxConfig())
	if err != nil {
		return nil, fmt.Errorf("opening smux session: %v", err)
	}
	live.begin(sess, t.effectiveKeepAlive())
	go live.watch(sess, t.maxSilence())
	return sess, nil
}

// openStreamWithTimeout opens an smux stream with a timeout. If the open
// succeeds after the timeout, the late stream is closed to avoid leaking
// capacity.
func openStreamWithTimeout(conv uint32, timeout time.Duration, open func() (*smux.Stream, error)) (*smux.Stream, error) {
	type result struct {
		stream *smux.Stream
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := open()
		ch <- result{s, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("session %08x opening stream: %v", conv, r.err)
		}
		return r.stream, nil
	case <-timer.C:
		go func() {
			if r, ok := <-ch; ok && r.stream != nil {
				r.stream.Close()
			}
		}()
		return nil, fmt.Errorf("session %08x opening stream: timed out after %v", conv, timeout)
	}
}

// shouldLogCopyError returns true if the error from io.Copy is worth logging.
// Expected close/EOF/timeout errors are filtered out.
func shouldLogCopyError(err error) bool {
	if err == nil || err == io.EOF || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

// OpenStream opens a new multiplexed stream. Returns a net.Conn.
func (t *Tunnel) OpenStream() (net.Conn, error) {
	t.mu.Lock()
	sess, conn, timeout := t.smuxSession, t.kcpConn, t.OpenStreamTimeout
	t.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("smux session is not initialized")
	}

	if timeout <= 0 {
		timeout = DefaultOpenStreamTimeout
	}

	var conv uint32
	if conn != nil {
		conv = conn.GetConv()
	}

	stream, err := openStreamWithTimeout(conv, timeout, sess.OpenStream)
	if err != nil {
		return nil, err
	}
	log.Debugf("stream %08x:%d ready", conv, stream.ID())
	return newStreamConn(stream, conv, t.TunnelServer.Addr), nil
}

// Handle forwards data between a local TCP connection and a tunnel stream.
// It does not close lconn.
func (t *Tunnel) Handle(lconn *net.TCPConn) error {
	stream, err := t.OpenStream()
	if err != nil {
		return err
	}
	defer stream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, lconn)
		if shouldLogCopyError(err) {
			log.Warnf("copy stream←local: %v", err)
		}
		lconn.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(lconn, stream)
		if shouldLogCopyError(err) {
			log.Warnf("copy local←stream: %v", err)
		}
		lconn.CloseWrite()
		lconn.CloseRead()
	}()
	wg.Wait()

	return nil
}

// Close tears down the tunnel and all its layers. It can be called at any time,
// also from several goroutines, and ends calls that are still running: a running
// ListenAndServe closes its listener and all connections and returns an error
// that wraps net.ErrClosed. After Close, the tunnel can be started again.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	closeLayers := t.replace(transport{})
	if t.cancel != nil {
		t.cancel(errClosed)
		t.ctx, t.cancel = nil, nil
	}
	listeners := slices.Collect(maps.Values(t.listeners)) // not those of calls that begin from now on
	t.mu.Unlock()

	for _, closeListener := range listeners {
		closeListener()
	}
	closeLayers()
	return nil
}

// untilClosed returns a context that ends when Close is called.
func (t *Tunnel) untilClosed() context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx == nil {
		t.ctx, t.cancel = context.WithCancelCause(context.Background())
	}
	return t.ctx
}

// close tears down the DNS and resolver transport layers. Safe to call multiple
// times.
func (tr *transport) close() {
	if tr.dnsPacketConn != nil {
		tr.dnsPacketConn.Close()
		tr.dnsPacketConn = nil
	}
	if tr.resolverConn != nil {
		tr.resolverConn.Close()
		tr.resolverConn = nil
	}
	tr.forgedStats = nil
}

// resetTransport tears down tr and creates fresh layers. Used during reconnect to
// ensure a clean transport stack.
func (t *Tunnel) resetTransport(ctx context.Context, tr *transport) error {
	tr.close()
	if err := t.openResolver(ctx, tr); err != nil {
		return fmt.Errorf("resolver connection: %w", err)
	}
	t.openDNS(tr, t.TunnelServer.Addr)
	return nil
}

// ListenAndServe starts a TCP listener and forwards connections through the
// tunnel with automatic session reconnection. This is the main entry point
// for the CLI. listenAddr must not be empty; ":7000" listens on all networks. Close
// ends it.
func (t *Tunnel) ListenAndServe(listenAddr string) error {
	return t.ListenAndServeContext(context.Background(), listenAddr)
}

// ListenAndServeContext is like ListenAndServe, but it also ends when ctx is
// done, and then returns the reason (see context.Cause).
func (t *Tunnel) ListenAndServeContext(ctx context.Context, listenAddr string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	closed := t.untilClosed()
	defer context.AfterFunc(closed, func() { cancel(errClosed) })()

	if err := t.begin(true); err != nil {
		return err
	}
	if listenAddr == "" { // net.Listen would take a random port on all networks
		return errors.New("the listen address is empty")
	}
	t.mu.Lock()
	maxStreams := t.MaxStreams
	mtu, _ := t.mtu(t.TunnelServer.Addr, 0) // see check
	t.mu.Unlock()

	localAddr, err := lookup(ctx, net.ResolveTCPAddr, "tcp", listenAddr)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		return fmt.Errorf("invalid listen address: %v", err)
	}
	t.logSettings()
	log.Infof("effective MTU %d", mtu)

	t.mu.Lock()
	if closed.Err() != nil { // Close would not see the listener any more
		t.mu.Unlock()
		return errClosed
	}
	tcpListener, err := net.ListenTCP("tcp", localAddr)
	if err != nil {
		t.mu.Unlock()
		return fmt.Errorf("opening local listener: %v", err)
	}
	// Whoever closes the listener first, the others wait until it is closed.
	closeListener := sync.OnceFunc(func() { tcpListener.Close() })
	if t.listeners == nil {
		t.listeners = make(map[*net.TCPListener]func())
	}
	t.listeners[tcpListener] = closeListener
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.listeners, tcpListener)
		t.mu.Unlock()
	}()
	defer closeListener()
	defer context.AfterFunc(ctx, closeListener)()
	var tr transport // only for this call, so that others cannot interfere with it
	defer tr.close()
	log.Infof("listening on %v", tcpListener.Addr())

	var sem chan struct{}
	if maxStreams > 0 {
		sem = make(chan struct{}, maxStreams)
	}

	var lastWarning time.Time // about an error of accept
	var locals atomic.Int32   // open local connections
	var connected time.Time   // when the latest session began
	ln := newLocalListener(tcpListener, func() (net.Conn, error) {
		return tr.accept(tcpListener, int(locals.Load()))
	}, t.ReconnectMinDelay)
	defer ln.closeWaiting()
	for {
		conn, sess, err := t.connect(ctx, &tr, mtu, ln, connected.IsZero())
		if err != nil {
			return err
		}
		connected = time.Now()
		transportErrCh := tr.dnsPacketConn.TransportErrors()
		sessDone := sess.CloseChan()
		conv := conn.GetConv()

		sessionAlive := true
		ln.beginSession()
		for sessionAlive {
			local, waited, err := ln.next(t.SessionCheckInterval)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					if !ne.Timeout() {
						// For example, too many open files. This
						// can last long, so do not warn each time.
						logf := log.Debugf
						if time.Since(lastWarning) >= 10*time.Second {
							logf = log.Warnf
							lastWarning = time.Now()
						}
						logf("%v; retrying in %v", err, t.SessionCheckInterval)
						pause(ctx, t.SessionCheckInterval)
					}
					select {
					case <-ctx.Done():
						sessionAlive = false
					case <-sessDone:
						sessionAlive = false
					case tErr := <-transportErrCh:
						log.Warnf("session %08x transport error: %v", conv, tErr)
						sessionAlive = false
					default:
					}
					continue
				}
				if errors.Is(err, net.ErrClosed) {
					<-ctx.Done() // Close may still be on it
					sessionAlive = false
					continue
				}
				sess.Close()
				conn.Close()
				return err
			}

			select {
			case <-sessDone:
				sessionAlive = false
			case tErr := <-transportErrCh:
				log.Warnf("session %08x transport error: %v", conv, tErr)
				sessionAlive = false
			default:
			}
			if !sessionAlive {
				ln.putBack(local)
				continue
			}

			locals.Add(1)
			go func(sess *smux.Session, conv uint32, waited bool) {
				defer locals.Add(-1)
				// The local program may have stopped reading, which would block
				// the copy.
				defer context.AfterFunc(ctx, func() { local.Close() })()
				defer local.Close()
				if waited {
					// After an outage, many programs have given up.
					if _, useful := local.state(); !useful {
						return
					}
				}
				if sem != nil {
					sem <- struct{}{}
					defer func() { <-sem }()
				}
				err := t.handleConn(local, sess, conv)
				if err != nil {
					log.Warnf("handle: %v", err)
				}
			}(sess, conv, waited)
		}

		if ctx.Err() == nil {
			log.Warnf("session %08x closed, reconnecting", conv)
		}
		sess.Close()
		conn.Close()
		tr.close()
		// If every session breaks at once, do not reconnect without a pause.
		pause(ctx, t.ReconnectMinDelay-time.Since(connected))
	}
}

// pause waits for the given time, but not longer than until ctx is done.
func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// reservedFiles returns how many more files must be left for the connection to
// the resolver when there are the given number of local connections. By default,
// each query has a socket of its own, so every UDP worker needs a file. If there
// are too few for that, the workers get as many as the local connections.
func (tr *transport) reservedFiles(locals int) int {
	const least = 16
	c, ok := tr.resolverConn.(*UDPPacketConn)
	if !ok {
		return least
	}
	return min(max(least, locals), c.numWorkers) - int(c.sockets.Load())
}

// accept is like ln.Accept, but it already returns an error about too many open
// files when fewer than tr.reservedFiles(locals) more files can be opened. Sockets
// that only wait for a late DNS answer, and those of idle workers, make room first.
func (tr *transport) accept(ln *net.TCPListener, locals int) (net.Conn, error) {
	conn, err := accept(ln, tr.reservedFiles(locals))
	if c, ok := tr.resolverConn.(*UDPPacketConn); ok && (errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)) {
		c.closeLate()
		conn, err = accept(ln, tr.reservedFiles(locals))
	}
	return conn, err
}

func accept(ln *net.TCPListener, reserved int) (net.Conn, error) {
	if err := checkFreeFiles(reserved); err != nil {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: ln.Addr(), Err: err}
	}
	return ln.Accept()
}

// checkFreeFiles returns an error if fewer than n more files can be opened.
func checkFreeFiles(n int) error {
	for ; n > 0; n -= 2 {
		r, w, err := os.Pipe()
		if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
			return errors.Unwrap(err)
		}
		if err == nil {
			defer r.Close()
			defer w.Close()
		}
	}
	return nil
}

// connect builds the transport stack and creates a session on it. It retries
// with exponential backoff until it succeeds or ctx is done, and sooner when a
// program is waiting at ln. If hint is set, the first failure also logs which
// settings to check, unless a DoH resolver has asked for a pause.
func (t *Tunnel) connect(ctx context.Context, tr *transport, mtu int, ln *localListener, hint bool) (*kcp.UDPSession, *smux.Session, error) {
	sessionDelay, maxDelay := t.ReconnectMinDelay, t.effectiveReconnectMaxDelay()
	for {
		// Rebuild the transport stack from the resolver upward.
		for delay := t.ReconnectMinDelay; ; delay = min(2*delay, maxDelay) {
			if ctx.Err() != nil {
				return nil, nil, context.Cause(ctx)
			}
			err := t.resetTransport(ctx, tr)
			if err == nil {
				break
			}
			if ctx.Err() == nil {
				log.Warnf("transport rebuild failed: %v; retrying in at most %v", err, delay)
			}
			ln.pause(ctx, delay)
		}

		// A transport may be dead without any error, so build a new one
		// after two failed attempts. One attempt is not enough for a slow
		// DoH resolver: the connection to it is opened during the first.
		for range 2 {
			conn, sess, err := t.createSession(ctx, tr, mtu)
			if err == nil {
				return conn, sess, nil
			}
			if ctx.Err() != nil {
				break
			}
			log.Warnf("session creation failed: %v; retrying in at most %v", err, sessionDelay)
			if hint && !errors.Is(err, errPaused) {
				log.Warnf("if this continues, %s, or try another resolver", t.TunnelServer.whatToCheck())
				hint = false
			}
			ln.pause(ctx, sessionDelay)
			sessionDelay = min(2*sessionDelay, maxDelay)
		}
	}
}

// createSession creates a KCP+Noise+smux session (used by ListenAndServe). It
// gives up when ctx is done.
func (t *Tunnel) createSession(ctx context.Context, tr *transport, mtu int) (*kcp.UDPSession, *smux.Session, error) {
	conn, live, err := t.openKCP(tr, mtu)
	if err != nil {
		return nil, nil, err
	}

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	rw, err := noiseHandshake(conn, tr.resolverConn, t.TunnelServer.decodedPubKey(), t.HandshakeTimeout)
	stop()
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	sess, err := t.openSmux(rw, live)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	log.Infof("session %08x ready", conn.GetConv())

	return conn, sess, nil
}

// handleConn forwards a single TCP connection through the tunnel session.
func (t *Tunnel) handleConn(local *localConn, sess *smux.Session, conv uint32) error {
	stream, err := openStreamWithTimeout(conv, t.OpenStreamTimeout, sess.OpenStream)
	if err != nil {
		return err
	}

	defer func() {
		log.Debugf("stream %08x:%d closed", conv, stream.ID())
		stream.Close()
	}()
	log.Debugf("stream %08x:%d ready", conv, stream.ID())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, local.r)
		if shouldLogCopyError(err) {
			log.Warnf("stream %08x:%d copy stream←local: %v", conv, stream.ID(), err)
		}
		local.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(local.TCPConn, stream)
		if shouldLogCopyError(err) {
			log.Warnf("stream %08x:%d copy local←stream: %v", conv, stream.ID(), err)
		}
		local.CloseWrite()
		local.CloseRead()
	}()
	wg.Wait()

	return nil
}

// DNSNameCapacity returns the number of raw bytes that can be encoded in a DNS
// query name, given the domain suffix and encoding constraints.
func DNSNameCapacity(domain dns.Name, maxQnameLen int, maxNumLabels int) int {
	const labelLen = 63

	if maxQnameLen <= 0 || maxQnameLen > 253 {
		maxQnameLen = 253
	}

	domainWireLen := 0
	for _, label := range domain {
		domainWireLen += 1 + len(label)
	}

	availableWireBytes := maxQnameLen - domainWireLen
	if availableWireBytes <= 0 {
		return 0
	}

	encodedCapacity := availableWireBytes * labelLen / (labelLen + 1)

	if maxNumLabels > 0 {
		maxEncoded := maxNumLabels * labelLen
		if encodedCapacity > maxEncoded {
			encodedCapacity = maxEncoded
		}
	}

	rawCapacity := encodedCapacity * 5 / 8
	return rawCapacity
}

// SampleUTLSDistribution parses a weighted distribution string (e.g.,
// "3*Chrome,2*Firefox") and randomly selects a ClientHelloID. For "none", that is
// &utls.HelloGolang, the TLS of Go.
//
// Deprecated: Use Resolver.Fingerprints, which takes the same text.
func SampleUTLSDistribution(spec string) (*utls.ClientHelloID, error) {
	weights, labels, err := parseWeightedList(spec)
	if err != nil {
		return nil, err
	}
	ids := make([]*utls.ClientHelloID, 0, len(labels))
	for _, label := range labels {
		id := UTLSLookup(label)
		if label == noFingerprint {
			id = &utls.HelloGolang
		}
		if id == nil {
			return nil, fmt.Errorf("unknown TLS fingerprint %q", label)
		}
		ids = append(ids, id)
	}
	if slices.Max(weights) == 0 {
		return nil, errors.New("all weights are zero")
	}
	return ids[sampleWeighted(weights)], nil
}

// UTLSClientHelloIDMap returns the list of supported uTLS fingerprint labels.
//
// Deprecated: Use FingerprintNames.
func UTLSClientHelloIDMap() []struct {
	Label string
	ID    *utls.ClientHelloID
} {
	return slices.Clone(utlsClientHelloIDMap)
}

// Outbound provides a high-level API that takes lists of resolvers and tunnel
// servers. For now, Start uses only the first of each.
type Outbound struct {
	Resolvers     []Resolver
	TunnelServers []TunnelServer
}

// NewOutbound creates an Outbound with the given resolvers and tunnel servers.
func NewOutbound(resolvers []Resolver, tunnelServers []TunnelServer) *Outbound {
	return &Outbound{
		Resolvers:     resolvers,
		TunnelServers: tunnelServers,
	}
}

// Start begins accepting connections on bind and forwarding them through the
// first resolver/server pair.
func (o *Outbound) Start(bind string) error {
	if len(o.Resolvers) == 0 || len(o.TunnelServers) == 0 {
		return errors.New("a resolver and a tunnel server are required")
	}
	resolver := o.Resolvers[0]
	tunnelServer := o.TunnelServers[0]

	tunnel, err := NewTunnel(resolver, tunnelServer)
	if err != nil {
		return fmt.Errorf("failed to create tunnel: %w", err)
	}

	return tunnel.ListenAndServe(bind)
}
