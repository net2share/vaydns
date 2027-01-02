// Package client is a DNS tunnel client. A Tunnel goes through a DNS resolver to a tunnel
// server, and from there to the program behind it, such as a proxy.
//
// Dial opens a connection to that program:
//
//	server, err := client.NewTunnelServer("t.example.com", "the 64 hex digits of the public key")
//	if err != nil {
//		return err
//	}
//	tunnel := &client.Tunnel{
//		Resolver:     client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
//		TunnelServer: server,
//	}
//	defer tunnel.Close()
//	conn, err := tunnel.Dial(ctx) // connects if necessary
//
// Serve does the same for every connection of a listener. Connect only connects, for example
// to find out whether the tunnel works, and the session stays open for the others. The guide
// is in docs/client-library.md.
package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

// Default timeouts for VayDNS mode.
const (
	DefaultIdleTimeout         = 10 * time.Second
	DefaultKeepAlive           = 2 * time.Second
	DefaultOpenStreamTimeout   = 30 * time.Second
	DefaultReconnectDelay      = 1 * time.Second // of ReconnectMinDelay
	DefaultReconnectMaxDelay   = 30 * time.Second
	DefaultUDPResponseTimeout  = 500 * time.Millisecond
	DefaultUDPWorkers          = 100
	DefaultUDPQueriesPerSocket = 5
	DefaultMaxStreams          = 0 // unlimited
	DefaultHandshakeTimeout    = 15 * time.Second

	// DefaultSessionCheckInterval is the default of Tunnel.SessionCheckInterval.
	//
	// Deprecated: It goes away in v0.5, with Tunnel.SessionCheckInterval.
	DefaultSessionCheckInterval = 500 * time.Millisecond
)

// Default timeouts for dnstt compatibility mode.
//
// Deprecated: Dnstt mode goes away in v0.5, see TunnelServer.DnsttCompat.
const (
	DnsttIdleTimeout = 2 * time.Minute
	DnsttKeepAlive   = 10 * time.Second
)

// ResolverType identifies the DNS transport to use.
type ResolverType string

const (
	ResolverTypeUDP ResolverType = "udp" // plain DNS over UDP
	ResolverTypeTCP ResolverType = "tcp" // plain DNS over TCP
	ResolverTypeDOT ResolverType = "dot" // DNS over TLS
	ResolverTypeDOH ResolverType = "doh" // DNS over HTTPS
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
	// Deprecated: Use Fingerprints. It goes away in v0.5.
	UTLSClientHelloID *utls.ClientHelloID

	// RoundTripper overrides the HTTP transport for DoH. If set, Fingerprints and
	// UTLSClientHelloID have no effect for DoH. The client cannot replace its connections
	// when they die without a reset, for example when a phone changes its network. Over
	// HTTP/2, http.Transport does that only if SendPingTimeout is set in its field HTTP2.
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
	// "udp", when another call was faster, or when the tunnel is closed, and also as
	// soon as DialContext has returned. Calls can overlap. DialContext cannot be
	// combined with DialerControl or, for DoH, with RoundTripper.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// Open, if set, opens a transport of the program that is used instead of ours. It
	// replaces the whole resolver, so all other fields except RPS must be empty: use
	// Resolver{Open: ...}, not NewResolver.
	//
	// The connection carries whole DNS messages: WriteTo sends a query to any resolver,
	// without waiting for the answer, and ReadFrom returns the next answer. The
	// addresses mean nothing. See PacketConn for how to use our transports in it.
	//
	// ctx ends when the tunnel has closed the connection, or when the tunnel is closed,
	// not when Open returns. Closing the connection must end a ReadFrom that waits. When
	// the tunnel reconnects, it calls Open again, and while the server is silent, again and
	// again. Reset does that as well, while the last connection stays open for a few more
	// seconds. With several resolvers, it is also called each time this one gets a rest
	// because it does not answer. Calls can overlap, for example if one takes long.
	//
	// An error of ReadFrom or WriteTo ends the session, except for a timeout or a
	// syscall.Errno such as ENETUNREACH: these can pass. With Resolvers, also with a single
	// entry, or with TunnelServer.Domains, the tunnel opens this one again and the session
	// goes on, as in an outage if all of them fail. It also goes on while the tunnel connects
	// to the resolver again after Reset or in a silence.
	Open func(ctx context.Context) (net.PacketConn, error)

	// RPS is how many queries per second this resolver gets at most; 0 or less means no limit of its own. The limit of
	// TunnelServer.RPS is for all together, and counts as well. With several resolvers, the others get what this
	// one may not get any more. A new number in SetResolvers does not open the resolver again, except for one with
	// Open. The limit of such a one begins anew with each session, SetResolvers and Reset, and each time that the tunnel
	// connects to it again because the server is silent. RPS has no effect on what PacketConn returns: set it where
	// Open is.
	RPS float64

	// UDP transport settings (only apply to ResolverTypeUDP).
	UDPWorkers      int           // concurrent UDP workers (0 or less = DefaultUDPWorkers)
	UDPSharedSocket bool          // use one socket for all queries, see UDPQueriesPerSocket
	UDPTimeout      time.Duration // per-query response timeout (0 or less = DefaultUDPResponseTimeout)
	UDPAcceptErrors bool          // accept the first response, also an error or an empty one (default: filter)

	// UDPQueriesPerSocket is how many queries a worker sends from one socket,
	// and so from one source port, before it opens a new one (0 =
	// DefaultUDPQueriesPerSocket). With a number up to 10, it also opens a new
	// one after 1.5 seconds. With -1 a worker keeps its socket until the socket
	// fails, and does not pause after a query without answer: only for a
	// resolver on the same computer. It has no effect with UDPSharedSocket.
	UDPQueriesPerSocket int
}

// NewResolver creates a Resolver with the given type and address. It checks only the type:
// use Tunnel.Check for the address.
func NewResolver(resolverType ResolverType, resolverAddr string) (Resolver, error) {
	switch resolverType {
	case ResolverTypeUDP, ResolverTypeTCP, ResolverTypeDOT, ResolverTypeDOH:
	default:
		return Resolver{}, fmt.Errorf("unsupported resolver type: %q (want udp, tcp, dot or doh)", resolverType)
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
		addr := r.ResolverAddr
		if r.ResolverType == ResolverTypeDOH { // the rest may identify the user
			begin := 0
			if i := strings.Index(addr, "://"); i >= 0 {
				begin = i + len("://")
			}
			if i := strings.IndexAny(addr[begin:], "/?#"); i >= 0 {
				addr = addr[:begin+i]
			}
		}
		return fmt.Errorf("invalid ResolverAddr %q: %w", addr, err)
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
	Addr dns.Name // the tunnel domain, not the address of the server

	// Domains, if set, are several domains of the same server, which are used together for one session. Then Addr must be
	// empty. The server has to be v0.4.0 or later, with all of them in its settings. Each resolver is judged for each domain
	// by itself, so one that a resolver blocks or limits is used less there, and still through the others. One that leads to
	// another server is left out; behind a DNS router, each tunnel is a server of its own.
	//
	// The longest one sets how much data all queries can have, so domains of about the same length are best. Everybody on the
	// way who can see the queries, and each resolver, can see that all of these domains belong together.
	Domains []dns.Name

	PubKey string // the 64 hex digits that vaydns-server -gen-key prints

	decodedNoisePubKey []byte // by NewTunnelServer, for programs that clear PubKey after it

	// MTU is the most data that KCP may put into a query, at least 25 (default: 0 or
	// less = as much as fits). InitiateKCPConn replaces it by the number that is in
	// use.
	//
	// Deprecated: Leave it 0. For shorter queries, use MaxQnameLen. MTU works as before in
	// v0.4, and goes away in v0.5.
	MTU int

	// DnsttCompat enables the original dnstt wire format (8-byte ClientID,
	// padding prefixes). When true, ClientIDSize is forced to 8.
	//
	// Deprecated: It goes away in v0.5. For a dnstt server, use a dnstt client.
	DnsttCompat bool

	// ClientIDSize is the ClientID size in bytes (default: 0 or less = 4, or 2 if the
	// server does not understand 4 or the longest domain is too long for it, see DefaultClientIDSize).
	// The sessions of Connect, Dial, Serve and ListenAndServe also prefer 2 if a query has room
	// for less than 6 bytes of data with 4, as with a MaxQnameLen of 61.
	// Ignored when DnsttCompat is true.
	//
	// Deprecated: It goes away in v0.5, which needs no setting for it. In v0.4, it works as
	// before.
	ClientIDSize int

	// MaxQnameLen is the maximum QNAME wire length (default: DefaultMaxQnameLen, or 253
	// with DnsttCompat). There is no difference between 253 and more. Many resolvers
	// drop queries with longer names than the default, and some need even shorter ones,
	// such as 80 or 61.
	//
	// v0.5 has MaxNameLength instead. That counts the characters of a name, which is one
	// less: 60 instead of 61. MaxQnameLen is not marked as deprecated, because v0.4 has
	// nothing else for it: keep it until you move to v0.5.
	MaxQnameLen int

	// MaxNumLabels is the maximum number of data labels (default: 0 or less =
	// unlimited).
	MaxNumLabels int

	// RPS limits outgoing DNS queries per second, for all resolvers and domains of the tunnel together
	// (default: 0 or less = unlimited). The queries go out evenly. A fraction is left out, and the
	// most is 100,000.
	RPS float64

	// RecordType selects the DNS record type for downstream data.
	// Supported values: "txt" (default), "null", "cname", "a", "aaaa", "mx", "ns",
	// "srv", "caa", "private", "https", "ptr", or the number of a type for private use
	// from "65280" to "65534"; "private" is 65399. With DnsttCompat, it is always "txt".
	RecordType string
}

// NewTunnelServer creates a TunnelServer from the tunnel domain and the public key of the
// server, 64 hex digits. Its errors begin with "invalid domain" or "pubkey format error".
//
// Leave PubKey set. In v0.4, the tunnel also works if the program clears it afterwards, but not
// in v0.5.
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

// wireConfig returns the WireConfig for names below domain. Without ClientIDSize, that is the
// default, or oldClientIDSize if the domain is too long for the default.
func (ts *TunnelServer) wireConfig(domain dns.Name) turbotunnel.WireConfig {
	if ts.DnsttCompat {
		return turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}
	}
	wireConfig := turbotunnel.WireConfig{ClientIDSize: positiveOr(ts.ClientIDSize, DefaultClientIDSize)}
	if ts.ClientIDSize <= 0 && ts.nameMTU(domain, wireConfig) < minMTU {
		wireConfig.ClientIDSize = oldClientIDSize
	}
	return wireConfig
}

// findsIDSize returns whether the client finds the size of the ClientID by itself. Then
// wireConfig has the size that it tries first.
func (ts *TunnelServer) findsIDSize(domain dns.Name) bool {
	return !ts.DnsttCompat && ts.ClientIDSize <= 0 && ts.wireConfig(domain).ClientIDSize == DefaultClientIDSize
}

// nameMTU returns how many bytes of a packet fit into a name below domain.
func (ts *TunnelServer) nameMTU(domain dns.Name, wireConfig turbotunnel.WireConfig) int {
	return DNSNameCapacity(domain, ts.effectiveMaxQnameLen(), ts.MaxNumLabels) - wireConfig.DataOverhead()
}

// shortQnameLen is a MaxQnameLen for resolvers that drop names of more than 60 characters.
const shortQnameLen = 61

// whatToCheck returns what may be wrong if the client has never reached the server.
func (ts *TunnelServer) whatToCheck() string {
	const same = "check that the server is running and has the same domain, public key"
	if ts.DnsttCompat {
		return same + " and dnstt compatibility"
	}
	domain := ts.longest()
	size, about := ts.wireConfig(domain).ClientIDSize, ""
	switch {
	case ts.findsIDSize(domain):
		about = fmt.Sprintf("or %d, as before v0.3.0; the client tries both", oldClientIDSize)
	case ts.ClientIDSize <= 0:
		about = fmt.Sprintf("the domain is too long for %d", DefaultClientIDSize)
	default:
		about = fmt.Sprintf("the default is %d, and %d before v0.3.0", DefaultClientIDSize, oldClientIDSize)
	}
	return fmt.Sprintf(same+", record type and client ID size %d (%s), and no dnstt compatibility", size, about) + ts.aboutLongNames()
}

// aboutLongNames returns what to try if the resolver drops long names, for the end of
// whatToCheck. It is empty if the names are already short.
func (ts *TunnelServer) aboutLongNames() string {
	if ts.effectiveMaxQnameLen() <= shortQnameLen {
		return ""
	}
	const some = "; some resolvers drop long names: try "
	short, domain := *ts, ts.longest()
	short.MaxQnameLen = shortQnameLen
	switch {
	case short.nameMTU(domain, short.wireConfig(domain)) >= minMTU:
		return fmt.Sprintf(some+"a maximum QNAME length of %d", shortQnameLen)
	case short.nameMTU(domain, turbotunnel.WireConfig{ClientIDSize: oldClientIDSize}) >= minMTU:
		return fmt.Sprintf(some+"a maximum QNAME length of %d with client ID size %d, if the server accepts it", shortQnameLen, oldClientIDSize)
	}
	return some + "a tunnel with a shorter domain"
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

// Tunnel is a tunnel to a server. Set the fields, then call Dial for streams, Serve or
// ListenAndServe for a local port, or Connect. All of them connect by themselves, and share
// one session. When a tunnel is not needed any more, call Close.
//
// The first of these calls checks the settings and makes a copy of them. One that can never
// work is an error with the name of the field; see also Check. After that call has begun, the
// fields can be changed, but not by two goroutines at once, and it has no effect: the copy is
// used until Close or, if neither Connect nor Dial was called, until the last Serve has
// returned.
//
// The Initiate* steps are the old way to connect. They have a session of their own, which
// does not come back when it is lost.
type Tunnel struct {
	Resolver     Resolver
	TunnelServer TunnelServer

	// Resolvers, if set, are used together for one session. Then Resolver must be empty. The tunnel
	// connects if any one of them works, and when one fails, the streams stay open. Those that answer
	// fast and lose little get the queries. TunnelServer.RPS is the limit for all together, and
	// Resolver.RPS that of each one. SetResolvers changes the list during the session.
	//
	// Two are the same if ResolverType and ResolverAddr are equal; the second one is ignored. The same
	// resolver over UDP and DoH, for example, counts as two. With UDP or TCP in the list, everybody on
	// the way can see the tunnel domain, also if the others are encrypted.
	Resolvers []Resolver

	// OnState, if set, is called when a session begins, with StateConnected and nil, and
	// with StateDisconnected and the reason when it has ended and after each attempt to
	// connect that has failed. For an attempt, the reason is the *ConnectError that Connect
	// or Dial return. A tunnel that connects again is disconnected in between. The Initiate*
	// steps do not call it.
	//
	// StateDisconnected means that there is no session, and that all streams of the last one are gone,
	// unless err has a *SilentError. Then the server has not answered anything for twice IdleTimeout,
	// but the session still waits, and open streams may go on. There is another such error after each
	// further HandshakeTimeout. The next state without it says how that has ended: StateConnected if the
	// same session goes on, or StateDisconnected with the reason if it is lost. Meanwhile, the tunnel
	// connects to the resolver again and again, which calls Resolver.Open and DialContext.
	//
	// err is nil only with StateConnected. Later versions may have more states, so a program
	// that counts failures should look at err.
	//
	// The calls come one after another, in the right order and from a goroutine of their
	// own. So the function may take long, although it then learns of later states later,
	// and it may use the tunnel. A panic in it is logged. Only when more than 100 calls
	// wait, failures that follow one another become one.
	//
	// When the session ends because the last Serve returns, the reason is that of Serve.
	// Close itself is not reported, and no call begins after it, except for one that was
	// just about to. So one call can still be running when Close returns.
	OnState func(state State, err error)

	// OnResolverState, if set, is called when one of Resolvers gets another state, also while the tunnel
	// connects, but not if only another field of its status changes. When the tunnel uses a resolver for the first
	// time, the state is ResolverConnecting, and also after Reset or with another domain. A new session with the
	// same domain goes on with the last states.
	//
	// One that works must look different for 5 seconds before that is a new state, or for a minute after three
	// changes in 10 minutes. All other changes count at once, such as the first answer or the end of a rest.
	//
	// The calls are like those of OnState, and in one order with them: there is never more than one at a time.
	// So the function may use the tunnel, for example SetResolvers. A change that is waiting for the function
	// still comes after SetResolvers has taken the resolver out. If more than 100 calls wait, older ones about the
	// same resolver and domain are left out. After Close, at most one call can come that was just about to begin.
	//
	// Resolvers with Open have no type and no address. If there are several, only the order in ResolverStatus tells
	// them apart. The Initiate* steps do not call this function.
	OnResolverState func(status ResolverStatus)

	// Logger is for the messages of Connect, Dial and Serve; nil means slog.Default(). To
	// turn them off, use slog.New(slog.DiscardHandler). Each has the attribute "tunnel" with
	// the tunnel domain, or the first of Domains. The levels are: Info when a session begins, Warn when the tunnel
	// does not work at the moment or a setting is bad, and Debug for single connections and
	// for errors that Connect or Dial return. No message contains a key, a password, or more
	// than the host of the URL of a DoH resolver, but addresses of resolvers can be in them.
	//
	// ListenAndServe uses it as well if it is set, and otherwise the standard logger of
	// logrus, but slog.Default() from v0.5 on. The Initiate* steps and the functions of this
	// package always use that of logrus.
	Logger *slog.Logger

	// Session configuration. Zero values use defaults. The Initiate* steps do not use
	// MaxStreams, ReconnectMinDelay, ReconnectMaxDelay and SessionCheckInterval.
	//
	// A session ends after 1.5 times IdleTimeout without data from the server. If the server does
	// not answer anything at all, the network or the resolver has probably failed, and open streams
	// may go on later. So the session waits for 12 times IdleTimeout, at most 2 minutes, but at
	// least twice IdleTimeout. OnState learns of the silence after twice IdleTimeout. The Initiate*
	// steps always wait for twice IdleTimeout.
	IdleTimeout       time.Duration // default: 10s (2m with DnsttCompat)
	KeepAlive         time.Duration // default: 2s (10s with DnsttCompat); at most IdleTimeout
	OpenStreamTimeout time.Duration // default and at most: 30s
	MaxStreams        int           // default: 0 or less (unlimited)
	ReconnectMinDelay time.Duration // default: 1s; the pause after a failure doubles from here
	ReconnectMaxDelay time.Duration // default: 30s, at least ReconnectMinDelay
	HandshakeTimeout  time.Duration // default: 15s

	// SessionCheckInterval is the pause of Serve after a temporary error of the listener
	// (default: 500ms).
	//
	// Deprecated: Leave it 0. It works as before in v0.4, and goes away in v0.5, where the pause
	// is fixed.
	SessionCheckInterval time.Duration

	// PacketQueueSize is how many packets a queue of the tunnel can hold (default:
	// turbotunnel.QueueSize, 512). Half of it is also the default of KCPWindowSize.
	//
	// Deprecated: Leave it 0, the default is best. It works as before in v0.4, and goes away in
	// v0.5, where the size is fixed.
	PacketQueueSize int

	// QueueOverflowMode is what happens to a packet when a queue is full (default: drop, so
	// KCP sends it again later).
	//
	// Deprecated: Leave it empty, the default is best. It works as before in v0.4, and goes away
	// in v0.5.
	QueueOverflowMode turbotunnel.QueueOverflowMode

	// KCPWindowSize is how many packets of KCP can be under way in each direction (default:
	// PacketQueueSize/2).
	//
	// Deprecated: Leave it 0, the default is best. It works as before in v0.4, and goes away in v0.5.
	KCPWindowSize int

	// MaxSessionBuffer and MaxStreamBuffer limit how many bytes wait in memory for programs that
	// do not read them, such as a paused download: of all streams of a session together, and of
	// each. A stream that is full waits. When the session is full, all of its streams wait,
	// also new ones, until one of them is read or closed.
	//
	// MaxSessionBuffer must be at least twice MaxStreamBuffer. The memory of the process grows by
	// about twice as much as waits, because the garbage collector of Go does not run all the time.
	// The streams of a lost session keep their data until they are read or closed, in addition to
	// those of the next session.
	MaxSessionBuffer int // default: 16 MB
	MaxStreamBuffer  int // default: 1 MB, but at most 1/16 of MaxSessionBuffer; at least 256 KB

	log      logger     // nil means that of logrus
	original *Tunnel    // of a copy, see copySettings
	states   stateQueue // of all links

	lastAttempt atomic.Pointer[time.Time] // see link

	mu           sync.Mutex // guards the fields below
	link         *link      // the session of Connect, Dial, Serve and ListenAndServe, or nil
	closed       bool       // whether Close was called
	transport               // this and the next three are made by the Initiate methods
	kcpConn      *kcp.UDPSession
	live         *liveness // of kcpConn
	noiseChannel io.ReadWriteCloser
	smuxSession  *smux.Session
	dohLimits    map[string]*dohLimit    // by the URL of the resolver
	tcpLimits    map[[2]string]*tcpLimit // by the ResolverType and ResolverAddr
	ctx          context.Context         // until Close, see untilClosed
	cancel       context.CancelCauseFunc

	queryRate       queryRate                      // of all sessions
	idMemory        idMemory                       // about the tunnel server
	lastStuck       atomic.Pointer[time.Time]      // see stuck
	warned          []string                       // the warnings about settings that have been logged
	setMTU, usedMTU int                            // TunnelServer.MTU before and after InitiateKCPConn has replaced it
	fingerprints    map[[2]string]*fingerprintList // by the ResolverAddr and Fingerprints of the resolver
	memory          resolverMemory                 // about each of Resolvers
}

// transport is the connection to the resolver, with the DNS encoding on top.
type transport struct {
	remoteAddr    net.Addr
	forgedStats   *ForgedStats
	isAnswer      *answerFilter // for resolverConn, set by openDNS
	resolverConn  net.PacketConn
	dnsPacketConn *DNSPacketConn
	cancel        context.CancelFunc // ends the context of resolverConn, or nil
	atOnce        bool               // whether not to wait until one of Resolvers is open
	from          dns.Name           // the domain of the queries for a manyConn, see there
}

// errClosed is the error of calls that Close has ended.
var errClosed = fmt.Errorf("tunnel closed: %w", net.ErrClosed)

// errReplaced is the error of a handshake when another goroutine has called one of the
// steps before it again. It is not net.ErrClosed, because the tunnel is still in use.
var errReplaced = errors.New("the connection was replaced by a newer one")

// NewTunnel returns &Tunnel{Resolver: resolver, TunnelServer: tunnelServer}, and no error.
// Settings that can never work are an error of the call that connects, because they can
// still be changed until then.
//
// Deprecated: Use &Tunnel{Resolver: resolver, TunnelServer: tunnelServer}. It goes away in v0.5.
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

// quietBeforeOutage returns for how long the server may be quiet before that counts as an outage. Usually, it answers something every
// KeepAlive. With a short IdleTimeout, this has to be shorter than usual, or the session would end before anybody knows of the outage.
func (t *Tunnel) quietBeforeOutage() time.Duration {
	keepAlive := min(t.effectiveKeepAlive(), 365*24*time.Hour)
	return min(keepAlive+outageAfter, max(2*keepAlive, t.maxSilence()/2))
}

// silentTime returns after how long without any answer of the server a program learns that the tunnel does not work, and the
// client connects to the resolver again. See resetting.checkSilence.
func (t *Tunnel) silentTime() time.Duration { return t.maxSilence() / 3 * 4 }

// patience returns for how long a session goes on while the server does not answer anything, because the network or the
// resolver has failed. The server keeps a session with open streams for as long. A short IdleTimeout makes
// this shorter, too.
func (t *Tunnel) patience() time.Duration {
	silent := t.silentTime()
	return max(silent, min(6*silent, maxPatience))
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
	return min(t.wantedKCPWindowSize(), kcpcheck.MaxWindow)
}

func (t *Tunnel) wantedKCPWindowSize() int {
	if t.KCPWindowSize > 0 {
		return t.KCPWindowSize
	}
	ws := t.effectivePacketQueueSize() / 2
	if ws < 1 {
		ws = 1
	}
	return ws
}

const (
	// Data for a program that has stopped reading, such as a paused download, stays in the
	// buffer of the session, up to the limit for each stream. When the buffer is full, all
	// streams are blocked, so there must be room for more than a few of them. The memory is
	// only used while they wait.
	defaultSessionBuffer = 16 << 20
	defaultStreamBuffer  = 1 << 20

	// minStreamBuffer is what smux sends in a stream before it hears of the limit of the other
	// side, so a smaller one would not hold.
	minStreamBuffer = 256 << 10
)

// effectiveBuffers returns MaxSessionBuffer and MaxStreamBuffer, or their defaults. With a small
// session, as many streams as usual can be paused.
func (t *Tunnel) effectiveBuffers() (session, stream int) {
	session = cmp.Or(t.MaxSessionBuffer, defaultSessionBuffer)
	stream = cmp.Or(t.MaxStreamBuffer, max(min(session/16, defaultStreamBuffer), minStreamBuffer))
	return session, stream
}

// InitiateResolverConnection creates the underlying transport connection
// based on the Resolver configuration. When it is called again, it closes the
// old connection and all layers above it, unless it fails.
//
// Deprecated: Use Connect, which does all steps, or Dial or Serve, which connect by
// themselves. It goes away in v0.5.
func (t *Tunnel) InitiateResolverConnection() error {
	ctx := t.untilClosed()
	if err := t.begin(); err != nil {
		return err
	}
	var tr transport
	tr.from = t.TunnelServer.Addr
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
	r, stats, isAnswer := t.Resolver, tr.forgedStats, tr.isAnswer
	if stats == nil {
		stats, isAnswer = &ForgedStats{log: t.logger(), path: new(pathStats)}, new(answerFilter)
	}
	o := connectOptions{
		queueSize:    t.effectivePacketQueueSize(),
		window:       t.effectiveKCPWindowSize(),
		overflowMode: t.effectiveQueueOverflowMode(),
		forgedStats:  stats,
		isAnswer:     isAnswer,
		dohLimit:     t.dohLimit,
		tcpLimit:     t.tcpLimit,
		fingerprints: t.fingerprintList,
	}
	if memory := t.ownMemory(); memory.isSet() {
		conn, err := openMany(ctx, memory, tr.from, o, tr.atOnce)
		if err != nil {
			return err
		}
		tr.resolverConn, tr.remoteAddr, tr.forgedStats, tr.isAnswer = conn, turbotunnel.DummyAddr{}, stats, isAnswer
		return nil
	}
	conn, addr, err := r.connect(ctx, o)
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
	if t.original != nil {
		return t.original.dohLimit(urlString)
	}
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

// tcpLimit returns what the tunnel remembers about the TCP or DoT resolver r.
func (t *Tunnel) tcpLimit(r Resolver) *tcpLimit {
	if t.original != nil {
		return t.original.tcpLimit(r)
	}
	key := [2]string{string(r.ResolverType), r.ResolverAddr}
	t.mu.Lock()
	defer t.mu.Unlock()
	limit := t.tcpLimits[key]
	if limit == nil {
		limit = r.newTCPLimit()
		if t.tcpLimits == nil {
			t.tcpLimits = make(map[[2]string]*tcpLimit)
		}
		t.tcpLimits[key] = limit
	}
	limit.setNoRepeats(t.TunnelServer.RPS > 0 || r.RPS > 0)
	return limit
}

// forgetLimits is for Reset: in another network, nothing has to be true that the tunnel has
// learned about its resolvers, except for a pause of a DoH resolver. A connection that is still
// open goes on with what was true for it, and what it learns from now on does not count.
func (t *Tunnel) forgetLimits() {
	if t.original != nil {
		t.original.forgetLimits()
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, limit := range t.tcpLimits {
		t.tcpLimits[key] = limit.forget()
	}
	for url, limit := range t.dohLimits {
		t.dohLimits[url] = limit.forget()
	}
	t.memory.forget()
}

// connect opens the connection to the resolver, and returns it with the address for its
// WriteTo. ctx is only for connecting. The caller has called checkConnection.
func (r Resolver) connect(ctx context.Context, o connectOptions) (net.PacketConn, net.Addr, error) {
	if r.Open != nil {
		o.opened, o.rps = new(openedResolvers), r.RPS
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
				redialing := newRedialingConn(ctx, conn, open)
				redialing.stats = o.forgedStats
				conn = redialing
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
		newPlain := func() http.RoundTripper { return newLoggingDoHTransport(nil, o.forgedStats.logger()) }
		if r.DialContext != nil || r.DialerControl != nil {
			newPlain = func() http.RoundTripper {
				tr := newLoggingDoHTransport(dial, o.forgedStats.logger())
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
			o.forgedStats.logger().Warnf("%v (%v left)", errPaused, left.Round(time.Second))
		}
		conn := newHTTPPacketConn(rts, limit, numDoHConns, requestsPerConn, o.queueSize, o.overflowMode)
		conn.newTransport = newTransport
		conn.stats = o.forgedStats
		conn.cancelDials = cancel
		return conn, turbotunnel.DummyAddr{}, nil

	case ResolverTypeTCP:
		conn, err := newTLSPacketConn(ctx, r.ResolverAddr, r.dialer(), r.dialer(), o.limitFor(r), o.queueSize, o.overflowMode, o.forgedStats)
		if err != nil {
			if refusesTCP(err) {
				err = fmt.Errorf("%w (does the resolver offer DNS over TCP?)", err)
			}
			return nil, nil, err
		}
		return conn, turbotunnel.DummyAddr{}, nil

	case ResolverTypeDOT:
		dial := r.dialer()
		var dialTLSContext dialFunc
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
		first, more := sameHello(dialTLSContext, dial)
		conn, err := newTLSPacketConn(ctx, r.ResolverAddr, first, more, o.limitFor(r), o.queueSize, o.overflowMode, o.forgedStats)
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
//
// Deprecated: Use Connect. It goes away in v0.5.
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
	t.openDNS(&tr, domain, nil)
	closeOld = t.replace(tr)
	return nil
}

// rateLimiter returns the limit for all queries. That for each of Resolvers is in manyConn. The original has it for all
// sessions, so that it also holds when one follows another.
func (t *Tunnel) rateLimiter() *RateLimiter {
	rps := t.TunnelServer.RPS
	if !t.ownMemory().isSet() { // else Resolver is from before SetResolvers
		rps = lowerLimit(rps, t.Resolver.RPS)
	}
	return cmp.Or(t.original, t).queryRate.limiter(rps)
}

// openDNS puts the DNS encoding on top of tr, with this domain. The answers can also be about others, if they are not nil.
func (t *Tunnel) openDNS(tr *transport, domain dns.Name, others *atomic.Pointer[[]dns.Name]) {
	maxQnameLen := t.TunnelServer.effectiveMaxQnameLen()
	rrType, _ := t.TunnelServer.rrType() // see check
	isAnswer := func(resp *dns.Message) bool { return isAnswer(resp, domainOf(resp, domain, others), rrType) }
	tr.isAnswer.Store(&isAnswer)
	var search *idSearch
	if t.TunnelServer.findsIDSize(domain) {
		// The original remembers it for later sessions.
		search = newIDSearch(&cmp.Or(t.original, t).idMemory, tr.forgedStats.logger())
		if others != nil {
			memory := t.ownMemory()
			search.domain = func(resp *dns.Message) dns.Name {
				if len(memory.current()) < 2 { // SetDomains can change it
					return nil
				}
				return domainOf(resp, domain, others)
			}
		}
	}
	tr.dnsPacketConn = newDNSPacketConn(tr.resolverConn, tr.remoteAddr, domain, others, t.rateLimiter(), maxQnameLen, t.TunnelServer.MaxNumLabels, t.TunnelServer.wireConfig(domain), tr.forgedStats, rrType, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode(), search)
	if path := tr.forgedStats.pathStats(); path != nil && others != nil {
		news := tr.dnsPacketConn.news
		path.news.Store(&news)
	}
}

// InitiateKCPConn opens a KCP connection over the DNS packet connection.
// mtu is an upper limit like TunnelServer.MTU, or 0 for none. When it is called again,
// it closes the old connection and all layers above it, unless it fails.
//
// Deprecated: Use Connect, and TunnelServer.MaxQnameLen for shorter queries. It goes away in v0.5.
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
	live.line = line.New(mtu - kcp.IKCP_OVERHEAD)
	live.acks.mtu = mtu
	live.log, live.quiet = t.logger(), t.quietBeforeOutage()
	live.datagrams.Store(overUDP(tr.resolverConn))
	live.stuck.queries, live.stuck.last = &tr.dnsPacketConn.queries, &cmp.Or(t.original, t).lastStuck
	conn, err := kcp.NewConn2(tr.remoteAddr, nil, 0, 0, livePacketConn{tr.dnsPacketConn, live})
	if err != nil {
		return nil, nil, fmt.Errorf("opening KCP conn: %w", err)
	}
	// KCP reads already, so conv is last: before it is known, nothing counts as data.
	live.setInterval = func(ms int) { conn.SetNoDelay(0, ms, 0, 1) }
	live.setInterval(kcpInterval)
	live.timeout = func() time.Duration { return time.Duration(conn.GetRTO()) * time.Millisecond }
	live.conv.Store(conn.GetConv())
	// Otherwise, KCP would fill up the packets that Write leaves shorter.
	conn.SetStreamMode(false)
	conn.SetWindowSize(t.effectiveKCPWindowSize(), t.effectiveKCPWindowSize())
	if rc := conn.SetMtu(mtu); !rc {
		conn.Close()
		return nil, nil, fmt.Errorf("failed to set KCP MTU to %d", mtu)
	}
	if search := tr.dnsPacketConn.search; search != nil { // last, because an error must not disturb the old session
		search.start(conn.GetConv())
	}
	// The old session may have ended while it held back everything. Without this, the packets of the new one would wait for the same answer.
	if old := tr.dnsPacketConn.live.Swap(live); old != nil {
		old.release()
	}
	return conn, live, nil
}

// InitiateNoiseChannel performs the Noise protocol handshake with a timeout.
// The timeout is controlled by HandshakeTimeout (default 15s). A KCP connection
// can have only one Noise channel.
//
// Deprecated: Use Connect. It goes away in v0.5.
func (t *Tunnel) InitiateNoiseChannel() error {
	ctx := t.untilClosed()
	t.mu.Lock()
	t.applyDefaults()
	err := t.checkNoise()
	conn, resolverConn, used := t.kcpConn, t.resolverConn, t.noiseChannel != nil
	maxData := 0
	if conn != nil {
		maxData = t.maxData(t.dnsPacketConn.domain, t.usedMTU)
	}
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
	rw, err := noiseHandshake(kcpConn{conn, maxData, line.New(0)}, resolverConn, t.TunnelServer.decodedPubKey(), t.HandshakeTimeout)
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

// smuxConfig returns the configuration for a new smux session.
func (t *Tunnel) smuxConfig() *smux.Config {
	config := smux.DefaultConfig()
	config.Version = 2
	config.KeepAliveInterval = t.effectiveKeepAlive()
	config.KeepAliveTimeout = math.MaxInt64 // liveness.watch ends it instead
	config.MaxReceiveBuffer, config.MaxStreamBuffer = t.effectiveBuffers()
	// Other streams have to wait until a frame is sent, which takes about 85 queries for 2 KB. With the
	// default of 32 KB, an upload would make every small request wait for seconds. Most requests fit into
	// one frame: each has about 30 bytes of headers, and the last packet of each is not full.
	config.MaxFrameSize = 2048 - 8
	return config
}

// InitiateSmuxSession establishes a multiplexed session over the Noise channel,
// which can have only one.
//
// Deprecated: Use Connect. It goes away in v0.5.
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
		return nil, fmt.Errorf("opening smux session: %w", err)
	}
	live.begin(sess, t.effectiveKeepAlive())
	go live.watch(sess, t.maxSilence())
	return sess, nil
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

// OpenStream opens a stream in the session of the Initiate* steps.
//
// Deprecated: Use Dial, which also connects. It goes away in v0.5.
func (t *Tunnel) OpenStream() (net.Conn, error) {
	stream, conv, err := t.openStream()
	if err != nil {
		return nil, err
	}
	return newStreamConn(stream, conv, t.TunnelServer.domains()[0]), nil
}

func (t *Tunnel) openStream() (stream *smux.Stream, conv uint32, err error) {
	t.mu.Lock()
	sess, conn, timeout := t.smuxSession, t.kcpConn, t.OpenStreamTimeout
	t.mu.Unlock()
	if sess == nil {
		return nil, 0, fmt.Errorf("smux session is not initialized")
	}
	if conn != nil {
		conv = conn.GetConv()
	}
	stream, err = openStream(context.Background(), conv, positiveOr(timeout, DefaultOpenStreamTimeout), sess.OpenStream)
	if err != nil {
		return nil, 0, err
	}
	log.Debugf("%s ready", streamName(conv, stream))
	return stream, conv, nil
}

// Handle forwards data between a local TCP connection and a tunnel stream.
// It does not close lconn.
//
// Deprecated: Use Serve, or Dial and io.Copy. It goes away in v0.5.
func (t *Tunnel) Handle(lconn *net.TCPConn) error {
	stream, _, err := t.openStream()
	if err != nil {
		return err
	}
	defer stream.Close()
	forward(context.Background(), lconn, nil, lconn, stream, log.Debugf)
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
	if tr.cancel != nil {
		tr.cancel()
		tr.cancel = nil
	}
	tr.forgedStats = nil
}

// resetTransport tears down tr and creates fresh layers. Used during reconnect to
// ensure a clean transport stack.
func (t *Tunnel) resetTransport(ctx context.Context, tr *transport) error {
	tr.close()
	memory := t.ownMemory()
	tr.from = longestOf(memory.current())
	if err := t.openResolver(ctx, tr); err != nil {
		return err
	}
	if ctx.Err() != nil { // Open may have returned late; do not send anything any more
		tr.close()
		return context.Cause(ctx)
	}
	t.openDNS(tr, tr.from, &memory.accepted)
	return nil
}

// DNSNameCapacity returns the number of raw bytes that can be encoded in a DNS
// query name, given the domain suffix and encoding constraints.
//
// Deprecated: Only the old message format needs it. It goes away in v0.5.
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
// Deprecated: Use Resolver.Fingerprints, which takes the same text. It goes away in v0.5.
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
// Deprecated: Use FingerprintNames. It goes away in v0.5.
func UTLSClientHelloIDMap() []struct {
	Label string
	ID    *utls.ClientHelloID
} {
	return slices.Clone(utlsClientHelloIDMap)
}

// Outbound takes lists of resolvers and tunnel servers, but Start uses only the first of each,
// and cannot be stopped.
//
// Deprecated: Use a Tunnel, and its method Serve or ListenAndServe. It goes away in v0.5.
type Outbound struct {
	Resolvers     []Resolver
	TunnelServers []TunnelServer
}

// NewOutbound creates an Outbound with the given resolvers and tunnel servers.
//
// Deprecated: Use a Tunnel. It goes away in v0.5.
func NewOutbound(resolvers []Resolver, tunnelServers []TunnelServer) *Outbound {
	return &Outbound{
		Resolvers:     resolvers,
		TunnelServers: tunnelServers,
	}
}

// Start begins accepting connections on bind and forwarding them through the
// first resolver/server pair.
//
// Deprecated: Use Tunnel.ListenAndServe or Tunnel.Serve. It goes away in v0.5.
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
