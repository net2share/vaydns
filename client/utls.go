package client

// Support code for TLS camouflage using uTLS.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// utlsClientHelloIDMap is a correspondence between human-readable labels and
// supported utls.ClientHelloIDs.
var utlsClientHelloIDMap = []struct {
	Label string
	ID    *utls.ClientHelloID
}{
	{"random", &utls.HelloRandomizedALPN},
	{"Firefox", &utls.HelloFirefox_Auto},
	{"Firefox_55", &utls.HelloFirefox_55},
	{"Firefox_56", &utls.HelloFirefox_56},
	{"Firefox_63", &utls.HelloFirefox_63},
	{"Firefox_65", &utls.HelloFirefox_65},
	{"Firefox_99", &utls.HelloFirefox_99},
	{"Firefox_102", &utls.HelloFirefox_102},
	{"Firefox_105", &utls.HelloFirefox_105},
	{"Firefox_120", &utls.HelloFirefox_120},
	{"Chrome", &utls.HelloChrome_Auto},
	{"Chrome_58", &utls.HelloChrome_58},
	{"Chrome_62", &utls.HelloChrome_62},
	{"Chrome_70", &utls.HelloChrome_70},
	{"Chrome_72", &utls.HelloChrome_72},
	{"Chrome_83", &utls.HelloChrome_83},
	{"Chrome_87", &utls.HelloChrome_87},
	{"Chrome_96", &utls.HelloChrome_96},
	{"Chrome_100", &utls.HelloChrome_100},
	{"Chrome_102", &utls.HelloChrome_102},
	{"Chrome_120", &utls.HelloChrome_120},
	{"Chrome_131", &utls.HelloChrome_131},
	{"Chrome_133", &utls.HelloChrome_133},
	{"iOS", &utls.HelloIOS_Auto},
	{"iOS_11_1", &utls.HelloIOS_11_1},
	{"iOS_12_1", &utls.HelloIOS_12_1},
	{"iOS_13", &utls.HelloIOS_13},
	{"iOS_14", &utls.HelloIOS_14},
	{"Safari", &utls.HelloSafari_Auto},
	{"Safari_16", &utls.HelloSafari_16_0},
}

// UTLSLookup returns a *utls.ClientHelloID by case-insensitive label match,
// or nil if there is no match, also for "none".
//
// Deprecated: Use Resolver.Fingerprints, which takes the label. It goes away in v0.5.
func UTLSLookup(label string) *utls.ClientHelloID {
	for _, entry := range utlsClientHelloIDMap {
		if strings.EqualFold(label, entry.Label) {
			return entry.ID
		}
	}
	return nil
}

// UTLSDialContext connects to the given network address and initiates a TLS
// handshake with the provided ClientHelloID, and returns the resulting TLS
// connection. The TCP connection may take at most 30 seconds and the handshake 10,
// or less if ctx ends earlier. It offers HTTP like a browser, which some DoT resolvers
// refuse: for those, use a Resolver with ResolverTypeDOT.
//
// Deprecated: Use Resolver.Fingerprints, or a function of the uTLS package. It goes away in
// v0.5.
func UTLSDialContext(ctx context.Context, network, addr string, config *utls.Config, id *utls.ClientHelloID) (*utls.UConn, error) {
	return dialUTLS(ctx, directDial, network, addr, config, id, false)
}

// dialUTLS is like UTLSDialContext, but dial makes the TCP connection. With forDoT, the
// hello does not offer HTTP, see removeALPN.
func dialUTLS(ctx context.Context, dial dialFunc, network, addr string, config *utls.Config, id *utls.ClientHelloID, forDoT bool) (*utls.UConn, error) {
	// Set the SNI from addr, if not already set.
	if config == nil {
		config = &utls.Config{}
	}
	// uTLS writes to the config during the handshake.
	config = config.Clone()
	if config.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		config.ServerName = host
	}
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	uconn := utls.UClient(conn, config, *id)
	err = fixRandomHello(uconn)
	if err == nil && forDoT {
		err = removeALPN(uconn)
	}
	if err != nil {
		uconn.Close()
		return nil, err
	}
	// We must call Handshake before returning, or else the UConn may not
	// actually use the selected ClientHelloID. It depends on whether a Read
	// or a Write happens first. If a Read happens first, the connection
	// will use the normal crypto/tls fingerprint. If a Write happens first,
	// it will use the selected fingerprint as expected.
	// https://github.com/refraction-networking/utls/issues/75
	err = handshakeTLS(ctx, addr, uconn.HandshakeContext)
	if err != nil {
		uconn.Close()
		return nil, err
	}
	return uconn, nil
}

// sameHello returns dialTLS, and a function like it for connections that are to look like
// the last one from dialTLS, as those of one program do: with the same fingerprint, also
// if that is a randomized one. It tries no other fingerprint, because its connections may
// fail for another reason, when the resolver does not allow several.
func sameHello(dialTLSContext, dialTCP dialFunc) (first, more dialFunc) {
	var last atomic.Pointer[utls.ClientHelloID] // nil for the TLS of Go
	first = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialTLSContext(ctx, network, addr)
		if err == nil {
			last.Store(nil)
			if conn, ok := conn.(*utls.UConn); ok {
				id := conn.ClientHelloID // with the seed
				last.Store(&id)
			}
		}
		return conn, err
	}
	more = func(ctx context.Context, network, addr string) (net.Conn, error) {
		id := last.Load()
		if id == nil {
			return dialTLS(ctx, dialTCP, network, addr)
		}
		conn, err := dialUTLS(ctx, dialTCP, network, addr, nil, id, true)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	return first, more
}

// fixRandomHello takes out of a randomized hello what would make the handshake
// fail: X25519MLKEM768 without its key share and a P-256 key share next to an
// X25519 one, which uTLS cannot handle if the server picks them, and key shares
// for groups that are not listed, which OpenSSL refuses. uTLS draws the two
// lists independently. With TLS 1.3, it also takes out SCT if the hello asks for
// OCSP as well: when a server such as Cloudflare sends the SCTs first, uTLS
// computes a wrong hash (https://github.com/refraction-networking/utls/pull/445).
//
// It also adds a cipher suite with AES-GCM for each kind of certificate, RSA and ECDSA,
// if there is no modern one. Without one, a server with TLS 1.2 chooses a suite that
// HTTP/2 does not allow, and can end the connection (RFC 9113, section 9.2.2).
// Other hellos are left as they are.
func fixRandomHello(uconn *utls.UConn) error {
	switch uconn.ClientHelloID.Client {
	case utls.HelloRandomized.Client, utls.HelloRandomizedALPN.Client, utls.HelloRandomizedNoALPN.Client:
	default:
		return nil
	}
	// Generate the hello now, so that it can be changed before it is sent.
	if err := uconn.BuildHandshakeState(); err != nil {
		return err
	}
	var curves *utls.SupportedCurvesExtension
	shares := &utls.KeyShareExtension{} // hellos below TLS 1.3 have none
	tls13, ocsp := false, false
	for _, ext := range uconn.Extensions {
		switch ext := ext.(type) {
		case *utls.SupportedCurvesExtension:
			curves = ext
		case *utls.KeyShareExtension:
			shares, tls13 = ext, true
		case *utls.StatusRequestExtension:
			ocsp = true
		}
	}
	if tls13 && ocsp {
		uconn.Extensions = slices.DeleteFunc(uconn.Extensions, func(ext utls.TLSExtension) bool {
			_, isSCT := ext.(*utls.SCTExtension)
			return isSCT
		})
	}
	has := func(group utls.CurveID) bool {
		return slices.ContainsFunc(shares.KeyShares, func(s utls.KeyShare) bool { return s.Group == group })
	}
	if !has(utls.X25519MLKEM768) {
		curves.Curves = slices.DeleteFunc(curves.Curves, func(c utls.CurveID) bool { return c == utls.X25519MLKEM768 })
	}
	shares.KeyShares = slices.DeleteFunc(shares.KeyShares, func(s utls.KeyShare) bool { return !slices.Contains(curves.Curves, s.Group) })
	if has(utls.X25519) {
		shares.KeyShares = slices.DeleteFunc(shares.KeyShares, func(s utls.KeyShare) bool { return s.Group == utls.CurveP256 })
	}
	hello := uconn.HandshakeState.Hello
	for _, modern := range [][]uint16{
		{utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		{utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
	} {
		if !slices.ContainsFunc(hello.CipherSuites, func(suite uint16) bool { return slices.Contains(modern, suite) }) {
			// As uTLS orders them: first those of TLS 1.3 (0x13..), then those of TLS 1.2, then all older ones.
			place := slices.IndexFunc(hello.CipherSuites, func(suite uint16) bool { return suite>>8 != 0x13 })
			if place < 0 {
				place = len(hello.CipherSuites)
			}
			hello.CipherSuites = slices.Insert(slices.Clone(hello.CipherSuites), place, modern[0])
		}
	}
	return nil
}

// removeALPN takes the list of HTTP versions (ALPN) out of a hello, its predecessor (NPN) of
// iOS 11 and 12, which uTLS cannot complete when the server chooses it, and the settings for
// HTTP (ALPS), which browsers send only together with the list. Some DoT resolvers, such as
// Knot Resolver, end the handshake if "dot" is not in the list. They do not need a list:
// Android sends none either. A list with only "dot" would not work with a TLS proxy in
// front of the resolver that knows only HTTP, such as Traefik with its default settings.
func removeALPN(uconn *utls.UConn) error {
	// Generate the hello now, so that it can be changed before it is sent.
	if err := uconn.BuildHandshakeState(); err != nil {
		return err
	}
	uconn.Extensions = slices.DeleteFunc(uconn.Extensions, func(ext utls.TLSExtension) bool {
		switch ext.(type) {
		case *utls.ALPNExtension, *utls.NPNExtension, *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			return true
		}
		return false
	})
	return nil
}

// The goal of utlsRoundTripper is: provide an http.RoundTripper abstraction
// that retains the features of http.Transport (e.g., persistent connections and
// HTTP/2 support), while making TLS connections using uTLS in place of
// crypto/tls. The challenge is: while http.Transport provides a DialTLSContext
// hook, setting it to non-nil disables automatic HTTP/2 support in the client.
// Most of the uTLS fingerprints contain an ALPN extension containing "h2";
// i.e., they declare support for HTTP/2. If the server also supports HTTP/2,
// then uTLS may negotiate an HTTP/2 connection without the http.Transport
// knowing it, which leads to an HTTP/1.1 client speaking to an HTTP/2 server, a
// protocol error.
//
// The code here uses an idea adapted from meek_lite in obfs4proxy:
// https://gitlab.com/yawning/obfs4/commit/4d453dab2120082b00bf6e63ab4aaeeda6b8d8a3
// Instead of setting DialTLSContext on an http.Transport and exposing it
// directly, we expose a wrapper type, utlsRoundTripper, which contains within
// it either an http.Transport or an http2.Transport. The first time a caller
// calls RoundTrip on the wrapper, we initiate a uTLS connection
// (bootstrapConn), then peek at the ALPN-negotiated protocol: if "h2", create
// an internal http2.Transport; otherwise, create an internal http.Transport. In
// either case, set DialTLSContext on the created Transport to a function that
// dials using uTLS. As a special case, the first time the DialTLSContext
// callback is called, it reuses bootstrapConn (the one made to peek at the
// ALPN), rather than make a new connection.
//
// Subsequent calls to RoundTripper on the wrapper just pass the requests though
// the previously created http.Transport or http2.Transport. We assume that in
// future RoundTrips, the ALPN-negotiated protocol will remain the same as it
// was in the initial RoundTrip. At this point it is the http.Transport or
// http2.Transport calling DialTLSContext, not us, so we cannot dynamically swap
// the underlying transport based on the ALPN.
//
// https://bugs.torproject.org/tpo/anti-censorship/pluggable-transports/meek/29077
// https://github.com/refraction-networking/utls/issues/16

// utlsRoundTripper is an http.RoundTripper that uses uTLS (with a specified
// ClientHelloID) to make TLS connections.
//
// Can only be reused among servers which negotiate the same ALPN.
type utlsRoundTripper struct {
	hello     *tlsHello
	number    atomic.Int32 // that of the fingerprint of the last connection
	config    *utls.Config
	innerLock sync.Mutex
	inner     http.RoundTripper
	first     atomic.Pointer[utls.UConn] // the connection from before inner, until inner asks for it
	plain     http.RoundTripper          // for URLs without TLS, and without a fingerprint

	dialContext dialFunc                 // makes the TCP connections for inner
	newPlain    func() http.RoundTripper // makes plain
}

// NewUTLSRoundTripper creates a utlsRoundTripper with the given TLS
// configuration and ClientHelloID. Over HTTP/1.1, it opens at most 16
// connections per host, or as many as http.DefaultTransport sets in
// MaxConnsPerHost. If config is nil and id is &utls.HelloGolang or nil, it uses the TLS
// of Go and the proxy from the environment, like http.DefaultTransport.
//
// Deprecated: Use Resolver.Fingerprints. It goes away in v0.5.
func NewUTLSRoundTripper(config *utls.Config, id *utls.ClientHelloID) *utlsRoundTripper {
	if config == nil && id != nil && isGoTLS(id) {
		id = nil
	}
	return newUTLSRoundTripper(config, newTLSHello(id, nil), directDial, func() http.RoundTripper { return newDoHTransport(nil) })
}

func newUTLSRoundTripper(config *utls.Config, hello *tlsHello, dial dialFunc, newPlain func() http.RoundTripper) *utlsRoundTripper {
	return &utlsRoundTripper{
		hello:       hello,
		config:      config,
		plain:       newPlain(),
		dialContext: dial,
		newPlain:    newPlain,
		// inner will be set in the first call to RoundTrip.
	}
}

// another returns a utlsRoundTripper with connections of its own, but with the same
// fingerprint, also if that is a randomized one.
func (rt *utlsRoundTripper) another() *utlsRoundTripper {
	return newUTLSRoundTripper(rt.config, rt.hello, rt.dialContext, rt.newPlain)
}

// dial makes a TLS connection.
func (rt *utlsRoundTripper) dial(ctx context.Context, addr string) (*utls.UConn, error) {
	id, i := rt.hello.get()
	if id == nil {
		return nil, errors.New("the connection had another TLS fingerprint")
	}
	uconn, err := dialUTLS(ctx, rt.dialContext, "tcp", addr, rt.config, id, false)
	if err != nil {
		return nil, rt.hello.report(i, nil, err)
	}
	used := uconn.ClientHelloID // with the seed
	rt.number.Store(int32(i))
	rt.hello.report(i, &used, nil)
	return uconn, nil
}

func (rt *utlsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Scheme {
	case "http":
		// If http, don't invoke uTLS; just pass it to an ordinary http.Transport.
		return rt.plain.RoundTrip(req)
	case "https":
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q", req.URL.Scheme)
	}

	var err error
	rt.innerLock.Lock()
	if id, i := rt.hello.get(); id == nil && rt.inner == nil {
		rt.innerLock.Unlock()
		trace := &httptrace.ClientTrace{TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				err = &handshakeError{req.URL.Host, err}
			}
			rt.hello.report(i, nil, err)
		}}
		resp, err := rt.plain.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err == nil {
			rt.hello.answered(i)
		}
		return resp, err
	}
	if rt.inner == nil {
		// On the first call, make an http.Transport or http2.Transport
		// as appropriate.
		rt.inner, err = rt.makeRoundTripper(req)
	}
	rt.innerLock.Unlock()
	if err != nil {
		return nil, err
	}

	// Forward the request to the inner http.Transport or http2.Transport.
	resp, err := rt.inner.RoundTrip(req)
	if err == nil {
		rt.hello.answered(int(rt.number.Load()))
	}
	return resp, err
}

// CloseIdleConnections closes the connections that are not in use. It is called
// by the method of the same name of http.Client.
func (rt *utlsRoundTripper) CloseIdleConnections() {
	rt.innerLock.Lock()
	inner := rt.inner
	rt.innerLock.Unlock()
	if first := rt.first.Swap(nil); first != nil { // its request ended before inner asked for it
		first.Close()
	}
	for _, tr := range []http.RoundTripper{inner, rt.plain} {
		if tr, ok := tr.(interface{ CloseIdleConnections() }); ok {
			tr.CloseIdleConnections()
		}
	}
}

// makeRoundTripper makes a bootstrap TLS connection, and creates an http.Transport
// or http2.Transport, depending on the negotated ALPN. The Transport is set up to
// make future TLS connections using the same TLS configuration and
// ClientHelloID.
func (rt *utlsRoundTripper) makeRoundTripper(req *http.Request) (http.RoundTripper, error) {
	addr, err := addrForDial(req.URL)
	if err != nil {
		return nil, err
	}

	bootstrapConn, err := rt.dial(req.Context(), addr)
	if err != nil {
		return nil, err
	}

	// Peek at the ALPN-negotiated protocol.
	protocol := bootstrapConn.ConnectionState().NegotiatedProtocol
	rt.first.Store(bootstrapConn)

	// This is the callback for future dials done by the inner
	// http.Transport or http2.Transport.
	dialTLSContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		// On the first dial, reuse bootstrapConn.
		if first := rt.first.Swap(nil); first != nil {
			return first, nil
		}

		// Later dials make a new connection.
		uconn, err := rt.dial(ctx, addr)
		if err != nil {
			return nil, err
		}
		if uconn.ConnectionState().NegotiatedProtocol != protocol {
			uconn.Close()
			return nil, fmt.Errorf("unexpected switch from ALPN %q to %q",
				protocol, uconn.ConnectionState().NegotiatedProtocol)
		}

		return uconn, nil
	}

	// Construct an http.Transport or http2.Transport depending on ALPN.
	switch protocol {
	case http2.NextProtoTLS:
		// Unfortunately http2.Transport does not expose the same
		// configuration options as http.Transport with regard to
		// timeouts, etc., so we are at the mercy of the defaults.
		// https://github.com/golang/go/issues/16581
		return &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				// Ignore the *tls.Config parameter; use our
				// static config instead.
				return dialTLSContext(ctx, network, addr)
			},
			// Like http.DefaultTransport.
			IdleConnTimeout:   90 * time.Second,
			MaxHeaderListSize: maxHeaderBytes,
		}, nil
	default:
		// With http.Transport, copy important default fields from
		// http.DefaultTransport, such as TLSHandshakeTimeout and
		// IdleConnTimeout, before overriding DialTLSContext.
		tr, ok := newDoHTransport(nil).(*http.Transport)
		if !ok {
			// The program has replaced http.DefaultTransport by something
			// that cannot use our connections. These are the limits that
			// newDoHTransport sets.
			tr = &http.Transport{MaxConnsPerHost: 2 * requestsPerConn, IdleConnTimeout: 90 * time.Second,
				MaxResponseHeaderBytes: maxHeaderBytes}
		}
		tr.DialTLSContext = dialTLSContext
		// Through a proxy, http.Transport does not call DialTLSContext for the
		// resolver, but makes TLS connections of its own, without the fingerprint.
		tr.Proxy = nil
		return tr, nil
	}
}

// addrForDial extracts a host:port address from a URL, suitable for dialing.
func addrForDial(url *url.URL) (string, error) {
	host := url.Hostname()
	// net/http would use golang.org/x/net/idna here, to convert a possible
	// internationalized domain name to ASCII.
	port := url.Port()
	if port == "" {
		// No port? Use the default for the scheme.
		switch url.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", fmt.Errorf("unsupported URL scheme %q", url.Scheme)
		}
	}
	return net.JoinHostPort(host, port), nil
}
