package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/turbotunnel"
)

func TestFingerprintsWeights(t *testing.T) {
	count := make(map[string]int)
	for range 1000 {
		f, err := newFingerprintList("8*Chrome_120,2*Firefox_120,0*iOS_14,none")
		if err != nil {
			t.Fatal(err)
		}
		count[f.String()]++
	}
	if len(count) != 3 || count["Chrome 120"] < 600 || count["Chrome 120"] > 850 || count["Firefox 120"] < 100 || count["none"] < 40 {
		t.Errorf("chosen: %v", count)
	}
	for _, spec := range []string{"", "0*Chrome", "Nothing", "Chrome,,Firefox", "x*Chrome"} {
		if f, err := newFingerprintList(spec); err == nil {
			t.Errorf("%q: %v without an error", spec, f)
		}
	}
}

// newTestFingerprints returns fingerprints with a clock that the caller sets.
func newTestFingerprints(t *testing.T, spec string) (*fingerprintList, *time.Time) {
	t.Helper()
	log.SetLevel(log.ErrorLevel)
	t.Cleanup(func() { log.SetLevel(log.InfoLevel) })
	f, err := newFingerprintList(spec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1e9, 0)
	f.now = func() time.Time { return now }
	return f, &now
}

var errHandshake = &handshakeError{"addr", errors.New("reset")}

// fail reports an error for the current fingerprint.
func (f *fingerprintList) fail(err error) (again bool) {
	_, i := f.get()
	return f.report(i, err)
}

func TestFingerprintsFirst(t *testing.T) {
	f, now := newTestFingerprints(t, "9*Chrome_120,Firefox_120,iOS_14,2*none,3*none")
	all := []string{"Chrome 120", "Firefox 120", "iOS 14", "none"}

	// At first, each one is tried at once.
	var tried []string
	for i := range all {
		tried = append(tried, f.String())
		if again := f.fail(errHandshake); again != (i < len(all)-1) {
			t.Errorf("after %d failures: try again at once: %v", i+1, again)
		}
	}
	slices.Sort(tried)
	if !slices.Equal(tried, all) {
		t.Errorf("tried %q", tried)
	}

	// Then all are tried again, with a pause for each.
	for range 5 {
		tried = nil
		for range all {
			last := f.String()
			tried = append(tried, last)
			*now = now.Add(changeInterval - time.Millisecond)
			if f.fail(errHandshake) || f.String() != last {
				t.Fatalf("%s after %s without a pause", f, last)
			}
			*now = now.Add(time.Millisecond)
			if f.fail(errHandshake) || f.String() == last {
				t.Fatalf("%s is not replaced", last)
			}
		}
		slices.Sort(tried)
		if !slices.Equal(tried, all) {
			t.Errorf("tried %q", tried)
		}
	}
}

// When all have failed, the last one is not tried again at once.
func TestFingerprintsStartOver(t *testing.T) {
	f, now := newTestFingerprints(t, "Chrome_120,Firefox_120")
	for i := range 50 {
		last := f.String()
		f.fail(errHandshake)
		if f.String() == last {
			t.Fatalf("change %d: again %s", i, last)
		}
		*now = now.Add(changeInterval)
	}
}

func TestFingerprintsWorking(t *testing.T) {
	f, now := newTestFingerprints(t, "Chrome_120,Firefox_120,iOS_14,none")
	_, first := f.get()
	name := f.String()
	expect := func(what, expected string) {
		t.Helper()
		if f.String() != expected {
			t.Fatalf("%s: %s, expected %s", what, f, expected)
		}
	}
	f.report(first, nil)

	// It stays after many failures in a short time, and after few in a long time.
	for range 100 {
		f.fail(errHandshake)
	}
	*now = now.Add(failureTime - time.Millisecond)
	f.fail(errHandshake)
	expect("after a short outage", name)
	f.report(first, nil)
	for range 10 {
		f.fail(errHandshake)
		*now = now.Add(failureTime)
		f.fail(errHandshake)
		expect("with a failure from time to time", name)
		f.worked(first) // an answer
	}

	// After a longer outage, every second one is the one that has worked.
	f.fail(errHandshake)
	f.fail(errHandshake)
	*now = now.Add(failureTime)
	others := make(map[string]bool)
	for range 6 {
		if f.fail(errHandshake) {
			t.Error("the next one is tried at once")
		}
		if f.String() == name || others[f.String()] && len(others) < 3 {
			t.Errorf("%s after %s and %v", f, name, others)
		}
		others[f.String()] = true
		*now = now.Add(changeInterval)
		f.fail(errHandshake)
		expect("every second time", name)
		*now = now.Add(changeInterval)
	}

	// An answer over an old connection brings it back.
	f.fail(errHandshake)
	f.worked(first)
	expect("after an answer", name)
	f.fail(errHandshake)
	expect("after an answer and a failure", name)

	// Another one takes its place when it works.
	f.fail(errHandshake)
	*now = now.Add(failureTime)
	f.fail(errHandshake)
	other := f.String()
	_, i := f.get()
	f.report(i, nil)
	f.report(first, errHandshake) // a late one
	f.worked(first)
	expect("another one works", other)
	if slices.ContainsFunc(f.list, func(p fingerprint) bool { return p.failed }) {
		t.Errorf("some are not to be tried any more: %+v", f.list)
	}
	*now = now.Add(changeInterval)
	f.fail(errHandshake)
	f.fail(errHandshake)
	f.fail(errHandshake)
	expect("another one fails for a moment", other)
}

// Several connections may begin at the same time. If the first to end fails and another
// one succeeds, the fingerprint works.
func TestFingerprintsLateSuccess(t *testing.T) {
	f, _ := newTestFingerprints(t, "Chrome_120,Firefox_120")
	id, i := f.get()
	first := f.String()
	f.fail(errHandshake)
	if f.String() == first {
		t.Fatal("no change")
	}
	f.report(i, nil)
	if now, _ := f.get(); now != id {
		t.Errorf("%s instead of %s", f, first)
	}
}

// When no fingerprint works for a long time, the log says so only once.
func TestFingerprintsLog(t *testing.T) {
	f, now := newTestFingerprints(t, "Chrome_120,Firefox_120,iOS_14")
	var output bytes.Buffer
	defer log.SetOutput(log.StandardLogger().Out)
	log.SetOutput(&output)
	log.SetLevel(log.InfoLevel)
	for range 100 {
		f.fail(errHandshake)
		*now = now.Add(changeInterval)
	}
	if n := strings.Count(output.String(), "\n"); n != 3 || strings.Count(output.String(), "no TLS fingerprint works") != 1 {
		t.Errorf("%d lines:\n%s", n, output.String())
	}
}

// Some errors have nothing to do with the fingerprint.
func TestFingerprintsOtherErrors(t *testing.T) {
	f, _ := newTestFingerprints(t, "Chrome_120,Firefox_120,none")
	name := f.String()
	for _, err := range []error{
		errors.New("connection refused"),
		&handshakeError{"addr", context.Canceled},
		&handshakeError{"addr", &tls.CertificateVerificationError{Err: errors.New("expired")}},
		&handshakeError{"addr", &utls.CertificateVerificationError{Err: errors.New("expired")}},
	} {
		if f.fail(err) || f.String() != name {
			t.Errorf("%v: %s instead of %s", err, f, name)
		}
	}
	if !f.fail(&handshakeError{"addr", context.DeadlineExceeded}) || f.String() == name {
		t.Error("a handshake that takes too long does not count")
	}

	f, now := newTestFingerprints(t, "Chrome_120,0*none,Chrome_120")
	for range 10 {
		if f.fail(errHandshake) || f.String() != "Chrome 120" {
			t.Errorf("%s instead of the only one", f)
		}
		*now = now.Add(time.Minute)
	}
}

// clientHello is a fingerprint that a server has seen.
type clientHello struct {
	suites   string // the cipher suites
	none     bool   // whether it is the one of crypto/tls
	accepted bool
}

// refuseHellos lets the handshake fail unless ok, and records the fingerprints.
func refuseHellos(config *tls.Config, ok func(hello *tls.ClientHelloInfo) bool) (hellos func() []clientHello) {
	var mu sync.Mutex
	var seen []clientHello
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, clientHello{fmt.Sprint(hello.CipherSuites), isGo(hello), ok(hello)})
		if !ok(hello) {
			return nil, errors.New("refused")
		}
		return nil, nil
	}
	return func() []clientHello {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// useFingerprints sets Resolver.Fingerprints and returns the list that tunnel will use.
func useFingerprints(t *testing.T, tunnel *Tunnel, spec string) *fingerprintList {
	t.Helper()
	f, err := newFingerprintList(spec)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.Resolver.Fingerprints = spec
	tunnel.fingerprints = map[[2]string]*fingerprintList{{tunnel.Resolver.ResolverAddr, spec}: f}
	return f
}

// Only Firefox supports this group.
func isFirefox(hello *tls.ClientHelloInfo) bool {
	return slices.Contains(hello.SupportedCurves, tls.CurveID(256)) // ffdhe2048
}

func isGo(hello *tls.ClientHelloInfo) bool {
	return !isFirefox(hello) && !slices.ContainsFunc(hello.CipherSuites, func(c uint16) bool { return c&0x0f0f == 0x0a0a }) // GREASE
}

// The client finds the only fingerprint that the resolver accepts, and keeps it.
func TestDoHAnotherFingerprint(t *testing.T) {
	for name, accepted := range map[string]func(*tls.ClientHelloInfo) bool{"Firefox": isFirefox, "none": isGo} {
		t.Run(name, func(t *testing.T) {
			first := 0
			if name == "Firefox" {
				first = 3 // none
			}
			srv := newDoHServer(t, "HTTP/2", slowAnswer)
			hellos := refuseHellos(srv.TLS, accepted)
			tunnel := dohTunnel(t, srv.URL, nil)
			f := useFingerprints(t, tunnel, "Chrome_120,iOS_14,Firefox_120,none")
			f.current = first
			conn := connect(t, tunnel)
			defer func() { tunnel.Close() }()
			eventually(t, "no answer", func() bool {
				conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
				conn.connsLock.Lock()
				defer conn.connsLock.Unlock()
				return conn.http2
			})
			tried := hellos()
			n := slices.IndexFunc(tried, func(h clientHello) bool { return h.accepted })
			failed := make(map[string]int)
			for _, hello := range tried[:n] {
				// Without a fingerprint, net/http opens a connection for
				// each of the first requests.
				if failed[hello.suites]++; failed[hello.suites] > 1 && !hello.none {
					t.Errorf("tried twice: %s", hello.suites)
				}
			}
			if len(failed) > 3 {
				t.Errorf("%d fingerprints failed", len(failed))
			}
			if !strings.HasPrefix(f.String(), name) {
				t.Errorf("the client uses %s", f)
			}
			// All other connections have the same, also after a reconnect.
			tunnel.transport.close()
			conn = connect(t, tunnel)
			openAll(t, conn)
			for _, hello := range hellos()[n:] {
				// Connections without a fingerprint can still be under way.
				if !hello.accepted && !hello.none {
					t.Errorf("another hello later: %s", hello.suites)
				}
			}
		})
	}
}

// A few failed handshakes, an answer in between, and a new connection for each request
// do not change a fingerprint that has worked.
func TestDoHSameFingerprintAfterFailures(t *testing.T) {
	for _, spec := range []string{"random,Firefox_120", "none,Firefox_120"} {
		var refused atomic.Bool
		srv := newDoHServer(t, "HTTP/2", slowAnswer)
		hellos := refuseHellos(srv.TLS, func(*tls.ClientHelloInfo) bool { return !refused.Load() })
		tunnel := dohTunnel(t, srv.URL, nil)
		f := useFingerprints(t, tunnel, spec)
		for !strings.HasPrefix(spec, strings.ToLower(f.String()[:4])) { // "none" or "Randomized"
			f.choose()
		}
		name := f.String()
		var seconds atomic.Int64
		f.now = func() time.Time { return time.Unix(1e9+seconds.Load(), 0) }
		conn := connect(t, tunnel)
		exchange(t, conn, 1)
		refused.Store(true)
		for range 3 * maxFailures {
			exchange(t, conn, 1) // over the open connection
			seconds.Add(int64(failureTime / time.Second / 2))
			req, err := http.NewRequest("POST", srv.URL, strings.NewReader("query"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.conns[1].client.Do(req); err == nil {
				t.Fatal("no error")
			}
		}
		if f.String() != name {
			t.Errorf("%s instead of %s", f, name)
		}
		refused.Store(false)
		openAll(t, conn)
		seen := make(map[string]bool)
		for _, hello := range hellos() {
			seen[hello.suites] = true
		}
		if len(seen) != 1 {
			t.Errorf("%s: %d fingerprints", spec, len(seen))
		}
		tunnel.Close()
	}
}

// With another choice, an open connection stays in use, but gets no successor.
func TestDoHOpenConnectionAfterChange(t *testing.T) {
	srv := newDoHServer(t, "HTTP/2", slowAnswer)
	hellos := refuseHellos(srv.TLS, func(*tls.ClientHelloInfo) bool { return true })
	f, err := newFingerprintList("Firefox_120,none")
	if err != nil {
		t.Fatal(err)
	}
	f.current = 0
	rt := newUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, newTLSHello(nil, f), directDial, func() http.RoundTripper { return newDoHTransport(nil) })
	post := func() error {
		req, err := http.NewRequest("POST", srv.URL, strings.NewReader("query"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := post(); err != nil {
		t.Fatal(err)
	}
	f.current = 1
	if err := post(); err != nil {
		t.Error(err)
	}
	if n := len(hellos()); n != 1 {
		t.Errorf("%d connections", n)
	}
	f.current = 1 // the answer has brought the first one back
	rt.CloseIdleConnections()
	if err := post(); err == nil || !strings.Contains(err.Error(), "another TLS fingerprint") {
		t.Errorf("without an open connection: %v", err)
	}
}

func TestDoTAnotherFingerprint(t *testing.T) {
	srv := newDoHServer(t, "HTTP/1.1", nil) // for its certificate
	config := &tls.Config{Certificates: srv.TLS.Certificates}
	var accepted atomic.Bool
	accepted.Store(true)
	hellos := refuseHellos(config, func(hello *tls.ClientHelloInfo) bool { return accepted.Load() && isFirefox(hello) })
	ln, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.(*tls.Conn).Handshake()
				conn.Read(make([]byte, 1))
			}()
		}
	}()
	f, now := newTestFingerprints(t, "Chrome_120,iOS_14,none,Firefox_120")
	f.current = 0
	dial := func() error {
		conn, err := f.dial(context.Background(), directDial, "tcp", ln.Addr().String())
		if err == nil {
			conn.Close()
		}
		return err
	}
	// The server accepts only one fingerprint. The client does not trust its
	// certificate, which is an error of another kind, and the end of the search.
	var untrusted *utls.CertificateVerificationError
	if err := dial(); !errors.As(err, &untrusted) || f.String() != "Firefox 120" {
		t.Errorf("%s, %v", f, err)
	}
	if n := len(hellos()); n > 4 {
		t.Errorf("%d handshakes", n)
	}
	n := len(hellos())
	_, i := f.get()
	f.worked(i)
	accepted.Store(false)
	for range 2 * maxFailures {
		dial()
	}
	if got := len(hellos()) - n; got != 2*maxFailures || f.String() != "Firefox 120" {
		t.Errorf("%d handshakes, and then %s", got, f)
	}
	*now = now.Add(failureTime)
	dial()
	if f.String() == "Firefox 120" {
		t.Error("no change after a long time")
	}
}

// The hello for a DoT resolver offers no HTTP: Knot Resolver and others would end the
// handshake. The rest is as for DoH.
func TestDoTHello(t *testing.T) {
	const alpn, padding, npn, alps, alpsNew = 16, 21, 13172, 17513, 17613 // extensions
	extensions := func(hello *tls.ClientHelloInfo) (all, others []uint16) {
		for _, ext := range hello.Extensions {
			if ext&0x0f0f == 0x0a0a {
				ext = 0x0a0a // GREASE
			}
			all = append(all, ext)
			if !slices.Contains([]uint16{alpn, padding, npn, alps, alpsNew}, ext) {
				others = append(others, ext)
			}
		}
		slices.Sort(others) // Chrome shuffles them
		return all, others
	}
	// connect returns the hello for the resolver.
	connect := func(resolver Resolver, resolverType ResolverType) *tls.ClientHelloInfo {
		t.Helper()
		addr, hellos := helloServer(t)
		if resolverType == ResolverTypeDOH {
			addr = "https://" + addr + "/dns-query"
		}
		tunnel := withSettings(new(Tunnel))
		defer tunnel.Close()
		tunnel.Resolver = resolver
		tunnel.Resolver.ResolverType, tunnel.Resolver.ResolverAddr = resolverType, addr
		if err := tunnel.InitiateResolverConnection(); err == nil { // DoH
			tunnel.resolverConn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
		}
		return nextHello(t, hellos)
	}
	for _, name := range FingerprintNames() {
		resolvers := []Resolver{{Fingerprints: name}}
		if name != noFingerprint {
			resolvers = append(resolvers, Resolver{UTLSClientHelloID: UTLSLookup(name)})
		}
		repeat := 1
		if name == "random" {
			repeat = 20
		}
		for range repeat {
			for _, resolver := range resolvers {
				all, others := extensions(connect(resolver, ResolverTypeDOT))
				for _, ext := range []uint16{alpn, npn, alps, alpsNew} {
					if slices.Contains(all, ext) {
						t.Errorf("%s: extension %d in the hello for DoT", name, ext)
					}
				}
				doh := connect(resolver, ResolverTypeDOH)
				if len(doh.SupportedProtos) == 0 || doh.SupportedProtos[0] != "h2" {
					t.Errorf("%s: DoH with the protocols %q", name, doh.SupportedProtos)
				}
				if name == "random" || name == noFingerprint {
					continue // each hello is another one, or that of net/http
				}
				if _, expected := extensions(doh); !slices.Equal(others, expected) {
					t.Errorf("%s: the other extensions are %v, and %v for DoH", name, others, expected)
				}
			}
		}
	}
}

// UTLSDialContext is for HTTP too, so it still offers that.
func TestUTLSDialContextOffersHTTP(t *testing.T) {
	addr, hellos := helloServer(t)
	if conn, err := UTLSDialContext(context.Background(), "tcp", addr, nil, UTLSLookup("Firefox_120")); err == nil {
		conn.Close()
	}
	if protocols := nextHello(t, hellos).SupportedProtos; !slices.Contains(protocols, "h2") {
		t.Errorf("the protocols are %q", protocols)
	}
}

// Every fingerprint works with DoT resolvers and proxies that know only some protocols.
func TestDoTHandshake(t *testing.T) {
	certificates := newDoHServer(t, "HTTP/1.1", nil).TLS.Certificates
	for name, config := range map[string]*tls.Config{
		"resolver":            {NextProtos: []string{"dot"}},
		"resolver, TLS 1.2":   {NextProtos: []string{"dot"}, MaxVersion: tls.VersionTLS12},
		"HTTP proxy":          {NextProtos: []string{"h2", "http/1.1"}},
		"HTTP proxy, TLS 1.2": {NextProtos: []string{"h2", "http/1.1"}, MaxVersion: tls.VersionTLS12},
	} {
		config.Certificates = certificates
		ln, err := tls.Listen("tcp", "127.0.0.1:0", config)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					io.Copy(conn, conn)
				}()
			}
		}()
		for _, entry := range utlsClientHelloIDMap {
			for i := range 20 {
				id := *entry.ID
				if entry.Label == "random" {
					id.Seed = &utls.PRNGSeed{byte(i)}
				} else if i > 0 {
					break
				}
				conn, err := dialUTLS(context.Background(), directDial, "tcp", ln.Addr().String(), &utls.Config{InsecureSkipVerify: true}, &id, true)
				if err != nil {
					t.Errorf("%s: %s: %v", name, entry.Label, err)
					continue
				}
				got := make([]byte, 5)
				conn.Write([]byte("query"))
				if _, err := io.ReadFull(conn, got); string(got) != "query" {
					t.Errorf("%s: %s: got %q, %v", name, entry.Label, got, err)
				}
				conn.Close()
			}
		}
	}
}
