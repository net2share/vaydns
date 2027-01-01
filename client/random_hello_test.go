package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Every hello of the "random" fingerprint has to work with a server that uTLS
// can do a handshake with. The seed determines the hello, so the test tries the
// same ones in every run.
func TestRandomHelloHandshake(t *testing.T) {
	for _, test := range []struct {
		name   string
		curves []tls.CurveID
		// Not every hello offers a group of this server. All that work
		// with the unchanged hello of uTLS have to work.
		some bool
	}{
		{"default groups", nil, false},
		{"P-256 only", []tls.CurveID{tls.CurveP256}, false},
		{"X25519 only", []tls.CurveID{tls.X25519}, true},
		{"X25519MLKEM768 only", []tls.CurveID{tls.X25519MLKEM768}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.TLS = &tls.Config{CurvePreferences: test.curves}
			server.StartTLS()
			defer server.Close()
			addr := server.Listener.Addr().String()
			config := &utls.Config{InsecureSkipVerify: true}

			worked := 0
			for i := 0; i < 100; i++ {
				id := *UTLSLookup("random")
				id.Seed = &utls.PRNGSeed{byte(i)}
				conn, err := UTLSDialContext(context.Background(), "tcp", addr, config, &id)
				if err == nil {
					conn.Close()
					worked++
					continue
				}
				if !test.some {
					t.Fatalf("seed %d: %v", i, err)
				}
				tcp, dialErr := net.Dial("tcp", addr)
				if dialErr != nil {
					t.Fatal(dialErr)
				}
				plain := utls.UClient(tcp, config.Clone(), id)
				if plain.Handshake() == nil {
					t.Errorf("seed %d works only with the unchanged hello: %v", i, err)
				}
				plain.Close()
			}
			if worked == 0 {
				t.Error("no hello worked")
			}
		})
	}
}

// A second handshake resumes the session, although the hello is generated
// before the handshake.
func TestRandomHelloResumption(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().String()

	for i := 0; i < 20; i++ {
		config := &utls.Config{InsecureSkipVerify: true, ClientSessionCache: utls.NewLRUClientSessionCache(1)}
		id := *UTLSLookup("random")
		id.Seed = &utls.PRNGSeed{byte(i)}
		for n := 0; n < 3; n++ {
			conn, err := UTLSDialContext(context.Background(), "tcp", addr, config, &id)
			if err != nil {
				t.Fatalf("seed %d, handshake %d: %v", i, n, err)
			}
			// The ticket of TLS 1.3 arrives with the first answer.
			conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
			conn.Read(make([]byte, 4096))
			// Randomized hellos can resume only with TLS 1.2.
			if state := conn.ConnectionState(); n > 0 && state.Version == utls.VersionTLS12 && !state.DidResume {
				t.Errorf("seed %d, handshake %d: session not resumed", i, n)
			}
			conn.Close()
		}
	}
}

// Only what uTLS cannot handle is taken out of a hello.
func TestKeySharesKept(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()

	// A randomized hello with a P-256 key share only.
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 1
	p256 := utls.HelloRandomizedALPN
	p256.Weights = &weights

	for _, test := range []struct {
		id     utls.ClientHelloID
		shares []utls.CurveID
	}{
		{utls.HelloFirefox_120, []utls.CurveID{utls.X25519, utls.CurveP256}},
		{p256, []utls.CurveID{utls.CurveP256}},
	} {
		conn, err := UTLSDialContext(context.Background(), "tcp", server.Listener.Addr().String(), &utls.Config{InsecureSkipVerify: true}, &test.id)
		if err != nil {
			t.Errorf("%s: %v", test.id.Str(), err)
			continue
		}
		var shares []utls.CurveID
		for _, ext := range conn.Extensions {
			if ext, ok := ext.(*utls.KeyShareExtension); ok {
				for _, share := range ext.KeyShares {
					if share.Group&0x0f0f != 0x0a0a { // not GREASE
						shares = append(shares, share.Group)
					}
				}
			}
		}
		if !slices.Equal(shares, test.shares) {
			t.Errorf("%s: key shares %v, expected %v", test.id.Str(), shares, test.shares)
		}
		conn.Close()
	}
}

// OpenSSL refuses a key share for a group that the hello does not list, and
// uTLS cannot answer a server that asks for a share of X25519MLKEM768.
func TestRandomHelloKeyShares(t *testing.T) {
	for i := 0; i < 2000; i++ {
		id := *UTLSLookup("random")
		id.Seed = &utls.PRNGSeed{byte(i), byte(i >> 8)}
		uconn := utls.UClient(nil, &utls.Config{ServerName: "example.com"}, id)
		if err := fixRandomHello(uconn); err != nil {
			t.Fatal(err)
		}
		// The handshake builds the hello once more.
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		hello := uconn.HandshakeState.Hello
		var shares []utls.CurveID
		for _, share := range hello.KeyShares {
			shares = append(shares, share.Group)
			if share.Group&0x0f0f != 0x0a0a && !slices.Contains(hello.SupportedCurves, share.Group) { // not GREASE
				t.Fatalf("seed %d: key share for %v, which is not in %v", i, share.Group, hello.SupportedCurves)
			}
		}
		if slices.Contains(hello.SupportedCurves, utls.X25519MLKEM768) && !slices.Contains(shares, utls.X25519MLKEM768) {
			t.Fatalf("seed %d: no key share for X25519MLKEM768, only for %v", i, shares)
		}
	}
}

// uTLS computes a wrong hash with TLS 1.3 if a server sends SCTs before OCSP, as
// Cloudflare does.
func TestRandomHelloSCT(t *testing.T) {
	type asks struct{ tls13, ocsp, sct bool }
	seen := make(map[asks]bool)
	for i := 0; i < 500; i++ {
		id := *UTLSLookup("random")
		id.Seed = &utls.PRNGSeed{byte(i), byte(i >> 8)}
		uconn := utls.UClient(nil, &utls.Config{ServerName: "example.com"}, id)
		if err := fixRandomHello(uconn); err != nil {
			t.Fatal(err)
		}
		// The handshake builds the hello once more.
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		hello := utls.UnmarshalClientHello(uconn.HandshakeState.Hello.Raw)
		seen[asks{slices.Contains(hello.SupportedVersions, utls.VersionTLS13), hello.OcspStapling, hello.Scts}] = true
	}
	for _, tls13 := range []bool{false, true} {
		for _, ocsp := range []bool{false, true} {
			for _, sct := range []bool{false, true} {
				a := asks{tls13, ocsp, sct}
				if expected := !(tls13 && ocsp && sct); seen[a] != expected {
					t.Errorf("hellos with %+v: %t", a, seen[a])
				}
			}
		}
	}
}

// HTTP/2 does not allow the older cipher suites of TLS 1.2, and a server may end a connection
// with one. These hellos had no other suite for the certificate of the server.
func TestRandomHelloHTTP2(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		seed   uint64
		config *tls.Config // nil for the RSA certificate of httptest
	}{
		{"RSA", 617, nil},
		{"ECDSA", 3255, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.EnableHTTP2, server.TLS = true, test.config
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			defer server.Close()
			id := *UTLSLookup("random")
			id.Seed = new(utls.PRNGSeed)
			binary.LittleEndian.PutUint64(id.Seed[:], test.seed*0x9e3779b97f4a7c15)
			req, err := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &id).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.ProtoMajor != 2 || resp.TLS != nil && resp.TLS.Version != tls.VersionTLS12 {
				t.Errorf("%s, so this hello does not test it any more", resp.Proto)
			}
		})
	}
}

// Every random hello has a modern cipher suite for both kinds of certificates, and all suites of
// TLS 1.2 before the older ones, as uTLS puts them. Anywhere else, it would make the hello easy
// to recognize.
func TestRandomHelloSuites(t *testing.T) {
	var olds []uint16 // that also work below TLS 1.2
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.Contains(suite.SupportedVersions, tls.VersionTLS10) {
			olds = append(olds, suite.ID)
		}
	}
	for i := uint64(0); i < 4000; i++ { // 617 has none for RSA, and 3255 none for ECDSA
		id := *UTLSLookup("random")
		id.Seed = new(utls.PRNGSeed)
		binary.LittleEndian.PutUint64(id.Seed[:], i*0x9e3779b97f4a7c15)
		uconn := utls.UClient(nil, &utls.Config{ServerName: "example.com"}, id)
		if err := fixRandomHello(uconn); err != nil {
			t.Fatal(err)
		}
		// The handshake builds the hello once more.
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		suites := utls.UnmarshalClientHello(uconn.HandshakeState.Hello.Raw).CipherSuites
		rsa, ecdsa, older := false, false, false
		for n, suite := range suites {
			isOld := slices.Contains(olds, suite)
			if older && !isOld {
				t.Fatalf("seed %d: a suite of TLS 1.2 behind an older one: %x", i, suites)
			}
			older = isOld
			if suite>>8 == 0x13 && n > 0 && suites[n-1]>>8 != 0x13 {
				t.Fatalf("seed %d: a suite of TLS 1.3 behind another one: %x", i, suites)
			}
			switch suite {
			case utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
				rsa = true
			case utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
				ecdsa = true
			}
		}
		if !rsa || !ecdsa {
			t.Fatalf("seed %d: no modern suite for RSA (%t) or ECDSA (%t)", i, rsa, ecdsa)
		}
	}
}

// The names that people may have in their -utls lists.
func TestFingerprintNames(t *testing.T) {
	var names []string
	for _, entry := range utlsClientHelloIDMap {
		names = append(names, entry.Label+"="+entry.ID.Str())
	}
	const expected = "random=Randomized-ALPN-0 " +
		"Firefox=Firefox-120 Firefox_55=Firefox-55 Firefox_56=Firefox-56 Firefox_63=Firefox-63 Firefox_65=Firefox-65 " +
		"Firefox_99=Firefox-99 Firefox_102=Firefox-102 Firefox_105=Firefox-105 Firefox_120=Firefox-120 " +
		"Chrome=Chrome-133 Chrome_58=Chrome-58 Chrome_62=Chrome-62 Chrome_70=Chrome-70 Chrome_72=Chrome-72 " +
		"Chrome_83=Chrome-83 Chrome_87=Chrome-87 Chrome_96=Chrome-96 Chrome_100=Chrome-100 Chrome_102=Chrome-102 " +
		"Chrome_120=Chrome-120 Chrome_131=Chrome-131 Chrome_133=Chrome-133 " +
		"iOS=iOS-14 iOS_11_1=iOS-111 iOS_12_1=iOS-12.1 iOS_13=iOS-13 iOS_14=iOS-14 " +
		"Safari=Safari-16.0 Safari_16=Safari-16.0"
	if got := strings.Join(names, " "); got != expected {
		t.Errorf("got %s", got)
	}
}

// Every fingerprint gets through a handshake with an ordinary server.
func TestAllFingerprints(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	for _, entry := range utlsClientHelloIDMap {
		id := UTLSLookup(entry.Label)
		conn, err := UTLSDialContext(context.Background(), "tcp", server.Listener.Addr().String(), &utls.Config{InsecureSkipVerify: true}, id)
		if err != nil {
			t.Errorf("%s: %v", entry.Label, err)
			continue
		}
		conn.Close()
	}
}
