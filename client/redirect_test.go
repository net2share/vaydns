package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
)

// A query must not be sent on without TLS when a resolver with https redirects
// there. Other redirects are followed.
func TestDoHRedirect(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to string // the schemes
		status   int
		follows  bool
	}{
		{"https to http, 307", "https", "http", http.StatusTemporaryRedirect, false},
		{"https to http, 308", "https", "http", http.StatusPermanentRedirect, false},
		{"https to http, 302", "https", "http", http.StatusFound, false},
		{"https to https", "https", "https", http.StatusTemporaryRedirect, true},
		{"http to http", "http", "http", http.StatusTemporaryRedirect, true},
		{"http to https", "http", "https", http.StatusTemporaryRedirect, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				reached.Add(1)
				w.Header().Set("Content-Type", "application/dns-message")
			})
			var target *httptest.Server
			if tc.to == "https" {
				target = httptest.NewTLSServer(handler)
			} else {
				target = httptest.NewServer(handler)
			}
			defer target.Close()
			redirect := http.RedirectHandler(target.URL, tc.status)
			var first *httptest.Server
			if tc.from == "https" {
				first = httptest.NewTLSServer(redirect)
			} else {
				first = httptest.NewServer(redirect)
			}
			defer first.Close()

			rt := &http.Transport{TLSClientConfig: first.Client().Transport.(*http.Transport).TLSClientConfig}
			if tc.from == "http" && tc.to == "https" {
				rt = target.Client().Transport.(*http.Transport)
			}
			defer rt.CloseIdleConnections()
			c, err := NewHTTPPacketConn(rt, first.URL, 1, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			_, err = c.send(c.conns[0], []byte("query"))
			if tc.follows {
				if err != nil || reached.Load() != 1 {
					t.Errorf("got %v and %d requests after the redirect, expected 1", err, reached.Load())
				}
			} else if err == nil || !strings.Contains(err.Error(), "redirect") || reached.Load() != 0 {
				t.Errorf("got %v and %d requests after the redirect, expected an error and none", err, reached.Load())
			}
		})
	}
}

// The limit of 10 redirects of http.Client still holds.
func TestDoHRedirectLoop(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/again", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	rt := &http.Transport{}
	defer rt.CloseIdleConnections()
	c, err := NewHTTPPacketConn(rt, srv.URL, 1, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.send(c.conns[0], []byte("query"))
	if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") || requests.Load() != 10 {
		t.Errorf("got %v after %d requests", err, requests.Load())
	}
}

// A redirect to http is also refused on the connections that a Tunnel opens, on the
// new ones that replace broken ones, and with a TLS fingerprint.
func TestDoHRedirectTunnel(t *testing.T) {
	for _, id := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		t.Run("fingerprint "+map[bool]string{true: "Firefox", false: "none"}[id != nil], func(t *testing.T) {
			var reached atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
			}))
			defer target.Close()
			srv := newDoHServer(t, "HTTP/2", http.RedirectHandler(target.URL, http.StatusTemporaryRedirect).ServeHTTP)
			tunnel := dohTunnel(t, srv.URL, id)
			c := connect(t, tunnel)
			defer tunnel.Close()
			for range 2 {
				conn, _ := c.next()
				c.running.Add(1)
				c.exchange(conn, false, []byte("query"))
			}
			if reached.Load() != 0 || srv.requests.Load() != 2 {
				t.Errorf("%d requests to the resolver, %d without TLS", srv.requests.Load(), reached.Load())
			}
		})
	}
}
