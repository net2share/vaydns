package client

import (
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// requestRecorder is a transport that keeps the requests and answers none.
type requestRecorder chan *http.Request

func (r requestRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r <- req
	return nil, errors.New("no answer")
}

// Resolvers refuse requests that are not as in RFC 8484, section 4.1.
func TestDoHRequest(t *testing.T) {
	requests := make(requestRecorder, 1)
	const url = "https://resolver.test/dns-query"
	conn, err := NewHTTPPacketConn(requests, url, 1, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.WriteTo([]byte("message"), turbotunnel.DummyAddr{})
	var req *http.Request
	select {
	case req = <-requests:
	case <-time.After(20 * time.Second):
		t.Fatal("no request")
	}
	if req.Method != http.MethodPost || req.URL.String() != url {
		t.Errorf("%s %s", req.Method, req.URL)
	}
	for _, name := range []string{"Content-Type", "Accept"} {
		if value := req.Header.Get(name); value != "application/dns-message" {
			t.Errorf("%s: %q", name, value)
		}
	}
	// Without it, net/http sends "Go-http-client", which no browser does.
	if value, set := req.Header["User-Agent"]; !set || len(value) > 0 && value[0] != "" {
		t.Errorf("User-Agent: %q", value)
	}
	if body, err := io.ReadAll(req.Body); err != nil || string(body) != "message" {
		t.Errorf("body %q, %v", body, err)
	}
}
