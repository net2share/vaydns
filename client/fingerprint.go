package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	// When a fingerprint that has worked is given up: after so many failed
	// handshakes in a row, over so long a time. Before that, the network or the
	// resolver has most likely failed for a moment, or allows no more connections.
	maxFailures = 3
	failureTime = 20 * time.Second

	// The least time between two changes of the fingerprint, once each has failed or
	// one had worked before. A client that changes it all the time attracts attention.
	changeInterval = 5 * time.Second
)

// fingerprintList is a weighted list of TLS fingerprints for connections to a DoH or
// DoT resolver. One of them is chosen at random. When the TLS handshake fails, another
// one takes its place: some fingerprints do not work with some resolvers, and a
// network may block some. Each resolver needs a list of its own.
type fingerprintList struct {
	log      logger
	mu       sync.Mutex
	list     []fingerprint
	current  int
	proven   int       // the last one that has worked, or -1
	slow     bool      // whether to wait for changeInterval before each change
	changes  int       // since it worked
	changed  time.Time // the last change
	failures int       // of the current one, in a row
	since    time.Time // the first of them
	now      func() time.Time
}

type fingerprint struct {
	id     *utls.ClientHelloID // nil means the one of crypto/tls
	weight uint32
	failed bool // in the present round
}

func (p fingerprint) String() string {
	if p.id == nil {
		return noFingerprint
	}
	return p.id.Client + " " + p.id.Version
}

// newFingerprintList parses a list such as "3*Chrome,2*Firefox,none", and
// chooses one of its fingerprints. See FingerprintNames for the names.
func newFingerprintList(spec string) (*fingerprintList, error) {
	weights, labels, err := parseWeightedList(spec)
	if err != nil {
		return nil, err
	}
	f := &fingerprintList{log: logrusLogger, proven: -1, now: time.Now}
	for i, label := range labels {
		id := UTLSLookup(label)
		if id == nil && label != noFingerprint {
			return nil, fmt.Errorf("unknown TLS fingerprint %q", label)
		}
		if weights[i] == 0 {
			continue
		}
		p := fingerprint{id: id, weight: weights[i]}
		if j := slices.IndexFunc(f.list, func(q fingerprint) bool { return q.String() == p.String() }); j >= 0 {
			f.list[j].weight += p.weight
		} else {
			f.list = append(f.list, p)
		}
	}
	if len(f.list) == 0 {
		return nil, errors.New("all weights are zero")
	}
	f.choose()
	return f, nil
}

// onlyGoTLS reports whether there is nothing in the list but the TLS of Go.
func (f *fingerprintList) onlyGoTLS() bool { return len(f.list) == 1 && f.list[0].id == nil }

// String returns the name of the current fingerprint.
func (f *fingerprintList) String() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list[f.current].String()
}

// get returns the current fingerprint, and its number for report.
func (f *fingerprintList) get() (*utls.ClientHelloID, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list[f.current].id, f.current
}

// report records the result of a connection with fingerprint i. It returns whether to
// try again at once, with another one.
func (f *fingerprintList) report(i int, err error) (again bool) {
	if err == nil {
		f.worked(i)
		return false
	}
	// Only an error of the TLS handshake says something about the fingerprint, also
	// if the time is over. The certificate is the same for all of them.
	var handshake *handshakeError
	var untrusted *tls.CertificateVerificationError
	var utlsUntrusted *utls.CertificateVerificationError
	if !errors.As(err, &handshake) || errors.Is(err, context.Canceled) ||
		errors.As(err, &untrusted) || errors.As(err, &utlsUntrusted) {
		return false
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if i != f.current {
		return true // it has been replaced
	}
	now := f.now()
	if f.failures++; f.failures == 1 {
		f.since = now
	}
	switch {
	case len(f.list) == 1:
		return false
	case f.slow:
		if now.Sub(f.changed) < changeInterval {
			return false
		}
	case i == f.proven:
		if f.failures < maxFailures || now.Sub(f.since) < failureTime {
			return false
		}
		f.slow = true
	}
	f.list[i].failed = true
	logf := f.log.Warnf
	if f.slow && f.changes > 0 {
		logf = f.log.Debugf // it has been said that there is a problem
	}
	if f.choose() {
		if !f.slow {
			f.log.Warnf("no TLS fingerprint works: %v; trying again, but not as often", err)
			logf = f.log.Debugf
		}
		f.slow = true
	}
	logf("%v; trying the TLS fingerprint %s instead of %s", err, f.list[f.current], f.list[i])
	f.changed, f.failures = now, 0
	f.changes++
	return !f.slow
}

// worked records a connection with fingerprint i, or an answer over one.
func (f *fingerprintList) worked(i int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.proven >= 0 && i != f.current && i != f.proven {
		return
	}
	if f.changes > 0 {
		f.log.Infof("the TLS fingerprint %s works", f.list[i])
	}
	f.current, f.proven, f.slow, f.changes, f.failures = i, i, false, 0, 0
	for j := range f.list {
		f.list[j].failed = false
	}
}

// dial makes a TLS connection to a DoT resolver over one from dialTCP. If a fingerprint
// fails, it tries the others at once.
func (f *fingerprintList) dial(ctx context.Context, dialTCP dialFunc, network, addr string) (net.Conn, error) {
	for {
		id, i := f.get()
		var conn net.Conn
		var err error
		if id == nil {
			conn, err = dialTLS(ctx, dialTCP, network, addr)
		} else if uconn, uerr := dialUTLS(ctx, dialTCP, network, addr, nil, id, true); uerr != nil {
			err = uerr
		} else {
			conn = uconn
		}
		if again := f.report(i, err); !again || ctx.Err() != nil {
			return conn, err
		}
	}
}

// choose chooses one of the fingerprints that have not failed. If all have, it starts
// over, and returns true. Every second time, it chooses the one that worked before.
func (f *fingerprintList) choose() (allFailed bool) {
	if f.proven >= 0 && f.current != f.proven {
		f.current = f.proven
		return false
	}
	weights := make([]uint32, len(f.list))
	left := false
	for i, p := range f.list {
		if !p.failed && i != f.proven {
			weights[i], left = p.weight, true
		}
	}
	if !left {
		for i := range f.list {
			f.list[i].failed = false
			if i != f.current {
				weights[i] = f.list[i].weight
			}
		}
	}
	f.current = sampleWeighted(weights)
	return !left
}

// tlsHello is the fingerprint that several utlsRoundTrippers share.
type tlsHello struct {
	fingerprints *fingerprintList // nil if there is only id

	mu sync.Mutex
	id *utls.ClientHelloID
	i  int // its number in fingerprints
}

func newTLSHello(id *utls.ClientHelloID, fingerprints *fingerprintList) *tlsHello {
	h := &tlsHello{fingerprints: fingerprints, id: id}
	if fingerprints != nil {
		h.id, h.i = fingerprints.get()
	}
	return h
}

// get returns the fingerprint for the next connection, and its number for report.
func (h *tlsHello) get() (*utls.ClientHelloID, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fingerprints != nil {
		if id, i := h.fingerprints.get(); i != h.i {
			h.id, h.i = id, i
		}
	}
	return h.id, h.i
}

// report records the result of a connection with fingerprint i, and returns err. When
// a randomized fingerprint, which id holds with its seed, has worked, all later
// connections have the same, as those of a browser.
func (h *tlsHello) report(i int, id *utls.ClientHelloID, err error) error {
	h.mu.Lock()
	if err == nil && i == h.i {
		h.id = id
	}
	h.mu.Unlock()
	if h.fingerprints != nil {
		h.fingerprints.report(i, err)
	}
	return err
}

// answered records an answer over a connection with fingerprint i.
func (h *tlsHello) answered(i int) {
	if h.fingerprints != nil {
		h.fingerprints.worked(i)
	}
}
