package client

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

// Defaults of a Resolver and a TunnelServer. A program does not need them to connect: 0
// or an empty text means the default.
const (
	// DefaultFingerprints is the default of Resolver.Fingerprints.
	DefaultFingerprints = "4*random,4*Chrome_133,2*Chrome_131,3*Firefox_120"

	// DefaultMaxQnameLen is the default of TunnelServer.MaxQnameLen, but 253 with
	// DnsttCompat. Do not make it larger: many resolvers drop queries with names of more
	// than 101 characters, and then the client does not work at all. The names have at
	// most 100, because this also counts the length of the first label.
	// DefaultMaxQnameLen goes away in v0.5, with TunnelServer.MaxQnameLen.
	DefaultMaxQnameLen = 101

	// DefaultClientIDSize is the size that the client tries first if
	// TunnelServer.ClientIDSize is not set. A server that does not understand it answers
	// without data. Then the client uses 2 bytes, the default before v0.3.0. After two
	// connections in a row with 2 bytes, the tunnel begins with them.
	//
	// Deprecated: It goes away in v0.5, with TunnelServer.ClientIDSize.
	DefaultClientIDSize = turbotunnel.DefaultClientIDSize
)

// minMTU is the least room for data in a query with which the tunnel works.
const minMTU = 25

// noFingerprint is the name of the TLS of Go in a list of fingerprints.
const noFingerprint = "none"

// FingerprintNames returns the names that Resolver.Fingerprints can contain.
func FingerprintNames() []string {
	names := []string{noFingerprint}
	for _, entry := range utlsClientHelloIDMap {
		names = append(names, entry.Label)
	}
	return names
}

// begin checks the settings for the first of the Initiate* steps, which each check what they
// use, and logs which of them have no effect or a bad one. shareLink does the same for the
// other ways to connect.
func (t *Tunnel) begin() error {
	t.mu.Lock()
	t.applyDefaults()
	t.memory.set(t.Resolvers)
	t.memory.changeDomains(t.TunnelServer.domains())
	err := t.checkResolver()
	if err == nil && len(t.TunnelServer.Domains) > 0 {
		err = errors.New("Domains is only for Connect, Dial, Serve and ListenAndServe")
	}
	var warnings []string
	if err == nil {
		warnings = t.newWarnings(t.warnings(false))
	}
	t.mu.Unlock() // a log hook of the program may use t
	for _, w := range warnings {
		log.Warn(w)
	}
	return err
}

// newWarnings returns those of the warnings that were not logged when the tunnel connected
// before. The caller holds t.mu.
func (t *Tunnel) newWarnings(warnings []string) []string {
	logged := t.warned
	t.warned = warnings
	return slices.DeleteFunc(slices.Clone(warnings), func(w string) bool { return slices.Contains(logged, w) })
}

// copySettings returns a tunnel with the same settings. What t has learned about resolvers
// stays there, so that it is not forgotten when the tunnel starts again. The caller holds
// t.mu.
func (t *Tunnel) copySettings() *Tunnel {
	c := &Tunnel{
		Resolver:             t.Resolver,
		Resolvers:            slices.Clone(t.Resolvers),
		TunnelServer:         t.TunnelServer,
		OnState:              t.OnState,
		OnResolverState:      t.OnResolverState,
		Logger:               t.Logger,
		IdleTimeout:          t.IdleTimeout,
		KeepAlive:            t.KeepAlive,
		OpenStreamTimeout:    t.OpenStreamTimeout,
		MaxStreams:           t.MaxStreams,
		ReconnectMinDelay:    t.ReconnectMinDelay,
		ReconnectMaxDelay:    t.ReconnectMaxDelay,
		SessionCheckInterval: t.SessionCheckInterval,
		HandshakeTimeout:     t.HandshakeTimeout,
		PacketQueueSize:      t.PacketQueueSize,
		KCPWindowSize:        t.KCPWindowSize,
		QueueOverflowMode:    t.QueueOverflowMode,
		MaxSessionBuffer:     t.MaxSessionBuffer,
		MaxStreamBuffer:      t.MaxStreamBuffer,
		original:             t,
	}
	c.TunnelServer.MTU = t.mtuLimit()
	c.TunnelServer.Domains = slices.Clone(t.TunnelServer.Domains)
	return c
}

// slogLogger returns the logger for Connect, Dial and Serve.
func (t *Tunnel) slogLogger() logger {
	return slogLogger{t.Logger, t.TunnelServer.domains()[0].String()}
}

// check returns an error for a setting that can never work, or that would do something else
// than it says. A negative number that has always been taken as the default or as no limit
// is not an error. The caller of this and the next methods holds t.mu.
func (t *Tunnel) check() error {
	if err := t.checkDomains(); err != nil {
		return err
	}
	for _, check := range []func() error{t.checkResolver, t.checkDNS, t.checkNoise, t.checkSmux} {
		if err := check(); err != nil {
			return err
		}
	}
	return cmp.Or(notNegative("OpenStreamTimeout", t.OpenStreamTimeout), notNegative("SessionCheckInterval", t.SessionCheckInterval))
}

func (t *Tunnel) checkDomains() error {
	if err := t.TunnelServer.checkDomains(); err != nil {
		return err
	}
	if _, err := t.mtu(t.TunnelServer.longest(), 0); err != nil {
		if len(t.TunnelServer.Domains) > 0 {
			err = fmt.Errorf("the domain %s: %w", t.TunnelServer.longest(), err)
		}
		return err
	}
	return nil
}

// checkResolver is check for InitiateResolverConnection. It does not look at the
// TunnelServer: programs use this step alone to test a resolver.
func (t *Tunnel) checkResolver() error {
	if len(t.Resolvers) == 0 {
		if err := t.Resolver.checkConnection(); err != nil {
			return err
		}
	} else if !reflect.ValueOf(t.Resolver).IsZero() {
		return errors.New("Resolver has no effect with Resolvers; set only one of them")
	}
	if err := checkResolvers(t.Resolvers); err != nil {
		return err
	}
	return t.checkQueues()
}

func checkResolvers(resolvers []Resolver) error {
	for i, r := range resolvers {
		if err := r.checkConnection(); err != nil {
			return fmt.Errorf("Resolvers[%d]: %w", i, err)
		}
	}
	return nil
}

// checkDNS is check for InitiateDNSPacketConn.
func (t *Tunnel) checkDNS() error {
	if _, err := t.TunnelServer.rrType(); err != nil {
		return fmt.Errorf("invalid RecordType: %w", err)
	}
	return t.checkQueues()
}

func (t *Tunnel) checkQueues() error {
	if _, err := t.parseQueueOverflowMode(); err != nil {
		return fmt.Errorf("invalid QueueOverflowMode: %w", err)
	}
	return nil
}

// checkNoise is check for InitiateNoiseChannel.
func (t *Tunnel) checkNoise() error {
	if _, err := t.TunnelServer.decodePubKey(); err != nil {
		return fmt.Errorf("invalid PubKey: %w", err)
	}
	return notNegative("HandshakeTimeout", t.HandshakeTimeout)
}

// checkSmux is check for InitiateSmuxSession.
func (t *Tunnel) checkSmux() error {
	if keepAlive, idleTimeout := t.effectiveKeepAlive(), t.effectiveIdleTimeout(); keepAlive > idleTimeout {
		return fmt.Errorf("KeepAlive (%v) must not be longer than IdleTimeout (%v)", keepAlive, idleTimeout)
	}
	return cmp.Or(notNegative("KeepAlive", t.KeepAlive), t.checkBuffers())
}

// checkBuffers returns an error for a MaxStreamBuffer that would not hold, and for a
// MaxSessionBuffer that a single paused download can fill.
func (t *Tunnel) checkBuffers() error {
	session, stream := t.effectiveBuffers()
	switch {
	case stream < minStreamBuffer:
		return fmt.Errorf("MaxStreamBuffer (%d bytes) must be at least %d, or 0 for the default", stream, minStreamBuffer)
	case session/2 < stream:
		return fmt.Errorf("MaxSessionBuffer (%d bytes) must be at least twice MaxStreamBuffer (%d), or one paused download stops all others", session, stream)
	case session > math.MaxInt32:
		return fmt.Errorf("MaxSessionBuffer (%d bytes) must be at most %d", session, math.MaxInt32)
	}
	return nil
}

func notNegative(name string, value time.Duration) error {
	if value < 0 {
		return fmt.Errorf("%s (%v) must not be negative", name, value)
	}
	return nil
}

// checkDomain returns an error if there is no domain, or for a mistake in the input, such as
// a line break at the end. All other names can work, also unusual ones and the root ".",
// which has no labels.
func checkDomain(domain dns.Name) error {
	name := string(bytes.Join(domain, []byte(".")))
	switch {
	case domain == nil:
		return errors.New("the domain is missing")
	case strings.TrimSpace(name) != name, strings.ContainsFunc(name, unicode.IsControl):
		return errors.New("the domain has a space at one end, or a control character")
	case strings.Contains(name, "://"):
		return errors.New("a URL is not a domain")
	}
	return nil
}

// rrType returns the DNS RR type for downstream data. dnstt knows only TXT.
func (ts *TunnelServer) rrType() (uint16, error) {
	name := strings.TrimSpace(ts.RecordType)
	if ts.DnsttCompat || name == "" {
		return dns.RRTypeTXT, nil
	}
	return dns.ParseRecordType(name)
}

func (t *Tunnel) parseQueueOverflowMode() (turbotunnel.QueueOverflowMode, error) {
	return turbotunnel.ParseQueueOverflowMode(strings.TrimSpace(string(t.QueueOverflowMode)))
}

// warnings returns what the user should know about settings that are allowed. serve is as for
// check. The caller holds t.mu.
func (t *Tunnel) warnings(serve bool) []string {
	var list []string
	ts := &t.TunnelServer
	if name := strings.TrimSpace(ts.RecordType); ts.DnsttCompat && name != "" && !strings.EqualFold(name, "txt") {
		list = append(list, fmt.Sprintf("DnsttCompat works only with the record type txt; ignoring RecordType %s", ts.RecordType))
	}
	if ts.RPS > 0 && ts.RPS < 5 {
		list = append(list, fmt.Sprintf("RPS (%g) is very low: even small requests can take many seconds or fail", ts.RPS))
	}
	if serve && t.ReconnectMaxDelay > 0 && t.ReconnectMaxDelay < t.ReconnectMinDelay {
		list = append(list, fmt.Sprintf("ReconnectMaxDelay (%v) is less than ReconnectMinDelay (%v); using %[2]v for both", t.ReconnectMaxDelay, t.ReconnectMinDelay))
	}
	if window := t.wantedKCPWindowSize(); window > kcpcheck.MaxWindow {
		list = append(list, fmt.Sprintf("a KCP window of %d packets is more than KCP can use; using %d", window, kcpcheck.MaxWindow))
	}
	if window, queue := t.effectiveKCPWindowSize(), t.effectivePacketQueueSize(); window > queue && t.effectiveQueueOverflowMode() == turbotunnel.QueueOverflowDrop {
		list = append(list, fmt.Sprintf("KCPWindowSize (%d) is more than PacketQueueSize (%d): packets that do not fit into the queue are lost, and sent again", window, queue))
	}
	list = append(list, ts.domainWarnings()...)
	seen := make(map[resolverKey]bool)
	for _, r := range t.resolvers() {
		if key := r.key(""); r.Open == nil {
			if seen[key] {
				list = append(list, fmt.Sprintf("the resolver %s is in the list twice; using it once", r.name()))
			}
			seen[key] = true
		}
		for _, w := range r.warnings() {
			if !slices.Contains(list, w) { // often, several resolvers have the same settings
				list = append(list, w)
			}
		}
	}
	return list
}

// manyResolvers returns the resolvers for a manyConn, or none if a single one with a single domain needs none.
func (t *Tunnel) manyResolvers() []Resolver {
	if len(t.TunnelServer.Domains) > 0 {
		return t.resolvers()
	}
	return t.Resolvers
}

// resolvers returns all resolvers of the tunnel.
func (t *Tunnel) resolvers() []Resolver {
	if len(t.Resolvers) > 0 {
		return t.Resolvers
	}
	return []Resolver{t.Resolver}
}

func (r Resolver) warnings() (list []string) {
	if r.RPS > 0 && r.RPS < 5 {
		list = append(list, fmt.Sprintf("Resolver.RPS (%g) is very low: with no other resolver, even small requests can take many seconds or fail", r.RPS))
	}
	if r.ResolverType != ResolverTypeUDP {
		return list
	}
	if n := r.UDPQueriesPerSocket; r.UDPSharedSocket && n != 0 && n != 1 && n != DefaultUDPQueriesPerSocket {
		list = append(list, "UDPQueriesPerSocket has no effect with UDPSharedSocket")
	}
	if r.UDPAcceptErrors && r.UDPSharedSocket {
		list = append(list, "UDPAcceptErrors has no effect with UDPSharedSocket")
	} else if r.UDPAcceptErrors {
		list = append(list, "UDPAcceptErrors turns the filter for forged responses off: the first response counts, whatever it is, so the tunnel may fail where a network injects responses")
	}
	return list
}

// logSettings logs the settings that are in use, with the defaults filled in. The address
// of the resolver may contain a password, so it is not among them.
func (t *Tunnel) logSettings(logf func(format string, args ...any)) {
	t.mu.Lock() // another call may fill in the defaults
	ts := &t.TunnelServer
	recordType := strings.ToLower(strings.TrimSpace(ts.RecordType))
	if ts.DnsttCompat || recordType == "" {
		recordType = "txt"
	}
	idSize := "auto"
	if longest := ts.longest(); !ts.findsIDSize(longest) {
		idSize = fmt.Sprint(ts.wireConfig(longest).ClientIDSize)
	}
	limit := func(rps float64) string {
		if !(rps > 0) { // also NaN
			rps = 0
		}
		return fmt.Sprintf("%g", rps)
	}
	var limits []string // one for all resolvers, if it is the same
	for _, r := range t.resolvers() {
		limits = append(limits, limit(r.RPS))
	}
	if len(slices.Compact(slices.Clone(limits))) == 1 {
		limits = limits[:1]
	}
	line := fmt.Sprintf("settings: RecordType=%s DnsttCompat=%t ClientIDSize=%s MaxQnameLen=%d MaxNumLabels=%d RPS=%s Resolver.RPS=%s",
		recordType, ts.DnsttCompat, idSize, ts.effectiveMaxQnameLen(), max(ts.MaxNumLabels, 0), limit(ts.RPS), strings.Join(limits, ","))
	line += fmt.Sprintf(" IdleTimeout=%v KeepAlive=%v OpenStreamTimeout=%v MaxStreams=%d ReconnectMinDelay=%v ReconnectMaxDelay=%v SessionCheckInterval=%v HandshakeTimeout=%v",
		t.effectiveIdleTimeout(), t.effectiveKeepAlive(), t.OpenStreamTimeout, max(t.MaxStreams, 0), t.ReconnectMinDelay, t.effectiveReconnectMaxDelay(), t.SessionCheckInterval, t.HandshakeTimeout)
	line += fmt.Sprintf(" PacketQueueSize=%d KCPWindowSize=%d QueueOverflowMode=%s",
		t.effectivePacketQueueSize(), t.effectiveKCPWindowSize(), t.effectiveQueueOverflowMode())
	if t.MaxSessionBuffer != 0 || t.MaxStreamBuffer != 0 { // the program has no flags for them
		session, stream := t.effectiveBuffers()
		line += fmt.Sprintf(" MaxSessionBuffer=%d MaxStreamBuffer=%d", session, stream)
	}
	var logged []string
	for _, r := range t.resolvers() {
		if s := r.settings(); !slices.Contains(logged, s) { // often, several resolvers have the same
			logged = append(logged, s)
		}
	}
	line += strings.Join(logged, "")
	t.mu.Unlock() // a log hook of the program may use t
	logf("%s", line)
}

// settings is the part of logSettings about r.
func (r Resolver) settings() string {
	if r.Open == nil { // otherwise, the other fields are not used
		r = r.withDefaults()
	}
	switch {
	case r.ResolverType == ResolverTypeUDP:
		return fmt.Sprintf(" UDPWorkers=%d UDPTimeout=%v UDPSharedSocket=%t UDPQueriesPerSocket=%d UDPAcceptErrors=%t",
			r.UDPWorkers, r.UDPTimeout, r.UDPSharedSocket, r.UDPQueriesPerSocket, r.UDPAcceptErrors)
	case r.ResolverType != ResolverTypeTCP && r.Fingerprints != "" && (r.RoundTripper == nil || r.ResolverType != ResolverTypeDOH):
		return " Fingerprints=" + r.Fingerprints
	}
	return ""
}

// withDefaults returns r with the defaults filled in. Fingerprints is empty in it only if
// UTLSClientHelloID is to be used.
func (r Resolver) withDefaults() Resolver {
	if r.Fingerprints == "" {
		if r.UTLSClientHelloID == nil {
			r.Fingerprints = DefaultFingerprints
		} else if isGoTLS(r.UTLSClientHelloID) {
			r.Fingerprints = noFingerprint
		}
	}
	r.UDPWorkers = positiveOr(r.UDPWorkers, DefaultUDPWorkers)
	r.UDPTimeout = positiveOr(r.UDPTimeout, DefaultUDPResponseTimeout)
	if r.UDPQueriesPerSocket == 0 {
		r.UDPQueriesPerSocket = DefaultUDPQueriesPerSocket
	}
	return r
}

// positiveOr returns v, or the default if v is 0 or negative.
func positiveOr[T int | time.Duration](v, def T) T {
	if v > 0 {
		return v
	}
	return def
}

// maxData returns how many bytes of data to put into a packet if KCP has packets of mtu bytes. If
// they fill a query, it is one byte less, for a filler. Packets with acknowledgements keep their
// size: with the default settings, two of them often just fit. If there is only little data, as
// with a MaxQnameLen of 61, a byte less would make uploads much slower.
func (t *Tunnel) maxData(domain dns.Name, mtu int) int {
	const enough = 8
	data := mtu - kcp.IKCP_OVERHEAD
	wireConfig := t.TunnelServer.wireConfig(domain)
	if !wireConfig.IsDnstt() && mtu == t.TunnelServer.nameMTU(domain, wireConfig) && data > enough {
		data--
	}
	return data
}

// mtu returns how many bytes KCP can put into a query for a name below domain: as many as
// fit, but not more than TunnelServer.MTU and most, if they are above 0. The caller holds
// t.mu.
func (t *Tunnel) mtu(domain dns.Name, most int) (int, error) {
	return t.mtuWith(t.TunnelServer.wireConfig(domain), domain, most)
}

// mtuWith is mtu for another WireConfig.
func (t *Tunnel) mtuWith(wireConfig turbotunnel.WireConfig, domain dns.Name, most int) (int, error) {
	ts := &t.TunnelServer
	mtu := ts.nameMTU(domain, wireConfig)
	if mtu < minMTU {
		return 0, fmt.Errorf("MTU %d is too small (minimum %d); try %s", mtu, minMTU, ts.moreRoom(domain, mtu))
	}
	for _, limit := range []int{most, t.mtuLimit()} {
		if limit <= 0 {
			continue
		}
		if limit < minMTU {
			return 0, fmt.Errorf("MTU (%d) must be at least %d, or 0 for as much as fits", limit, minMTU)
		}
		mtu = min(mtu, limit)
	}
	return mtu, nil
}

// shortIDMTU returns the mtu for ClientIDs of oldClientIDSize if a session should begin with them, or 0. That is so when the client
// chooses the size and a query has room for less than fewData bytes beside a longer ID. With names of 60 characters, it is 1 to 5, and
// 2 bytes more save up to two thirds of the queries. The price is that a shorter ID is shared by chance or guessed more easily.
// The caller holds t.mu, or t is the copy of a link.
func (t *Tunnel) shortIDMTU(domain dns.Name) int {
	const fewData = 6
	ts := &t.TunnelServer
	if !ts.findsIDSize(domain) || ts.nameMTU(domain, ts.wireConfig(domain))-kcp.IKCP_OVERHEAD >= fewData || cmp.Or(t.original, t).idMemory.refuse.Load() {
		return 0
	}
	long, err := t.mtu(domain, 0)
	if err != nil {
		return 0
	}
	short, err := t.mtuWith(turbotunnel.WireConfig{ClientIDSize: oldClientIDSize}, domain, 0)
	if err != nil || short <= long { // because of TunnelServer.MTU
		return 0
	}
	return short
}

// moreRoom returns which settings can give names below domain enough room, instead of mtu: each of
// them alone, or if none is enough, those that help together.
func (ts *TunnelServer) moreRoom(domain dns.Name, mtu int) string {
	list := func(least int, separator string) string {
		var changes []string
		add := func(domain dns.Name, maxQnameLen, maxNumLabels, idSize int, format string, args ...any) {
			other := *ts
			other.MaxQnameLen, other.MaxNumLabels, other.ClientIDSize = maxQnameLen, maxNumLabels, idSize
			if other.nameMTU(domain, other.wireConfig(domain)) >= least {
				changes = append(changes, fmt.Sprintf(format, args...))
			}
		}
		shortest := dns.Name{[]byte("a"), []byte("bc")}
		add(shortest, ts.MaxQnameLen, ts.MaxNumLabels, ts.ClientIDSize, "using a shorter domain")
		add(domain, 253, ts.MaxNumLabels, ts.ClientIDSize, "increasing MaxQnameLen (currently %d)", ts.effectiveMaxQnameLen())
		add(domain, ts.MaxQnameLen, 0, ts.ClientIDSize, "increasing MaxNumLabels (currently %d)", ts.MaxNumLabels)
		// Servers do not accept a smaller one by default.
		add(domain, ts.MaxQnameLen, ts.MaxNumLabels, oldClientIDSize, "decreasing ClientIDSize (currently %d)", ts.ClientIDSize)
		return strings.Join(changes, separator)
	}
	return cmp.Or(list(minMTU, " or "), list(mtu+1, " and "))
}

// mtuLimit returns TunnelServer.MTU as the program has set it. InitiateKCPConn replaces it
// by the MTU in use, which must not be the limit when other settings have changed.
func (t *Tunnel) mtuLimit() int {
	if t.TunnelServer.MTU == t.usedMTU {
		return t.setMTU
	}
	return t.TunnelServer.MTU
}

// tlsFingerprint returns the fingerprints for connections to the DoT or DoH resolver r, which
// has its defaults filled in: a list, or a single one. If both are nil, it is the TLS of Go.
func (r Resolver) tlsFingerprint(o connectOptions) (*fingerprintList, *utls.ClientHelloID, error) {
	if r.Fingerprints == "" {
		return nil, r.UTLSClientHelloID, nil
	}
	listFor := o.fingerprints
	if listFor == nil { // PacketConn outside of a tunnel
		listFor = func(_, spec string, _ logger) (*fingerprintList, error) { return newFingerprintList(spec) }
	}
	list, err := listFor(r.ResolverAddr, r.Fingerprints, o.forgedStats.logger())
	if err != nil {
		return nil, nil, fmt.Errorf("invalid Fingerprints: %w", err)
	}
	if list.onlyGoTLS() {
		return nil, nil, nil
	}
	return list, nil, nil
}

// fingerprintList returns the list for the resolver at addr. A new connection to the same
// resolver keeps the name of the fingerprint that has worked.
func (t *Tunnel) fingerprintList(addr, spec string, log logger) (*fingerprintList, error) {
	if t.original != nil {
		return t.original.fingerprintList(addr, spec, log)
	}
	key := [2]string{addr, spec}
	t.mu.Lock()
	list, known := t.fingerprints[key]
	var err error
	if !known {
		if list, err = newFingerprintList(spec); err == nil {
			if t.fingerprints == nil {
				t.fingerprints = make(map[[2]string]*fingerprintList)
			}
			t.fingerprints[key] = list
			list.log = log
		}
	}
	t.mu.Unlock()
	if err == nil && !known && !list.onlyGoTLS() {
		log.Infof("TLS fingerprint %s", list)
	}
	return list, err
}

// isGoTLS reports whether id stands for the TLS of Go, as SampleUTLSDistribution returns it
// for "none".
func isGoTLS(id *utls.ClientHelloID) bool { return id.Client == utls.HelloGolang.Client }
