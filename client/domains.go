package client

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/net2share/vaydns/dns"
	"github.com/xtaci/kcp-go/v5"
)

// suffix is one of the domains of a tunnel, as a manyConn needs it.
type suffix struct {
	key  string // for resolverKey, and the text for the log
	wire []byte // as at the end of a name in a message, without the root
}

func newSuffix(domain dns.Name) *suffix {
	wire := domain.WireFormat()
	return &suffix{key: domainKey(domain), wire: wire[:len(wire)-1]}
}

// domainKey is the same for two names that differ only in the case of letters.
func domainKey(domain dns.Name) string { return strings.ToLower(domain.String()) }

// domains returns the domains of the tunnel, each of them once. It is never empty, but the only one is nil if none is set.
func (ts *TunnelServer) domains() []dns.Name {
	if len(ts.Domains) == 0 {
		return []dns.Name{ts.Addr}
	}
	var list []dns.Name
	for _, domain := range ts.Domains {
		if !slices.ContainsFunc(list, func(other dns.Name) bool { return domainKey(other) == domainKey(domain) }) {
			list = append(list, domain)
		}
	}
	return list
}

// longest returns the domain that leaves the least room for data. All packets of a session have one size, so it sets that for all.
func (ts *TunnelServer) longest() dns.Name { return longestOf(ts.domains()) }

func longestOf(domains []dns.Name) dns.Name {
	if len(domains) == 0 { // checkDomains refuses that before
		return nil
	}
	return slices.MaxFunc(domains, func(a, b dns.Name) int { return len(a.WireFormat()) - len(b.WireFormat()) })
}

// checkDomains returns an error for domains that can never work.
func (ts *TunnelServer) checkDomains() error {
	if len(ts.Domains) == 0 {
		if err := checkDomain(ts.Addr); err != nil {
			return fmt.Errorf("invalid Addr: %w", err)
		}
		return nil
	}
	if ts.Addr != nil {
		return errors.New("Addr has no effect with Domains; set only one of them")
	}
	for i, domain := range ts.Domains {
		if err := checkDomain(domain); err != nil {
			return fmt.Errorf("invalid Domains[%d]: %w", i, err)
		}
		for j, other := range ts.Domains {
			if above, ok := domain.TrimSuffix(other); ok && len(above) > 0 {
				return fmt.Errorf("invalid Domains[%d]: %s is below %s (Domains[%d]), and a server cannot have both", i, domain, other, j)
			}
		}
	}
	return nil
}

// costlyDomain is how much less data in a query, against the shortest domain of the list, is worth a warning about the longest one.
const costlyDomain = 0.15

// domainWarnings returns what the user should know about Domains. wireConfig is that of the longest one.
func (ts *TunnelServer) domainWarnings() (list []string) {
	domains := ts.domains()
	if len(domains) < len(ts.Domains) {
		list = append(list, "a domain is in the list twice; using it once")
	}
	longest := longestOf(domains)
	shortest := slices.MinFunc(domains, func(a, b dns.Name) int { return len(a.WireFormat()) - len(b.WireFormat()) })
	wireConfig := ts.wireConfig(longest)
	data := func(domain dns.Name) int { return ts.nameMTU(domain, wireConfig) - kcp.IKCP_OVERHEAD }
	most, least := data(shortest), data(longest)
	room := fmt.Sprintf("%d bytes", least)
	if least == 1 {
		room = "1 byte"
	}
	if 3*least < 2*most {
		list = append(list, fmt.Sprintf("the domain %s is too long beside %s: a query has room for only %s of data, instead of %d, so the whole tunnel is much slower, small requests too; leave it out, or use domains of about the same length", longest, shortest, room, most))
	} else if float64(least) < (1-costlyDomain)*float64(most) {
		list = append(list, fmt.Sprintf("the domain %s is long: all queries have room for only %s of data, instead of %d with %s alone, so uploads are slower; domains of about the same length are better", longest, room, most, shortest))
	}
	return list
}

// domainOf returns the one of domains that an answer is about, or domain if it is none of them. domains may be nil.
func domainOf(resp *dns.Message, domain dns.Name, domains *atomic.Pointer[[]dns.Name]) dns.Name {
	if domains != nil && len(resp.Answer) > 0 {
		for _, other := range *domains.Load() {
			if _, ok := resp.Answer[0].Name.TrimSuffix(other); ok {
				return other
			}
		}
	}
	return domain
}

// SetDomains changes the list of domains while the tunnel is in use, as SetResolvers does for the resolvers. The session and its streams go on
// if no domain is longer than the longest one that the session began with. New domains are used as soon as an answer comes through them, and one
// that is not in the list any more gets no new queries. Those that are already on their way out can still follow for a moment.
//
// A longer domain leaves less room for data than the packets of the session need. So the tunnel then closes the session, with all streams,
// and connects again by itself. OnState gets StateDisconnected with this as the reason, and then StateConnected. To avoid that, begin with
// the longest domain in the list, or with others of the same length.
//
// If no domain of the last list is in the new one, everything waits until an answer comes through one of the new ones. If none does, the session
// is lost after some time, as in any outage. Without a session, the pause before the next attempt is at most ReconnectMinDelay long now.
//
// SetDomains returns at once. An error means that the list is empty or that a domain in it can never work; then nothing has changed. It can be
// called at any time, also before the tunnel connects, and by any goroutine. It also sets the field TunnelServer.Domains and empties
// TunnelServer.Addr. It is for Connect, Dial, Serve and ListenAndServe, and not for the old steps.
func (t *Tunnel) SetDomains(domains []dns.Name) error {
	if len(domains) == 0 {
		return errors.New("there must be at least one domain")
	}
	t.mu.Lock()
	settings := t.copySettings()
	settings.TunnelServer.Addr, settings.TunnelServer.Domains = nil, slices.Clone(domains)
	if err := settings.checkDomains(); err != nil {
		t.mu.Unlock()
		return err
	}
	ts, l := settings.TunnelServer, t.link
	t.TunnelServer.Addr, t.TunnelServer.Domains = nil, ts.Domains
	wasSet := t.memory.isSet()
	if l != nil && !wasSet { // the tunnel has used one resolver for one domain so far
		t.memory.set(l.settings.resolvers())
	}
	conns := t.memory.changeDomains(ts.domains())
	var warnings []string
	if l != nil { // else they follow
		warnings = t.newWarnings(t.warnings(false))
	}
	t.mu.Unlock() // a log hook of the program may use t
	if l != nil {
		l.changed(!wasSet)
	}
	for _, w := range warnings {
		l.settings.log.Warnf("%s", w)
	}
	for _, c := range conns {
		c.update()
	}
	return nil
}

// errLongerDomain is the reason why a session ends after SetDomains.
var errLongerDomain = errors.New("a longer domain is in the list now, for which the packets of the session are too large")

// outgrown returns whether there is a domain for which the packets of the session are too large. Only run may call it, or the caller holds l.mu.
func (l *link) outgrown() bool {
	c := l.tr.dnsPacketConn
	return c != nil && len(longestOf(l.settings.ownMemory().current()).WireFormat()) > len(c.domain.WireFormat())
}

// withSuffix returns a query of ours for a name below from as one for the same name below to.
func withSuffix(p []byte, from, to *suffix) []byte {
	end := 12 // the header
	for p[end] != 0 {
		end += 1 + int(p[end])
	}
	return slices.Concat(p[:end-len(from.wire)], to.wire, p[end:])
}
