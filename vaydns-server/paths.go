package main

import (
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

const (
	// How long after a client's last query for a full-size response one for a
	// smaller response counts as repeated by the resolver.
	fullSizeTime = 2 * time.Second

	// BIND since 9.18 asks for a smaller response only when it repeats a query. BIND 9.16 does
	// it for all queries for some time after a loss, and behind a DNS router, some resolvers
	// can always do it. If at least this part of the new questions, looking back on about
	// recentQuestions, is for smaller responses, new ones are most likely not late.
	minSmall        = 0.25
	recentQuestions = 32

	// Clients up to v0.2.9 wait 500 ms for the answer to a query over UDP. When a
	// resolver has to ask again over TCP, that takes two more round trips. This is
	// how long they may take. The rest is for the way between the client and the
	// resolver, which we do not know.
	maxTCPDelay = 150 * time.Millisecond

	// If no query comes over TCP for so long after a truncated response, and after
	// another one, TCP does not work any more.
	noTCPDelay = time.Second

	// A query over TCP needs more packets that arrive than one over UDP. If fewer than
	// this part of them come in time, with a loss of about 4 % or more, a client is
	// faster with full-size responses only. This is counted over at least so much time
	// and so many truncated responses.
	minInTime  = 0.8
	countTime  = 2 * time.Second
	minCounted = 25

	// How often to try whether TCP works for a client.
	clientTryTime = time.Minute

	// How often to measure the round trip of a client.
	roundTripTime = 5 * time.Second

	// How many clients to remember at most.
	maxPaths = 1 << 14
)

// clientPath is what we know about the way from a client to us. A resolver such as
// BIND 9.16 usually accepts full-size responses, but only small ones after a loss.
type clientPath struct {
	fullSize time.Time // the last query for a full-size response
	small    float64   // about the part of the questions that were new and for smaller ones, see small
	overTCP  time.Time // the last query over TCP that came in time; zero if TCP does not work
	tried    time.Time // when we last tried whether it works
	trying   bool      // whether no query has come over TCP since then

	// The truncated responses since the last query over TCP, and the first of them.
	truncated      int
	firstTruncated time.Time

	// The truncated responses from countStart to countEnd, and the queries over TCP in
	// time for them. Some come after countEnd, which is zero before.
	told, inTime         int
	countStart, countEnd time.Time

	// The time from a response until the client's next query arrives, measured with
	// the first segment that we send in each KCP conversation, and with others later.
	roundTrip time.Duration // ownResponseDelay if it is not known
	conv      uint32
	next      uint32    // the number after the highest one of the segments
	measured  uint32    // the segment of the last measurement
	sent      time.Time // when it was sent, or zero after the measurement
	since     time.Time // the start of the last measurement

	longestName int // of the client's queries, in octets
	types       usedTypes

	repeated [256]uint8 // how often each of the last segments was sent again, by its number
}

type clientPaths struct {
	tcp     *tcpQueries
	mu      sync.Mutex
	clients *ttlcache.Cache[turbotunnel.ClientID, *clientPath]
}

func newClientPaths(tcp *tcpQueries) *clientPaths {
	return &clientPaths{tcp: tcp, clients: ttlcache.New(
		ttlcache.WithTTL[turbotunnel.ClientID, *clientPath](tcpWorksTime),
		ttlcache.WithCapacity[turbotunnel.ClientID, *clientPath](maxPaths))}
}

// get calls f with what is known about the client.
func (p *clientPaths) get(id turbotunnel.ClientID, f func(*clientPath)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if item := p.clients.Get(id); item != nil {
		f(item.Value())
		return
	}
	path := &clientPath{roundTrip: ownResponseDelay}
	p.clients.Set(id, path, ttlcache.DefaultTTL)
	f(path)
}

// query records the length of the name in a query.
func (p *clientPaths) query(id turbotunnel.ClientID, nameLen int) {
	p.get(id, func(path *clientPath) { path.longestName = max(path.longestName, nameLen) })
}

// longestName returns the length of the longest name that the client has sent.
func (p *clientPaths) longestName(id turbotunnel.ClientID) (n int) {
	p.get(id, func(path *clientPath) { n = path.longestName })
	if n == 0 { // the client has been forgotten
		return maxNameLen
	}
	return n
}

// full records a query for a full-size response.
func (p *clientPaths) full(id turbotunnel.ClientID, now time.Time) {
	p.get(id, func(path *clientPath) {
		path.fullSize = now
		path.small -= path.small / recentQuestions
	})
}

// small is for a query from the resolver at addr for a smaller response. repeated is
// whether the same question has come before, and has got an answer: after isLate, its next
// repeat counts as new, which only makes path.small larger. isLate is whether the resolver has most
// likely repeated the query, so that the answer is of no use any more, isSmall whether
// it never accepts more, and canUseTCP whether it can ask again over TCP. If it accepts
// full-size responses at other times, a query of this client must have come over TCP
// in time. That others with the same address use TCP is not enough: behind a DNS
// router, this can be another resolver.
func (p *clientPaths) small(id turbotunnel.ClientID, addr net.Addr, repeated bool, now time.Time) (isLate, isSmall, canUseTCP bool) {
	p.get(id, func(path *clientPath) {
		since := now.Sub(path.fullSize)
		if since >= tcpWorksTime {
			isSmall, canUseTCP = true, p.tcp.worksFor(addr)
			return
		}
		if path.truncated > 1 && now.Sub(path.firstTruncated) > noTCPDelay {
			path.overTCP, path.tried, path.truncated = time.Time{}, now, 0
		}
		if !repeated {
			path.small += (1 - path.small) / recentQuestions
		}
		canUseTCP = now.Sub(path.overTCP) < tcpWorksTime
		isLate = since < fullSizeTime && (repeated || !canUseTCP || path.small < minSmall)
	})
	return isLate, isSmall, canUseTCP
}

// try returns whether to find out with the present query if a client can use TCP.
func (p *clientPaths) try(id turbotunnel.ClientID, addr net.Addr, now time.Time) (try bool) {
	p.get(id, func(path *clientPath) {
		if now.Sub(path.tried) >= clientTryTime && (p.tcp.worksFor(addr) || p.tcp.shouldTry(addr)) {
			path.tried, path.trying, try = now, true, true
		}
	})
	return try
}

// toldToUseTCP records a truncated response to a client.
func (p *clientPaths) toldToUseTCP(id turbotunnel.ClientID, now time.Time) {
	p.get(id, func(path *clientPath) {
		if path.truncated++; path.truncated == 1 {
			path.firstTruncated = now
		}
		if !path.countEnd.IsZero() {
			if now.Sub(path.countEnd) <= maxTCPDelay {
				return
			}
			if float64(path.inTime) < minInTime*float64(path.told) {
				path.overTCP, path.tried, path.truncated = time.Time{}, now, 0
			}
			path.told, path.countEnd = 0, time.Time{}
		}
		if path.told++; path.told == 1 {
			path.inTime, path.countStart = 0, now
		}
		if path.told > minCounted && now.Sub(path.countStart) > countTime {
			path.countEnd = now
		}
	})
}

// overTCP records a query over TCP. truncated is when a truncated response with data
// told the resolver to use it, or nil.
func (p *clientPaths) overTCP(id turbotunnel.ClientID, now time.Time, truncated *time.Time) {
	p.get(id, func(path *clientPath) {
		if truncated == nil {
			if !path.trying {
				return
			}
			tried := path.tried
			truncated = &tried
		}
		if !path.trying && path.overTCP.IsZero() && now.Sub(path.tried) < clientTryTime {
			return // it has just been found not to work; wait for the next try
		}
		path.truncated, path.trying = 0, false
		if now.Sub(*truncated) <= maxTCPDelay {
			path.overTCP = now
			if path.countEnd.IsZero() || !truncated.After(path.countEnd) {
				path.inTime++
			}
		} else if now.Sub(path.overTCP) >= clientTryTime {
			path.overTCP, path.tried = time.Time{}, now // most take too long
		}
	})
}

// sent records the payload of a response: KCP packets with their lengths. A segment
// may be lost and sent again. Then the time counts from the first one, and the round
// trip seems longer, which does no harm. It returns how often the segment was sent before,
// and if there are several, the most of these numbers.
func (p *clientPaths) sent(id turbotunnel.ClientID, payload []byte, now time.Time) (before int) {
	for len(payload) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(payload))
		packet := payload[2:n]
		payload = payload[n:]
		for len(packet) >= kcp.IKCP_OVERHEAD {
			conv, cmd, sn := binary.LittleEndian.Uint32(packet), packet[4], binary.LittleEndian.Uint32(packet[12:])
			if cmd == kcp.IKCP_CMD_PUSH {
				p.get(id, func(path *clientPath) {
					if path.conv != conv {
						path.conv, path.next, path.since = conv, 0, time.Time{}
					}
					repeated := &path.repeated[byte(sn)]
					if int32(sn-path.next) < 0 {
						*repeated++
						before = max(before, int(*repeated))
						return
					}
					path.next, *repeated = sn+1, 0
					if now.Sub(path.since) >= roundTripTime {
						path.measured, path.sent, path.since = sn, now, now
					}
				})
			}
			packet = packet[min(kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(packet[20:])), len(packet)):]
		}
	}
	return before
}

// received records a KCP packet from a client.
func (p *clientPaths) received(id turbotunnel.ClientID, packet []byte, now time.Time) {
	if len(packet) < kcp.IKCP_OVERHEAD {
		return
	}
	conv, una := binary.LittleEndian.Uint32(packet), binary.LittleEndian.Uint32(packet[16:])
	p.get(id, func(path *clientPath) {
		if path.conv == conv && !path.sent.IsZero() && int32(una-path.measured) > 0 {
			path.roundTrip, path.sent = min(now.Sub(path.sent), ownResponseDelay), time.Time{}
		}
	})
}

// roundTrip returns the round trip time of a client, up to ownResponseDelay.
func (p *clientPaths) roundTrip(id turbotunnel.ClientID) (rtt time.Duration) {
	p.get(id, func(path *clientPath) { rtt = path.roundTrip })
	return rtt
}

// nameBased returns whether an answer holds its data in one name, so that it is not
// much larger than a small response.
func nameBased(recordType uint16) bool {
	switch recordType {
	case dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypeMX, dns.RRTypeSRV, dns.RRTypePTR:
		return true
	}
	return false
}
