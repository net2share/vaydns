package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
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

	// While TCP does not work for a resolver that needs it for large data, the data can wait for another one of the client, but not
	// if that has failed: then the session would end. It has probably failed if its last fewFullSize questions are more than
	// fullSizeGone old and the client has asked manySmall others since then. An idle client asks both of them rarely, and after an
	// outage, both begin again. One that has failed can still get a question now and then.
	fewFullSize  = 4
	fullSizeGone = 2 * time.Second
	manySmall    = 16

	// How often to try TCP again then, for all networks of the client together, because a try can get lost. The first try of each
	// network does not wait for that.
	lastWayTryTime = 2 * time.Second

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

	// How long after the last attempt an answer without other data has the segment that is
	// missing at the client, see missing. After fastAttempts, it is slowPace.
	missingPace  = 200 * time.Millisecond
	slowPace     = time.Second
	fastAttempts = 12

	// How many segments to keep for that for each client.
	maxLost = 16

	// How often to measure the round trip of a client.
	roundTripTime = 5 * time.Second

	// If a client asks nothing for longer than clientOutage, or does not acknowledge anything although something waits for
	// that, the network or its resolver has probably failed, see skipOutage. That counts for oldTime, because the times of KCP begin again after 49 days.
	clientOutage = 5 * time.Second
	oldTime      = 10 * time.Minute

	// How many clients to remember at most, and for each of them how many networks of resolvers. A
	// large resolver asks from several.
	maxPaths    = 1 << 14
	maxNetworks = 32

	// How long get uses a client in clientPaths.recent. In this time, there must not be enough new
	// clients to fill the table, or it would forget one that is there.
	recentPathTime = 100 * time.Millisecond
)

// clientPath is what we know about the way from a client to us. A resolver such as
// BIND 9.16 usually accepts full-size responses, but only small ones after a loss.
type clientPath struct {
	networks []clientNetwork            // the oldest one first
	small    float64                    // about the part of the questions that were new and for smaller ones, see small
	asked    uint32                     // how many new questions for smaller responses there were
	fullSize [fewFullSize]fullSizeQuery // the last ones for full-size ones, the oldest first
	overTCP  time.Time                  // the last query over TCP that came in time; zero if TCP does not work
	tried    time.Time                  // when we last tried whether it works
	trying   bool                       // whether no query has come over TCP since then
	triedNew time.Time                  // when we last tried it for a network that had not used it, or zero if a query came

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

	una    uint32                  // the first segment that the client has not confirmed
	lost   []lostSegment           // those from una on that were sent again, in order
	latest [kcp.IKCP_OVERHEAD]byte // the header of the last segment that was sent

	queried time.Time // when the last question came
	waits   time.Time // since when a segment waits for its acknowledgement, or when the last new one came if that is later
	acked   uint32    // the time of KCP in the newest acknowledgement
	back    time.Time // when the last outage was over, or zero
	backAt  uint32    // the same in the time of KCP
}

// fullSizeQuery is a query of a client for a full-size response.
type fullSizeQuery struct {
	time  time.Time
	asked uint32 // clientPath.asked at that time
}

// lostSegment is a KCP segment that was sent more than once, because it seems to be lost.
type lostSegment struct {
	sn   uint32
	data []byte    // with its header
	sent time.Time // the last time
}

// clientNetwork is what we know about a network that the queries of a client come from. A client can
// use several resolvers at the same time, and one that accepts only small responses must not seem to
// repeat the queries of another one.
type clientNetwork struct {
	prefix   netip.Prefix
	fullSize time.Time // the last query for a full-size response

	// The truncated responses since the last query over TCP, the first of them, and when TCP has stopped.
	truncated               int
	firstTruncated, stopped time.Time
}

// of returns what we know about the network of a resolver, or nil.
func (path *clientPath) of(addr net.Addr) *clientNetwork {
	prefix := networkOf(addr)
	if i := slices.IndexFunc(path.networks, func(n clientNetwork) bool { return n.prefix == prefix }); i >= 0 {
		return &path.networks[i]
	}
	return nil
}

// refresh returns the same, or a new one, and makes it the latest one, which is forgotten last.
func (path *clientPath) refresh(addr net.Addr) *clientNetwork {
	network := clientNetwork{prefix: networkOf(addr)}
	last := len(path.networks) - 1
	if last >= 0 && path.networks[last].prefix == network.prefix { // nearly always
		return &path.networks[last]
	}
	if i := slices.IndexFunc(path.networks, func(n clientNetwork) bool { return n.prefix == network.prefix }); i >= 0 {
		network = path.networks[i]
		path.networks = slices.Delete(path.networks, i, i+1)
	} else if len(path.networks) == maxNetworks {
		path.networks = slices.Delete(path.networks, 0, 1)
	}
	path.networks = append(path.networks, network)
	return &path.networks[len(path.networks)-1]
}

// hasFullSize returns whether any network of the client asks for full-size responses, so that large data can go through it, and
// hasFailed whether there was one that has probably failed.
func (path *clientPath) hasFullSize(now time.Time) (has, hasFailed bool) {
	if !slices.ContainsFunc(path.networks, func(n clientNetwork) bool { return now.Sub(n.fullSize) < tcpWorksTime }) {
		return false, false
	}
	last := path.fullSize[0]
	hasFailed = now.Sub(last.time) > fullSizeGone && path.asked-last.asked >= manySmall
	return !hasFailed, hasFailed
}

type clientPaths struct {
	tcp     *tcpQueries
	mu      sync.Mutex
	clients *ttlcache.Cache[turbotunnel.ClientID, *clientPath]
	// The last client of each sendLoop. There are several calls for each query, and to look in clients
	// each time takes so long that a busy server loses more queries.
	recent [numSendLoops]recentPath
}

type recentPath struct {
	id   turbotunnel.ClientID
	path *clientPath
	at   time.Time // when it was found in clients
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
	recent, now := &p.recent[sendLoopOf(id)], time.Now()
	if recent.path != nil && recent.id == id && now.Sub(recent.at) < recentPathTime {
		f(recent.path)
		return
	}
	if item := p.clients.Get(id); item != nil {
		*recent = recentPath{id, item.Value(), now}
		f(item.Value())
		return
	}
	p.clients.DeleteExpired() // else those that have left would stay until there are maxPaths
	path := &clientPath{roundTrip: ownResponseDelay}
	p.clients.Set(id, path, ttlcache.DefaultTTL)
	f(path)
}

// query records a query, and the length of the name in it.
func (p *clientPaths) query(id turbotunnel.ClientID, nameLen int, now time.Time) {
	p.get(id, func(path *clientPath) {
		path.longestName = max(path.longestName, nameLen)
		if !path.queried.IsZero() && now.Sub(path.queried) > clientOutage {
			path.back, path.backAt = now, kcpClock.Check()
		}
		path.queried = now
	})
}

// skipOutage returns a KCP packet from a client as KCP should get it.
//
// KCP takes the time from sending data to its acknowledgement for the round trip. For what it has sent before or in an outage, that
// is as long as the outage: the data waits here for a query, and the client gets it when it is back. Then KCP would wait for up to a
// minute before it repeats what gets lost, and clients give up before. So it does not measure with anything from before the end of
// the last outage.
//
// It measures with the last acknowledgement in a packet, unless its time is in the future. So the packet gets one more, for data
// that KCP does not have any more. The client does the same, see skipLateTime there.
//
// In some outages, only the answers get lost, or the resolver goes on asking. Then questions come all the time, but no acknowledgement.
func (p *clientPaths) skipOutage(id turbotunnel.ClientID, packet []byte, now time.Time) []byte {
	p.get(id, func(path *clientPath) {
		if !kcpcheck.Exact(packet) {
			return
		}
		var ack []byte // the last one
		for seg := packet; len(seg) > 0; seg = seg[kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(seg[20:])):] {
			if seg[4] == kcp.IKCP_CMD_ACK {
				ack = seg[:kcp.IKCP_OVERHEAD]
			}
		}
		if ack == nil {
			return
		}
		ts, clock := binary.LittleEndian.Uint32(ack[8:]), kcpClock.Check()
		isNew := path.acked == 0 || int32(ts-path.acked) > 0
		if isNew {
			if !path.waits.IsZero() && now.Sub(path.waits) > clientOutage {
				path.back, path.backAt = now, clock
			}
			path.waits, path.acked = now, ts
		}
		switch {
		case !isNew && int32(clock-ts) > 1000: // the resolver repeats an old query, maybe while the client is gone
		case path.back.IsZero() || now.Sub(path.back) > oldTime || int32(ts-path.backAt) >= 0:
			return
		}
		n := len(packet)
		packet = append(packet[:n:n], ack...)
		binary.LittleEndian.PutUint32(packet[n+8:], ts+1<<30)
		binary.LittleEndian.PutUint32(packet[n+12:], binary.LittleEndian.Uint32(ack[16:])-1)
	})
	return packet
}

// longestName returns the length of the longest name that the client has sent.
func (p *clientPaths) longestName(id turbotunnel.ClientID) (n int) {
	p.get(id, func(path *clientPath) { n = path.longestName })
	if n == 0 { // the client has been forgotten
		return maxNameLen
	}
	return n
}

// full records a query from the resolver at addr for a full-size response.
func (p *clientPaths) full(id turbotunnel.ClientID, addr net.Addr, now time.Time) {
	p.get(id, func(path *clientPath) {
		path.refresh(addr).fullSize = now
		path.small -= path.small / recentQuestions
		copy(path.fullSize[:], path.fullSize[1:])
		path.fullSize[fewFullSize-1] = fullSizeQuery{now, path.asked}
	})
}

// small is for a query from the resolver at addr for a smaller response. repeated is
// whether the same question has come before, and has got an answer: after isLate, its next
// repeat counts as new, which only makes path.small larger. isLate is whether the resolver has most
// likely repeated the query, so that the answer is of no use any more, isSmall whether this client
// has got no query for more from the same network, and canUseTCP whether the resolver can ask again over
// TCP. If there were queries for more, one of this client must have come over TCP in time. That others
// with the same address use TCP is not enough: behind a DNS router, this can be another resolver.
func (p *clientPaths) small(id turbotunnel.ClientID, addr net.Addr, repeated bool, now time.Time) (isLate, isSmall, canUseTCP bool) {
	p.get(id, func(path *clientPath) {
		var fullSize time.Time
		network := path.of(addr)
		if network != nil {
			fullSize = network.fullSize
		}
		since := now.Sub(fullSize)
		if !repeated {
			path.asked++
		}
		if since >= tcpWorksTime {
			isSmall, canUseTCP = true, p.tcp.worksFor(addr)
			if hasFullSize, _ := path.hasFullSize(now); canUseTCP && network != nil && hasFullSize {
				// The data can go through another network while TCP does not work here.
				if network.truncated > 1 && now.Sub(network.firstTruncated) > noTCPDelay {
					network.truncated, network.stopped = 0, now
				}
				canUseTCP = now.Sub(network.stopped) >= clientTryTime
			}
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

// tryNew returns whether to tell the resolver at addr to use TCP although its network has not done so
// yet. If another network of the client asks for full-size responses, and a try brings no query over TCP,
// the next one is a minute later, also for another network: a large resolver asks from many, and would try
// it again and again. But if that other network has failed, only TCP can save the session.
func (p *clientPaths) tryNew(id turbotunnel.ClientID, addr net.Addr, now time.Time) (try bool) {
	p.get(id, func(path *clientPath) {
		hasFullSize, hasFailed := path.hasFullSize(now)
		since := now.Sub(path.triedNew)
		if (since >= clientTryTime || !hasFullSize) && p.tcp.shouldTry(addr) || hasFailed && p.tcp != nil && since >= lastWayTryTime {
			path.triedNew, try = now, true
		}
	})
	return try
}

// toldNetwork records a truncated response to the resolver at addr.
func (p *clientPaths) toldNetwork(id turbotunnel.ClientID, addr net.Addr, now time.Time) {
	if p.tcp != nil {
		p.tcp.tells(networkOf(addr))
	}
	p.get(id, func(path *clientPath) {
		network := path.refresh(addr)
		if network.truncated++; network.truncated == 1 {
			network.firstTruncated = now
		}
	})
}

// arrived records a query over TCP from the resolver at addr. told is the network that was told to use it for this answer, or nil. A
// large resolver has many networks, and often asks over TCP from another one. TCP works for the one that was told as well: else the
// server would never learn that, and refuse nearly all of its queries.
func (p *clientPaths) arrived(id turbotunnel.ClientID, addr net.Addr, told *netip.Prefix) {
	networks := []netip.Prefix{networkOf(addr)}
	if told != nil && told.IsValid() && *told != networks[0] && p.tcp.proves(networks[0], *told) {
		networks = append(networks, *told)
	}
	p.get(id, func(path *clientPath) {
		path.triedNew = time.Time{}
		for i := range path.networks {
			if network := &path.networks[i]; slices.Contains(networks, network.prefix) {
				network.truncated, network.stopped = 0, time.Time{}
			}
		}
	})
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
			segment := packet[:min(kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(packet[20:])), len(packet))]
			packet = packet[len(segment):]
			p.get(id, func(path *clientPath) {
				if cmd == kcp.IKCP_CMD_PUSH && path.conv != conv {
					path.conv, path.next, path.since = conv, 0, time.Time{}
					path.una, path.lost = 0, nil
				}
				if path.conv == conv {
					copy(path.latest[:], segment)
				}
				if cmd != kcp.IKCP_CMD_PUSH {
					return
				}
				repeated := &path.repeated[byte(sn)]
				if int32(sn-path.next) < 0 {
					*repeated++
					before = max(before, int(*repeated))
					path.keep(lostSegment{sn, segment, now})
					return
				}
				if int32(path.una-path.next) >= 0 { // nothing else waits
					path.waits = now
				}
				path.next, *repeated = sn+1, 0
				if now.Sub(path.since) >= roundTripTime {
					path.measured, path.sent, path.since = sn, now, now
				}
			})
		}
	}
	return before
}

// keep remembers a segment that was sent again.
func (path *clientPath) keep(segment lostSegment) {
	i, isKnown := slices.BinarySearchFunc(path.lost, segment.sn, func(l lostSegment, sn uint32) int { return int(int32(l.sn - sn)) })
	switch {
	case isKnown:
		path.lost[i] = segment
	case int32(segment.sn-path.una) >= 0 && i < maxLost: // else it has arrived, or many others come first
		path.lost = slices.Insert(path.lost[:min(len(path.lost), maxLost-1)], i, segment)
	}
}

// kcpClock is a KCP that never runs. Then Check returns the time that KCP writes into its segments,
// and does nothing else.
var kcpClock = kcp.NewKCP(0, nil)

// missing returns the payload for an answer that has nothing else, or nil: the first segment that the
// client does not have, if KCP has sent it again already. It is time for it when wait is 0 or less, because
// then the last attempt was long enough ago.
//
// Without it, everything can stop for a long time. KCP sends nothing new while its window is full, and
// waits longer after each attempt. When the round trip is long, a few losses in a row are enough for the
// client to give up. Some networks also drop answers with certain bytes. Then a segment only arrives
// when its borders are at the right places, see otherBorders, and that can take six attempts.
//
// KCP does not know of these attempts, so it does not wait longer because of them.
func (p *clientPaths) missing(id turbotunnel.ClientID, now time.Time) (payload []byte, wait time.Duration) {
	p.get(id, func(path *clientPath) {
		if len(path.lost) == 0 || path.lost[0].sn != path.una {
			return
		}
		segment, pace := path.lost[0], missingPace
		if path.repeated[byte(segment.sn)] > fastAttempts {
			pace = slowPace
		}
		wait = segment.sent.Add(pace).Sub(now)
		payload = append(binary.BigEndian.AppendUint16(nil, uint16(len(segment.data))), segment.data...)
		header := payload[2:]
		copy(header[6:8], path.latest[6:8]) // the window; an old one could stop the client
		// The client repeats this time in its acknowledgement, and KCP measures the round trip with it.
		binary.LittleEndian.PutUint32(header[8:], kcpClock.Check())
		copy(header[16:20], path.latest[16:20]) // what has arrived from the client
	})
	return payload, wait
}

// ended frees the segments that are missing at the client of a session. Its path is still of use.
func (p *clientPaths) ended(addr sessionAddr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if item := p.clients.Get(addr.clientID); item != nil && item.Value().conv == addr.conv {
		item.Value().lost = nil
	}
}

// received records a KCP packet from a client.
func (p *clientPaths) received(id turbotunnel.ClientID, packet []byte, now time.Time) {
	if len(packet) < kcp.IKCP_OVERHEAD {
		return
	}
	conv, una := binary.LittleEndian.Uint32(packet), binary.LittleEndian.Uint32(packet[16:])
	p.get(id, func(path *clientPath) {
		if path.conv == conv && int32(una-path.una) > 0 {
			path.una = una
			path.lost = slices.DeleteFunc(path.lost, func(l lostSegment) bool { return int32(l.sn-una) < 0 })
		}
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
