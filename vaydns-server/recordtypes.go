package main

import (
	"encoding/binary"
	"hash/maphash"
	"slices"
	"strconv"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/recordtype"
	"github.com/net2share/vaydns/turbotunnel"
)

// allTypes is the value of recordType with which the server answers every type, each query with the
// one that it asks for.
const allTypes = 0

// typeNames are the types that a server can answer. "private" stands for all types for private use.
var typeNames = []struct {
	name   string
	rrType uint16
}{
	{"txt", dns.RRTypeTXT}, {"null", dns.RRTypeNULL}, {"caa", dns.RRTypeCAA}, {"private", dns.RRTypePRIVATE}, {"https", dns.RRTypeHTTPS},
	{"aaaa", dns.RRTypeAAAA}, {"a", dns.RRTypeA},
	{"cname", dns.RRTypeCNAME}, {"ns", dns.RRTypeNS}, {"mx", dns.RRTypeMX}, {"srv", dns.RRTypeSRV}, {"ptr", dns.RRTypePTR},
}

// formOf returns the type of typeNames whose records have the same form.
func formOf(rrType uint16) uint16 {
	if recordtype.IsPrivate(rrType) {
		return dns.RRTypePRIVATE
	}
	return rrType
}

// typeName returns the value of -record-type for a type.
func typeName(rrType uint16) string {
	for _, t := range typeNames {
		if t.rrType == rrType {
			return t.name
		}
	}
	return strconv.Itoa(int(rrType))
}

var allForms = func() (forms []uint16) {
	for _, t := range typeNames {
		forms = append(forms, t.rrType)
	}
	return forms
}()

// servedForms returns the types that the server answers, one for each form.
func servedForms() []uint16 {
	if recordType != allTypes {
		return []uint16{formOf(recordType)}
	}
	return allForms
}

// isServed returns whether the server answers a type, if there is enough room for it.
func isServed(rrType uint16) bool {
	if recordType != allTypes {
		return rrType == recordType
	}
	return slices.Contains(allForms, formOf(rrType))
}

// sizeGroup returns the same type for all that have the same size of packets on a server for all types.
// Those with raw data differ by a few bytes only, and take the least of them: then a client can use
// several of them in one session. KCP never cuts a packet again, so with sizes of their own, a packet
// for one type would never fit into another one, and the session would end.
func sizeGroup(rrType uint16) uint16 {
	switch {
	case nameBased(rrType):
		return dns.RRTypeCNAME
	case rrType == dns.RRTypeA, rrType == dns.RRTypeAAAA:
		return rrType
	}
	return dns.RRTypeTXT
}

// typeClass is a sizeGroup, but NS has one of its own. The order is that of the trust in a query with
// this type. Resolvers ask for the whole name of a client, or for the ends of longer ones, with type A, and
// for the ends also with NS. With some, these are nearly half of all queries. For an HTTPS record, a
// resolver may ask for A and AAAA of the same name after it: https://www.rfc-editor.org/rfc/rfc9460#section-4.2
type typeClass int

const (
	classA typeClass = iota
	classNS
	classAAAA
	className  // CNAME and others with the data in a name
	classLarge // TXT and others with raw data
	numClasses
)

func classOf(rrType uint16) typeClass {
	switch {
	case rrType == dns.RRTypeA:
		return classA
	case rrType == dns.RRTypeNS:
		return classNS
	case rrType == dns.RRTypeAAAA:
		return classAAAA
	case nameBased(rrType):
		return className
	}
	return classLarge
}

// sizeGroup returns the sizeGroup of the types in a class.
func (c typeClass) sizeGroup() uint16 {
	return [numClasses]uint16{dns.RRTypeA, dns.RRTypeCNAME, dns.RRTypeAAAA, dns.RRTypeCNAME, dns.RRTypeTXT}[c]
}

const (
	// So many different questions show that a class is not only from somebody else. One or two queries
	// can be from anybody who has seen the names of a client: a resolver, or a program that asks again
	// for all names that it sees. And a client with type A or NS sends so many within its first round
	// trips, so it does not wait long for the server to believe it.
	sureQuestions = 3

	// How long after these questions, and after the last one of a higher class, a client with type A or NS
	// begins to count. Behind some resolvers, clients with other types look the same until then: the whole
	// name comes with type A first, and with their own type about one round trip later, unless that query
	// gets lost. A round trip to a distant resolver takes up to about 400 ms.
	sureTime = 600 * time.Millisecond

	// A class needs one of so many questions. The real one has about half of them behind a resolver that
	// asks for each name with type A too, and less when more of its queries get lost.
	minShare = 8

	// When only one class comes for so many questions and so long, it is the real one, and all others are
	// forgotten. So whatever somebody else has sent, the client goes on soon after that has ended. Behind
	// a resolver that asks for each name with type A too, so many queries in a row hardly ever get lost.
	aloneQuestions = 8
	aloneTime      = 3 * time.Second

	// How long the packets of a client must still fit into the answers of a class after its last query
	// that counted. KCP never cuts a packet again, so one that does not fit would end the session.
	sizeTime = 10 * time.Second

	// After so much silence, the ClientID can belong to another client.
	forgetTypesTime = time.Minute
)

// usedTypes is what is known about the types of a client.
type usedTypes struct {
	classes [numClasses]struct {
		questions int       // different ones
		seen      [4]uint32 // hashes of the last ones
		sure      time.Time // when there were sureQuestions of them, or the last one of a higher class after that
		counted   time.Time // the last query that counted

		// The number of a segment of KCP that was sent in an answer of this class, and not again
		// since. When the client acknowledges it, answers of this class have reached it: the class
		// is confirmed. The answers of a resolver to its own queries never get to the client.
		conv, segment uint32
		waits         bool
		confirmed     time.Time // the last time, or zero
	}
	last time.Time // the last query

	// The class of the last query, and since when, and for how many questions, no other one has come.
	alone          typeClass
	aloneSince     time.Time
	aloneQuestions int
}

var questionSeed = maphash.MakeSeed()

// sent records that a segment of KCP goes out in an answer of a class. isNew is whether it goes out
// for the first time.
func (t *usedTypes) sent(class typeClass, conv, segment uint32, isNew bool) {
	if !isNew { // it may arrive now in an answer of another class
		for i := range t.classes {
			if c := &t.classes[i]; c.conv == conv && c.segment == segment {
				c.waits = false
			}
		}
	} else if c := &t.classes[class]; !c.waits || c.conv != conv {
		c.conv, c.segment, c.waits = conv, segment, true
	}
}

// acknowledged records that the client has all segments before una. A class that has not been
// confirmed for sizeTime is no longer, if another one is now: the client has changed its type.
func (t *usedTypes) acknowledged(conv, una uint32, now time.Time) {
	for i := range t.classes {
		c := &t.classes[i]
		if !c.waits || c.conv != conv || int32(una-c.segment) <= 0 {
			continue
		}
		c.waits, c.confirmed = false, now
		for j := range t.classes {
			if other := &t.classes[j]; now.Sub(other.confirmed) >= sizeTime {
				other.confirmed = time.Time{}
			}
		}
	}
}

// add records a query, and returns whether it counts as one of the client.
//
// The first class counts at once, except A and NS. Another one needs sureQuestions, and its share of all. A
// class lower in the order of trust does not count beside a higher one, which is the real one then. So a
// mistake at the beginning corrects itself with the first questions that have the real type. A confirmed
// class always counts: answers of this type have reached the client, whatever other queries come.
func (t *usedTypes) add(class typeClass, question []byte, now time.Time) bool {
	if now.Sub(t.last) > forgetTypesTime {
		*t = usedTypes{}
	}
	t.last = now
	c := &t.classes[class]
	hasCounted := c.questions > 0 && !c.counted.IsZero()
	if class != t.alone || t.aloneSince.IsZero() {
		t.alone, t.aloneSince, t.aloneQuestions = class, now, 0
	}
	if hash := uint32(maphash.Bytes(questionSeed, question)) | 1; !slices.Contains(c.seen[:], hash) {
		copy(c.seen[1:], c.seen[:])
		c.seen[0] = hash
		c.questions++
		t.aloneQuestions++
		if c.questions >= sureQuestions && c.sure.IsZero() {
			c.sure = now
		}
	}
	isAlone := t.aloneQuestions >= aloneQuestions && now.Sub(t.aloneSince) >= aloneTime
	all, higher, isFirst := 0, 0, true // isFirst is whether no other class has counted
	for i := range t.classes {
		other := &t.classes[i]
		if isAlone && typeClass(i) != class {
			other.questions, other.sure = 0, time.Time{}
		}
		all += other.questions
		switch {
		case typeClass(i) > class:
			higher += other.questions
		case typeClass(i) < class && !other.sure.IsZero():
			other.sure = now
		}
		if typeClass(i) != class && other.questions > 0 && !other.counted.IsZero() {
			isFirst = false
		}
	}
	if !c.confirmed.IsZero() {
		c.counted = now
		return true
	}
	if !isFirst && (c.questions*minShare < all || !hasCounted && c.questions < sureQuestions) {
		return false
	}
	if class < className {
		if higher*minShare >= higher+c.questions && (!hasCounted || higher >= sureQuestions) {
			return false
		}
		if class < classAAAA && !hasCounted && (c.sure.IsZero() || now.Sub(c.sure) < sureTime) {
			return false
		}
	}
	c.counted = now
	return true
}

// asker says who has sent a query with something before the domain.
type asker int

const (
	fromClient asker = iota
	fromOther        // with the whole name of a client: from the resolver by itself, or anybody else
	forEnd           // from a resolver by itself, with the end of a name, or not a name of a client at all
)

// whoAsks returns who has sent a query. question is its payload, which begins with a ClientID of idSize
// bytes. This is only for a server that answers all types.
//
// Queries with TXT and other raw data are always from the client, as on a server for one type only.
func (p *clientPaths) whoAsks(question []byte, idSize int, rrType uint16, now time.Time) asker {
	// Other names must not fill the table of clients. By chance, one can have the length of a poll, but
	// it is never a packet, and those come first from a client. With TXT, the answer to any name is the
	// same as before.
	isPacket := rrType == dns.RRTypeTXT || hasPacketAt(question, idSize)
	// A packet at another place is from a client whose ID has another size. It gets answers without data,
	// as on a server for one type: clients that find the size by themselves need them.
	for n := 0; n < len(question) && !isPacket; n++ {
		isPacket = hasPacketAt(question, n)
	}
	if !isPacket && !fitsIDSize(question, idSize) && !fitsIDSize(question, turbotunnel.DefaultClientIDSize) {
		return forEnd
	}
	id := turbotunnel.ClientID(string(question[:idSize]))
	if !isPacket && !p.clients.Has(id) {
		return forEnd
	}
	class, who := classOf(rrType), fromOther
	p.get(id, func(path *clientPath) {
		if hasPacketAt(question, idSize) {
			packet := question[idSize:]
			if packet[0] == 0 { // an empty one, see fillers in the client
				packet = packet[1:]
			}
			if packet = packet[1:]; len(packet) >= kcp.IKCP_OVERHEAD {
				path.types.acknowledged(binary.LittleEndian.Uint32(packet), binary.LittleEndian.Uint32(packet[16:]), now)
			}
		}
		if path.types.add(class, question, now) || class == classLarge {
			who = fromClient
		}
	})
	return who
}

// sentAs records in which type of answer the segments of a payload go out. It must be called
// before sent, which records that they have been sent.
func (p *clientPaths) sentAs(id turbotunnel.ClientID, rrType uint16, payload []byte) {
	for len(payload) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(payload))
		packet := payload[2:n]
		payload = payload[n:]
		for len(packet) >= kcp.IKCP_OVERHEAD {
			conv, cmd, sn := binary.LittleEndian.Uint32(packet), packet[4], binary.LittleEndian.Uint32(packet[12:])
			if cmd == kcp.IKCP_CMD_PUSH {
				p.get(id, func(path *clientPath) {
					path.types.sent(classOf(rrType), conv, sn, path.conv != conv || int32(sn-path.next) >= 0)
				})
			}
			packet = packet[min(kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(packet[20:])), len(packet)):]
		}
	}
}

// typesOf returns the sizeGroups that the packets of a client must fit, and a number that is different for
// other ones.
func (p *clientPaths) typesOf(id turbotunnel.ClientID, now time.Time) (groups []uint16, number int) {
	p.get(id, func(path *clientPath) {
		for i, c := range path.types.classes {
			// For a confirmed class also after a silence, in which the client may only be cut off.
			if !c.confirmed.IsZero() || !c.counted.IsZero() && now.Sub(c.counted) < sizeTime {
				groups, number = append(groups, typeClass(i).sizeGroup()), number|1<<i
			}
		}
	})
	return groups, number
}
