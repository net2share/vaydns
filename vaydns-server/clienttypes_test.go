package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// pollOf returns the payload of a poll, a different one for each number.
func pollOf(id turbotunnel.ClientID, number int) []byte {
	return binary.BigEndian.AppendUint32([]byte(id), uint32(number))
}

// dataOf returns the payload of a query with a packet, a different one for each number.
func dataOf(id turbotunnel.ClientID, number int) []byte {
	packet := kcpSegment(7, kcp.IKCP_CMD_PUSH, uint32(number), 0, 10)
	return append(append([]byte(id), byte(len(packet))), packet...)
}

// Which queries are taken as those of a client, in the order in which they come.
func TestClientTypes(t *testing.T) {
	const a, aaaa, ns, txt, cname, https = dns.RRTypeA, dns.RRTypeAAAA, dns.RRTypeNS, dns.RRTypeTXT, dns.RRTypeCNAME, dns.RRTypeHTTPS
	type query struct {
		ms       int // since the first one
		number   int // of the question
		qtype    uint16
		expected bool
	}
	for name, queries := range map[string][]query{
		"txt":                        {{0, 1, txt, true}, {0, 1, txt, true}, {5, 2, txt, true}},
		"other types":                {{0, 1, cname, true}, {0, 2, 65400, true}, {0, 3, dns.RRTypeNULL, true}, {0, 4, txt, true}},
		"a":                          {{0, 1, a, false}, {50, 2, a, false}, {100, 3, a, false}, {699, 4, a, false}, {700, 5, a, true}, {701, 1, a, true}},
		"ns":                         {{0, 1, ns, false}, {50, 2, ns, false}, {100, 3, ns, false}, {699, 4, ns, false}, {700, 5, ns, true}, {701, 1, ns, true}},
		"a, one question repeated":   {{0, 1, a, false}, {1000, 1, a, false}, {2000, 1, a, false}, {3000, 2, a, false}, {4000, 3, a, false}, {4600, 1, a, true}},
		"txt behind a":               {{0, 1, a, false}, {100, 1, txt, true}, {110, 2, a, false}, {120, 3, a, false}, {900, 4, a, false}, {1000, 4, txt, true}, {5000, 5, a, false}},
		"txt behind a, first lost":   {{0, 1, a, false}, {50, 2, a, false}, {100, 3, a, false}, {600, 3, txt, true}, {800, 4, a, false}, {5000, 5, a, false}},
		"txt behind a, all lost":     {{0, 1, a, false}, {0, 2, a, false}, {0, 3, a, false}, {600, 4, a, true}, {700, 4, txt, true}, {701, 5, a, true}, {800, 5, txt, true}, {900, 6, txt, true}, {901, 7, a, false}, {9000, 8, a, false}},
		"aaaa":                       {{0, 1, aaaa, true}, {50, 2, aaaa, true}, {100, 1, a, false}, {110, 1, ns, false}, {120, 3, aaaa, true}},
		"aaaa behind a":              {{0, 1, a, false}, {100, 1, aaaa, true}, {110, 2, a, false}, {210, 2, aaaa, true}, {1500, 3, a, false}},
		"txt behind aaaa":            {{0, 1, aaaa, true}, {100, 1, txt, true}, {110, 2, aaaa, true}, {210, 2, txt, true}, {220, 3, aaaa, true}, {320, 3, txt, true}, {330, 4, aaaa, false}, {900, 5, aaaa, false}},
		"a and aaaa after https":     {{0, 1, https, true}, {10, 1, a, false}, {10, 1, aaaa, false}, {20, 2, https, true}, {30, 2, a, false}, {30, 2, aaaa, false}, {40, 3, a, false}, {40, 3, aaaa, false}, {900, 4, a, false}, {900, 4, aaaa, false}},
		"ns behind a":                {{0, 1, a, false}, {100, 1, ns, false}, {110, 2, a, false}, {210, 2, ns, false}, {220, 3, a, false}, {320, 3, ns, false}, {900, 4, a, false}, {920, 4, ns, true}, {930, 5, a, false}},
		"cname behind ns":            {{0, 1, ns, false}, {0, 2, ns, false}, {0, 3, ns, false}, {100, 3, cname, true}, {700, 4, ns, false}},
		"txt after ns and a counted": {{0, 1, ns, false}, {0, 2, ns, false}, {0, 3, ns, false}, {600, 4, ns, true}, {601, 4, txt, true}, {602, 5, ns, true}, {603, 5, a, false}, {604, 5, txt, true}, {605, 6, txt, true}, {606, 7, ns, false}, {607, 7, a, false}},
	} {
		types, start := newClientPaths(nil), time.Unix(1e9, 0)
		for i, q := range queries {
			now := start.Add(time.Duration(q.ms) * time.Millisecond)
			if got := types.whoAsks(dataOf("abcd", q.number), 4, q.qtype, now) == fromClient; got != q.expected {
				t.Errorf("%s: query %d %+v: %v", name, i, q, got)
			}
			// Another client does not change anything.
			types.whoAsks(dataOf("efgh", 1000+i), 4, []uint16{txt, a, ns}[i%3], now)
		}
	}
}

// The ends of longer names, which many resolvers ask for with type A or NS, are nobody's questions.
// They do not take the place of a client in the table either.
func TestEndsOfNames(t *testing.T) {
	types, now := newClientPaths(nil), time.Unix(1e9, 0)
	for i := range sureQuestions {
		types.whoAsks(dataOf("abcd", i), 4, dns.RRTypeA, now)
	}
	now = now.Add(sureTime)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 4 * maxPaths {
		// A name of two labels with a packet. The end is the second label.
		payload := make([]byte, 41+r.IntN(20))
		for i := range payload {
			payload[i] = byte(r.Uint32())
		}
		end := []byte(base32Encoding.EncodeToString(payload)[63:])
		question := make([]byte, base32Encoding.DecodedLen(len(end)))
		n, _ := base32Encoding.Decode(question, end) // an error does not get so far
		if n >= oldIDSize && types.whoAsks(question[:n], min(n, idSizeOf(question[:n])), []uint16{dns.RRTypeA, dns.RRTypeNS}[i%2], now) != forEnd {
			t.Fatalf("the end %s does not count as one", end)
		}
	}
	if n := types.clients.Len(); n != 1 {
		t.Errorf("%d clients in the table", n)
	}
	if types.whoAsks(pollOf("abcd", 9), 4, dns.RRTypeA, now) != fromClient {
		t.Error("the client has been forgotten")
	}
}

// A client with another type is taken for one with type A only when nearly nothing arrives, if a resolver
// asks for each name with type A first, and queries get lost. Its own first questions correct that.
func TestClientTypesWithLoss(t *testing.T) {
	const clients = 3000
	for _, test := range []struct {
		roundTrip time.Duration // from the A query to the next one, in the resolver
		lost      float64
		most      float64 // the part of the clients for which an A query counts
		ignored   float64 // the part of the CNAME queries that do not count
	}{
		{100 * time.Millisecond, 0, 0, 0},
		{100 * time.Millisecond, 0.05, 0, 0},
		{100 * time.Millisecond, 0.2, 0, 0},
		{400 * time.Millisecond, 0.2, 0.0005, 0.0001},
		{100 * time.Millisecond, 0.5, 0.0005, 0.0001},
		{400 * time.Millisecond, 0.5, 0.01, 0.001},
	} {
		for _, own := range []uint16{dns.RRTypeTXT, dns.RRTypeCNAME} {
			r := rand.New(rand.NewPCG(3, 4))
			types, start, wrong, ignored, all := newClientPaths(nil), time.Unix(1e9, 0), 0, 0, 0
			for client := range clients {
				id := turbotunnel.ClientID(fmt.Sprintf("%04x", client))
				// It sends a new question every 50 ms: released ones send about 15 in the first 600 ms.
				type arrival struct {
					at     time.Duration
					number int
					qtype  uint16
				}
				var arrivals []arrival
				const between = 50 * time.Millisecond
				for tick := range 60 {
					if at := time.Duration(tick) * between; r.Float64() >= test.lost {
						arrivals = append(arrivals, arrival{at, tick, dns.RRTypeA})
					}
					if before := tick - int(test.roundTrip/between); before >= 0 && r.Float64() >= test.lost {
						arrivals = append(arrivals, arrival{time.Duration(tick) * between, before, own})
					}
				}
				arrived, counted := 0, false // questions with its own type, and whether another one counted
				for _, q := range arrivals {
					got := types.whoAsks(dataOf(id, q.number), 4, q.qtype, start.Add(q.at)) == fromClient
					switch {
					case q.qtype == own:
						arrived++
						all++
						if !got {
							ignored++
							if own == dns.RRTypeTXT || arrived > sureQuestions {
								t.Fatalf("question %d with the client's own type %d does not count", arrived, own)
							}
						}
					case got && arrived > sureQuestions:
						t.Fatalf("an A query counts after %d of the client", arrived)
					case got:
						counted = true
					}
				}
				if counted {
					wrong++
				}
			}
			part, partIgnored := float64(wrong)/clients, float64(ignored)/float64(all)
			t.Logf("type %d, %v between the queries, %2.0f %% lost: %.3f %% of the clients look like type a at first, %.3f %% of their own queries do not count", own, test.roundTrip, 100*test.lost, 100*part, 100*partIgnored)
			if part > test.most || partIgnored > test.ignored {
				t.Errorf("expected at most %.3f %% and %.3f %%", 100*test.most, 100*test.ignored)
			}
		}
	}
}

// Anybody who sees the names of a client can ask for them with another type. One or two such questions
// change nothing at any time after the first of the client, however often they are repeated. After more of
// them, the client works again after aloneTime at most. Its packets always fit into the answers for its own
// type.
func TestForeignQueries(t *testing.T) {
	const id = turbotunnel.ClientID("abcd")
	const between = 100 * time.Millisecond // two questions of the client
	const share = 8                        // foreign questions change nothing below one in so many
	types := []uint16{dns.RRTypeTXT, dns.RRTypeHTTPS, dns.RRTypeCNAME, dns.RRTypeAAAA, dns.RRTypeNS, dns.RRTypeA}
	for _, own := range types {
		for _, foreign := range append(slices.Clone(types), dns.RRTypeMX, 65400) {
			if classOf(foreign) == classOf(own) {
				continue
			}
			for _, before := range []int{1, 2, 5, 10, 20, 100, 1000} { // questions of the client that counted
				for _, n := range []int{1, 2, 3, 10, 30} {
					paths, now, number := newClientPaths(nil), time.Unix(1e9, 0), 0
					ask := func() bool {
						number++
						now = now.Add(between)
						return paths.whoAsks(dataOf(id, number), 4, own, now) == fromClient
					}
					for counted := 0; counted < before; {
						if ask() {
							counted++
						}
					}
					fits := func() bool {
						groups, _ := paths.typesOf(id, now)
						return slices.Contains(groups, sizeGroup(own))
					}
					groups, _ := paths.typesOf(id, now)
					for i := range n {
						for range 5 { // the same question again and again
							who := paths.whoAsks(dataOf(id, max(1, number-i)), 4, foreign, now)
							if n < sureQuestions && who == fromClient && classOf(foreign) != classLarge {
								t.Errorf("type %d, %d foreign questions with type %d after %d: they count", own, n, foreign, before)
							}
						}
					}
					if after, _ := paths.typesOf(id, now); n*share < before && !slices.Equal(after, groups) {
						t.Errorf("type %d, %d foreign questions with type %d after %d: sizes for %d at once, before for %d", own, n, foreign, before, after, groups)
					}
					ignored := 0
					for !ask() {
						if ignored++; ignored > 1000 {
							break
						}
						if ignored < int(sizeTime/between) && !fits() {
							t.Errorf("type %d, %d foreign questions with type %d after %d: the packets do not fit any more", own, n, foreign, before)
						}
					}
					allowed := 0
					if n >= sureQuestions && n*share >= before && classOf(own) != classLarge {
						allowed = max(aloneQuestions, int(aloneTime/between))
					}
					if ignored > allowed {
						t.Errorf("type %d, %d foreign questions with type %d after %d: %d queries of the client do not count, expected at most %d", own, n, foreign, before, ignored, allowed)
					}
					for range int(sizeTime / between) {
						ask()
					}
					if after, _ := paths.typesOf(id, now); n*share < before && !slices.Equal(after, groups) || !fits() {
						t.Errorf("type %d, %d foreign questions with type %d after %d: sizes for %d, before for %d", own, n, foreign, before, after, groups)
					}
				}
			}
		}
	}
}

// Even if somebody else sends many more questions than the client itself, one with TXT goes on, and when
// that ends, its packets have their full size again.
func TestForeignFlood(t *testing.T) {
	const id = turbotunnel.ClientID("abcd")
	for _, foreign := range []uint16{dns.RRTypeMX, dns.RRTypeA, dns.RRTypeNS, dns.RRTypeAAAA} {
		paths, now, number := newClientPaths(nil), time.Unix(1e9, 0), 0
		paths.whoAsks(dataOf(id, 0), 4, dns.RRTypeTXT, now)
		for i := range 3000 {
			now = now.Add(20 * time.Millisecond)
			if i < 1500 {
				for range 20 {
					number++
					paths.whoAsks(dataOf(id, number), 4, foreign, now)
				}
			}
			if paths.whoAsks(dataOf(id, -i), 4, dns.RRTypeTXT, now) != fromClient {
				t.Fatalf("a flood with type %d: query %d with TXT does not count", foreign, i)
			}
		}
		if groups, _ := paths.typesOf(id, now); !slices.Equal(groups, []uint16{dns.RRTypeTXT}) {
			t.Errorf("30 seconds after a flood with type %d: sizes for %d", foreign, groups)
		}
	}
}

// The size of packets is for the types that have counted in the last time. If a client looked like another
// one at first, this ends after sizeTime.
func TestTypesOfClient(t *testing.T) {
	const id = turbotunnel.ClientID("abcd")
	const a, txt, name, aaaa = dns.RRTypeA, dns.RRTypeTXT, dns.RRTypeCNAME, dns.RRTypeAAAA
	paths, now := newClientPaths(nil), time.Unix(1e9, 0)
	numbers := make(map[int][]uint16)
	for i, step := range []struct {
		qtype    uint16
		later    time.Duration
		expected []uint16
	}{
		{a, 0, nil}, {a, 0, nil}, {a, 0, nil}, {a, sureTime, []uint16{a}},
		{txt, 0, []uint16{a}}, {txt, 0, []uint16{a}}, {txt, 0, []uint16{a, txt}}, {a, 0, []uint16{a, txt}},
		{txt, sizeTime - time.Second, []uint16{a, txt}}, {txt, time.Second, []uint16{txt}},
		{dns.RRTypeNULL, 0, []uint16{txt}}, {65280, 0, []uint16{txt}}, {dns.RRTypeHTTPS, 0, []uint16{txt}},
		{dns.RRTypeMX, 0, []uint16{txt}}, {dns.RRTypeSRV, 0, []uint16{txt}}, {name, 0, []uint16{name, txt}},
		{txt, sizeTime, []uint16{txt}},
		{aaaa, forgetTypesTime + 1, []uint16{aaaa}}, // another client with the same ID
		{a, sizeTime, nil},                          // as it is
	} {
		now = now.Add(step.later)
		paths.whoAsks(dataOf(id, i), 4, step.qtype, now)
		groups, number := paths.typesOf(id, now)
		if !slices.Equal(groups, step.expected) {
			t.Errorf("step %d, type %d: sizes for %d, expected %d", i, step.qtype, groups, step.expected)
		}
		if same, ok := numbers[number]; ok && !slices.Equal(same, groups) {
			t.Errorf("step %d: the number %d is for %d and %d", i, number, same, groups)
		}
		numbers[number] = groups
	}
}

// Whatever is below the domain and not from a client gets no data and no place in the table, except with
// TXT, where the server has always answered every name. After that, there is a client with the first letters
// of this name. So if the name has the length of a poll, the other types with raw data have answers too, and
// those with less room have empty ones, as for a foreign query.
func TestNamesOfNobody(t *testing.T) {
	serveAllTypes(t)
	now, polls := time.Unix(1e9, 0), 0
	for _, label := range []string{"vpnserver", "autodiscover", "mail", "mailserver", "nameserver", "mailserver123"} {
		question := make([]byte, base32Encoding.DecodedLen(len(label)))
		n, err := base32Encoding.Decode(question, []byte(strings.ToUpper(label)))
		if err != nil {
			continue // it has a 1, for example, so the server does not get so far
		}
		question, paths := question[:n], newClientPaths(nil)
		idSize := min(n, idSizeOf(question))
		for _, form := range typeNames[1:] {
			if who := paths.whoAsks(question, idSize, form.rrType, now); who != forEnd {
				t.Errorf("%s with type %s: %v", label, form.name, who)
			}
		}
		if n := paths.clients.Len(); n != 0 {
			t.Errorf("%s: %d clients in the table", label, n)
		}
		isPoll := fitsIDSize(question, idSize)
		if isPoll {
			polls++
		}
		for _, form := range typeNames { // the first one is TXT
			expected := forEnd
			switch {
			case form.rrType == dns.RRTypeTXT, isPoll && classOf(form.rrType) == classLarge:
				expected = fromClient
			case isPoll:
				expected = fromOther
			}
			if who := paths.whoAsks(question, idSize, form.rrType, now); who != expected {
				t.Errorf("%s with type %s after TXT: %v, expected %v", label, form.name, who, expected)
			}
		}
	}
	if polls == 0 {
		t.Error("no name has the length of a poll")
	}
}
