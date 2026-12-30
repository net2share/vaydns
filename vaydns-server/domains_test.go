package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

func mustParseNames(t *testing.T, names ...string) (parsed []dns.Name) {
	t.Helper()
	for _, name := range names {
		n, err := dns.ParseName(name)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, n)
	}
	return parsed
}

func (l *domainList) String() string { return fmt.Sprint(l.domains) }

// setRecordType sets recordType until the end of the test, also after that of a server which the
// test starts later.
func setRecordType(t *testing.T, name string) {
	t.Helper()
	saved := recordType
	t.Cleanup(func() { recordType = saved })
	var err error
	if recordType, err = dns.ParseRecordType(name); err != nil {
		t.Fatal(err)
	}
}

func TestDomainList(t *testing.T) {
	setRecordType(t, "cname")
	long := strings.Repeat("abcdefg.", 14) + "abcdef" // 118 characters, the most
	for _, test := range []struct {
		names    []string
		expected string // the list, or a part of the error
		longest  string
	}{
		{[]string{"t.example.com"}, "[t.example.com]", "t.example.com"},
		{[]string{"t.example.com.", "T.Example.com", "u.example.com", "t.example.com"}, "[t.example.com u.example.com]", "t.example.com"},
		{[]string{"a.t.example.com", "bb.t.example.com", "c.t.example.com", "xt.example.com"}, "[a.t.example.com bb.t.example.com c.t.example.com xt.example.com]", "bb.t.example.com"},
		{[]string{"t.example.com", long}, "[t.example.com " + long + "]", long},
		{[]string{"t.example.com", long + "g"}, long + "g: the domain is too long for -record-type cname: it can have at most 118 characters", ""},
		{[]string{"a.example.com", "x1.A.example.com"}, "x1.A.example.com is below a.example.com, and the queries for both cannot always be told apart: use only one of them, or domains beside each other", ""},
		{[]string{"c.b.a.example.com", "u.example.com", "a.example.com"}, "c.b.a.example.com is below a.example.com", ""},
		{[]string{"."}, "[]", "."},
		{[]string{"example.com", "."}, "example.com is below .", ""},
		{nil, "there is no domain", ""},
	} {
		list, err := newDomainList(mustParseNames(t, test.names...), nil)
		if err != nil {
			if test.longest != "" || !strings.HasPrefix(err.Error(), test.expected) {
				t.Errorf("%q: error %v, expected %q", test.names, err, test.expected)
			}
			continue
		}
		if longest := list.least[dns.RRTypeCNAME].domain; list.String() != test.expected || longest.String() != test.longest {
			t.Errorf("%q: %v, the longest is %v, expected %v and %v", test.names, list, longest, test.expected, test.longest)
		}
	}

	// A name is in the domain that it ends with, and the domains that stay are the same ones.
	old, err := newDomainList(mustParseNames(t, "t.example.com", "u.example.com"), nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := newDomainList(mustParseNames(t, "v.example.com", "U.example.com"), old)
	if err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]string{"abc.u.example.com": "u.example.com", "a.b.V.Example.com": "v.example.com",
		"u.example.com": "u.example.com", "abc.t.example.com": "", "example.com": "", ".": "", "u.example.com.net": "", "xu.example.com": ""} {
		full := mustParseNames(t, name)[0]
		d, prefix, ok := list.find(full)
		if d == nil || ok != (expected != "") || ok && (d.String() != expected || len(prefix)+len(d.name) != len(full)) {
			t.Errorf("%s is in %v with %s before it, %v, expected %q", name, d, prefix, ok, expected)
		}
	}
	if u := mustParseNames(t, "u.example.com")[0]; list.get(u) != old.get(u) {
		t.Error("a domain that stays is a new one")
	}
}

func TestParseDomainFile(t *testing.T) {
	key := strings.Repeat("0123456789abcdef", 4)
	for content, expected := range map[string]string{
		"t.example.com":                        "[t.example.com]",
		"# mine\r\nt.example.com\r\n\r\n":      "[t.example.com]",
		"\n  T.example.com. # x\n\tu_1.com\n#": `[T.example.com u\x5f1.com]`,
		"":                                     "[]",
		"t.example.com, u.example.com\n":       "line 1: a domain has only the letters",
		"t.example.com\n\nhttps://example.com": "line 3: a domain has only the letters",
		"t.example.com\nпример.рф\n":           "line 2: a domain has only the letters",
		"\ufefft.example.com\n":                "[t.example.com]",
		"t.example.com\n.\n":                   "line 2: a domain has only the letters",
		"t.example..com\n":                     "line 1: name contains a zero-length label",
		key + "\n":                             "line 1: name contains a label longer than 63 octets",
		"key: " + key[:20] + "\n":              "line 1: a domain has only the letters",
	} {
		names, err := parseDomainFile([]byte(content))
		got := fmt.Sprint(names)
		if err != nil {
			got = err.Error()
		}
		if !strings.HasPrefix(got, expected) || strings.Contains(got, "0123") {
			t.Errorf("%q: %s, expected %s", content, got, expected)
		}
	}
}

// domainFile is a file for -domain-file that is replaced like other programs do it.
type domainFile struct {
	t    *testing.T
	name string
}

func newDomainFile(t *testing.T, names ...string) *domainFile {
	f := &domainFile{t, filepath.Join(t.TempDir(), "domains")}
	f.set(names...)
	return f
}

func (f *domainFile) set(names ...string) { f.write(strings.Join(names, "\n") + "\n") }

func (f *domainFile) write(content string) {
	f.t.Helper()
	if err := os.WriteFile(f.name+".new", []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	waitFor(f.t, "the new file to take its place", func() bool {
		return os.Rename(f.name+".new", f.name) == nil // Windows refuses it while the server reads the old one
	})
}

// domains returns those of a server that uses the file.
func (f *domainFile) domains() *domains {
	f.t.Helper()
	content, err := readDomainFile(f.name)
	if err != nil {
		f.t.Fatal(err)
	}
	names, err := parseDomainFile(content)
	if err != nil {
		f.t.Fatal(err)
	}
	d, err := newDomains(names)
	if err != nil {
		f.t.Fatal(err)
	}
	d.file, d.seen, d.interval = f.name, string(content), 10*time.Millisecond
	return d
}

// A good file gives new domains, and a bad one changes nothing. The log says once what is new or
// wrong. Other programs read these messages.
func TestDomainFile(t *testing.T) {
	setRecordType(t, "cname")
	f := newDomainFile(t, "t.example.com")
	d := f.domains()
	hook := recordLog(t, log.InfoLevel)
	const t1, u = "t.example.com", "u-longer.example.com"
	long := strings.Repeat("a", 45) + ".example.com"
	for i, step := range []struct {
		content  string // "-" if there is no file
		expected string
		log      []string // the beginnings of the messages
	}{
		{t1 + "\n", "[t.example.com]", nil},
		{t1 + "\n" + u, "[t.example.com u-longer.example.com]", []string{"info domain added: u-longer.example.com", "info effective MTU 141"}},
		{"# a comment\n" + u + "\n\nT.Example.com.", "[t.example.com u-longer.example.com]", nil}, // the same ones
		{t1 + "\n" + u + "\nx y\n", "[t.example.com u-longer.example.com]", []string{"warning the domains stay as they are: " + f.name + ": line 3: a domain has only the letters a to z, "}},
		{t1 + "\n" + u + "\nx.t.example.com\n", "[t.example.com u-longer.example.com]", []string{"warning the domains stay as they are: " + f.name + ": x.t.example.com is below t.example.com, "}},
		{"", "[t.example.com u-longer.example.com]", []string{"warning the domains stay as they are: " + f.name + ": there is no domain"}},
		{"-", "[t.example.com u-longer.example.com]", []string{"warning the domains stay as they are: "}},
		{t1 + "\n" + u, "[t.example.com u-longer.example.com]", []string{"info the domain file is right again"}},
		{"# a comment\n" + t1 + "\n" + u, "[t.example.com u-longer.example.com]", nil},
		{strings.Repeat("#", maxDomainFile) + "\n", "[t.example.com u-longer.example.com]", []string{"warning the domains stay as they are: " + f.name + " is larger than 16384 bytes"}},
		{u + "\na_b.example.com\n" + long, "[u-longer.example.com a_b.example.com " + long + "]", []string{"info domain added: a_b.example.com", "info domain added: " + long,
			"warning " + long + ": the domain is too long for clients with the default -max-qname-len", "info domain removed: t.example.com", "info effective MTU 118", "info the domain file is right again"}},
		{t1, "[t.example.com]", []string{"info domain added: t.example.com", "info domain removed: u-longer.example.com", "info domain removed: a_b.example.com", "info domain removed: " + long, "info effective MTU 145"}},
	} {
		if step.content == "-" {
			if err := os.Rename(f.name, f.name+".old"); err != nil {
				t.Fatal(err)
			}
		} else {
			f.write(step.content)
		}
		hook.Reset()
		for range 3 {
			d.look(turbotunnel.WireConfig{})
		}
		var got []string
		for _, entry := range hook.AllEntries() {
			got = append(got, entry.Level.String()+" "+entry.Message)
		}
		if !slices.EqualFunc(got, step.log, strings.HasPrefix) {
			t.Errorf("step %d: the log is %q, expected %q", i, got, step.log)
		}
		if list := d.current.Load(); list.String() != step.expected {
			t.Errorf("step %d: %v, expected %v", i, list, step.expected)
		}
	}
}

// Something that is no file could make the server wait forever.
func TestDomainFileIsDirectory(t *testing.T) {
	if _, err := readDomainFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("error %v", err)
	}
}

// below returns a query with payload below domain.
func below(t *testing.T, domain dns.Name, payload []byte) []byte {
	t.Helper()
	m, err := dns.MessageFromWireFormat(queryWith(t, payload))
	if err != nil {
		t.Fatal(err)
	}
	return otherSuffix(t, &m, testDomain, domain)
}

// otherSuffix returns a message in which the name in question, and that of the answer, ends with to
// instead of from. The data can be a name too.
func otherSuffix(t *testing.T, m *dns.Message, from, to dns.Name) []byte {
	change := func(name *dns.Name) {
		prefix, ok := name.TrimSuffix(from)
		if !ok {
			t.Errorf("%s is not below %s", name, from)
		}
		*name = append(slices.Clone(prefix), to...)
	}
	change(&m.Question[0].Name)
	for i := range m.Answer {
		change(&m.Answer[i].Name)
		if m.Answer[i].Type == dns.RRTypeCNAME {
			data, err := dns.DecodeRDataCNAME(m.Answer[i].Data, from) // it has to be below the domain of the query
			if err == nil {
				m.Answer[i].Data, err = dns.EncodeRDataCNAME(data, to)
			}
			if err != nil {
				t.Error(err)
			}
		}
	}
	buf, err := m.WireFormat()
	if err != nil {
		t.Error(err)
	}
	return buf
}

// Each query gets an answer below its own domain, with as much data as fits there. The packets of a
// session fit below all domains.
func TestAnswersBelowDomains(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	names := mustParseNames(t, "t.example.com", "a-much-longer-name.example.net", "u.org")
	for _, test := range recordTypes {
		t.Run(test.name, func(t *testing.T) {
			setRecordType(t, test.name)
			d, err := newDomains(names)
			if err != nil {
				t.Fatal(err)
			}
			ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
			defer ttConn.Close()
			paths, answers := newClientPaths(nil), newRecentAnswers()
			// ask returns the data in the answer to a question.
			ask := func(domain dns.Name, question byte) (data []byte) {
				t.Helper()
				conn := &messages{queries: [][]byte{below(t, domain, []byte{id[0], id[1], 0xff, question})}, addrs: []net.Addr{&net.UDPAddr{}}}
				ch := make(chan *record, 1)
				if err := recvLoop(d, conn, ttConn, answers, paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2}); err != io.EOF {
					t.Fatal(err)
				}
				close(ch)
				if err := sendLoop(conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
					t.Fatal(err)
				}
				m, err := dns.MessageFromWireFormat(conn.sent[0])
				if err != nil || m.Flags != 0x8400 || len(m.Answer) == 0 {
					t.Fatalf("below %s: %+v, %v", domain, m, err)
				}
				if nameBased(recordType) { // decode expects testDomain, and checks the end of the name
					skip := map[uint16]int{dns.RRTypeMX: 2, dns.RRTypeSRV: 6}[recordType]
					name, err := dns.NameFromWireFormat(m.Answer[0].Data[skip:])
					if err != nil {
						t.Fatal(err)
					}
					prefix, ok := name.TrimSuffix(domain)
					if !ok {
						t.Fatalf("below %s, the data is %s", domain, name)
					}
					m.Answer[0].Data = append(m.Answer[0].Data[:skip:skip], append(prefix, testDomain...).WireFormat()...)
				}
				if data, err = test.decode(m.Answer); err != nil {
					t.Fatal(err)
				}
				return data
			}
			packet := func(first byte, size int) []byte { return append([]byte{first}, make([]byte, size-1)...) }
			withLength := func(p []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...) }
			question := byte(0)
			for _, name := range names {
				// What fits below the longest one fits below all.
				p := packet(1, d.mtu([]uint16{recordType}, maxNameLen))
				ttConn.WriteTo(p, id)
				question++
				if got := ask(name, question); !bytes.Equal(got, withLength(p)) {
					t.Errorf("below %s: %d bytes of data, expected a packet of %d", name, len(got), len(p))
				}
				if got := ask(name, question); !bytes.Equal(got, withLength(p)) {
					t.Errorf("below %s: the repeated query has another answer", name)
				}
				// Below each one, there is as much as fits there.
				p = packet(2, d.current.Load().get(name).spaces[recordType].sizes.mtu(maxNameLen))
				ttConn.WriteTo(p, id)
				question++
				if got := ask(name, question); !bytes.Equal(got, withLength(p)) {
					t.Errorf("below %s: %d bytes of data, expected a packet of %d", name, len(got), len(p))
				}
			}

			// The same question below another domain is another one.
			first, second := packet(3, 20), packet(4, 20)
			ttConn.WriteTo(first, id)
			question++
			a := ask(names[0], question)
			ttConn.WriteTo(second, id)
			b := ask(names[1], question)
			if !bytes.Equal(a, withLength(first)) || !bytes.Equal(b, withLength(second)) || !bytes.Equal(ask(names[0], question), a) {
				t.Errorf("the same question below two domains: answers %x and %x", a, b)
			}

			// A packet from before the longest domain was added cannot go out below it. Those behind it do.
			if most := d.current.Load().get(names[0]).spaces[recordType].sizes.mtu(maxNameLen); nameBased(recordType) {
				ttConn.WriteTo(packet(5, most), id)
				ttConn.WriteTo(second, id)
				question++
				if got := ask(names[1], question); !bytes.Equal(got, withLength(second)) {
					t.Errorf("behind a packet that is too large: %x", got)
				}
			}
		})
	}
}

// Whether a resolver goes on from a short name to the whole one is counted for each domain.
func TestShortNamesBelowDomains(t *testing.T) {
	names := newShortNames()
	list, err := newDomainList(mustParseNames(t, "t.example.com", "u.example.com"), nil)
	if err != nil {
		t.Fatal(err)
	}
	now, addr := time.Unix(1e9, 0), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	first, other := list.domains[0], list.domains[1]
	short, whole := mustParseNames(t, "b.c")[0], mustParseNames(t, "a.b.c")[0]
	for i := range strictAfter - 1 { // a new resolver has given up one name
		if names.exists(first, short, dns.RRTypeNS, addr, now) {
			t.Fatalf("name %d: the resolver counts as strict too early", i)
		}
		// It asks for the whole name only below the other domain, also later.
		names.isWhole(other, whole, addr, now.Add(time.Millisecond))
		names.isWhole(other, whole, addr, now.Add(time.Second))
		now = now.Add(wholeTime + time.Second)
	}
	if !names.exists(first, short, dns.RRTypeNS, addr, now) {
		t.Error("the resolver does not count as strict")
	}
}

// newDomainServer starts a server with these domains, and an upstream like newServer. The clients use t.example.com, and their
// queries go through a relay that puts the domain in its place that the test sets with use. refused
// counts the queries that got NXDOMAIN.
func newDomainServer(t *testing.T, d *domains, serve func(net.Conn)) (relayAddr, pubkey string, use func(name string), refused *atomic.Int32) {
	t.Helper()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); serve(conn) }()
		}
	}()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, dnsConn, func() {
		run(privkey, d, upstream.Addr().String(), dnsConn, nil, nil, defaultIdleTimeout, defaultKeepAlive,
			100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{})
	})
	asked := mustParseNames(t, "t.example.com")[0]
	var mu sync.Mutex
	used := []dns.Name{asked} // the last one is in use
	use = func(name string) {
		mu.Lock()
		defer mu.Unlock()
		used = append(used, mustParseNames(t, name)[0])
	}
	refused = new(atomic.Int32)
	relayAddr = newRelayBothWays(t, func() string { return dnsConn.LocalAddr().String() }, func(query []byte) []byte {
		m, err := dns.MessageFromWireFormat(query)
		if err != nil {
			t.Error(err)
			return query
		}
		mu.Lock()
		defer mu.Unlock()
		return otherSuffix(t, &m, asked, used[len(used)-1])
	}, func(response []byte) []byte {
		m, err := dns.MessageFromWireFormat(response)
		if err != nil {
			t.Error(err)
			return nil
		}
		if m.Rcode() == dns.RcodeNameError {
			refused.Add(1)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, name := range used {
			if _, ok := m.Question[0].Name.TrimSuffix(name); ok {
				return otherSuffix(t, &m, name, asked)
			}
		}
		t.Errorf("a response to %s", m.Question[0].Name)
		return nil
	})
	return relayAddr, hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)), use, refused
}

// A session goes on when its client uses another domain, also one that has been added during the
// session and is longer than all others, and when its domain was missing for a moment.
func TestSessionChangesDomain(t *testing.T) {
	const short, other, longest = "t.example.com", "other.example.com", "a-domain-with-a-long-name.example.com"
	for _, name := range []string{"txt", "cname"} {
		t.Run(name, func(t *testing.T) {
			setRecordType(t, name)
			f := newDomainFile(t, short, other)
			d := f.domains()
			uses := func(expected string) {
				t.Helper()
				for start := time.Now(); d.current.Load().String() != expected; time.Sleep(time.Millisecond) {
					if time.Since(start) > 20*time.Second { // the server looks every 10 ms
						t.Fatalf("the domains are %v, expected %v", d.current.Load(), expected)
					}
				}
			}
			relayAddr, pubkey, use, refused := newDomainServer(t, d, func(conn net.Conn) { io.Copy(conn, conn) })
			tunnel := newClient(t, relayAddr, pubkey)
			defer tunnel.Close()
			tunnel.TunnelServer.RecordType = name
			stream := connectTunnel(t, tunnel)
			transfer := func(what string) {
				t.Helper()
				if err := roundTrip(stream, 5000); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
			}
			transfer("at first")
			use(other)
			transfer("below the other domain")
			before := d.mtu([]uint16{recordType}, maxNameLen)
			f.set(short, other, longest)
			uses("[" + short + " " + other + " " + longest + "]")
			if after := d.mtu([]uint16{recordType}, maxNameLen); (after < before) != nameBased(recordType) {
				t.Errorf("packets of %d bytes, before %d", after, before)
			}
			transfer("with a longer domain on the list")
			use(longest)
			transfer("below the longest domain")
			f.set(longest)
			uses("[" + longest + "]")
			transfer("with this domain alone")

			f.set(short)
			uses("[" + short + "]")
			n := refused.Load()
			waitFor(t, "a refused query", func() bool { return refused.Load() > n })
			f.set(short, longest)
			transfer("after its domain was missing")
		})
	}
}

// When a longer domain is added, new packets of the running sessions fit below it, also if the client
// has sent no full packet yet: with the longest names, its handshake is none.
func TestPacketsAfterLongerDomain(t *testing.T) {
	setRecordType(t, "cname")
	const size = 5000
	for _, maxQnameLen := range []int{client.DefaultMaxQnameLen, 253} {
		d, err := newDomains(mustParseNames(t, "t.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		relayAddr, pubkey, _, _ := newDomainServer(t, d, func(conn net.Conn) { conn.Write(make([]byte, size)) })
		tunnel := newClient(t, relayAddr, pubkey)
		defer tunnel.Close()
		tunnel.TunnelServer.MaxQnameLen, tunnel.TunnelServer.RecordType = maxQnameLen, "cname"
		var mu sync.Mutex
		var largest int // packet with new data
		var next uint32 // the number after the highest one of the segments
		tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, address)
			return readConn{conn, func(answer []byte) {
				message, err := dns.MessageFromWireFormat(answer)
				if err != nil || len(message.Answer) == 0 {
					return
				}
				payload, err := dns.DecodeRDataCNAME(message.Answer[0].Data, tunnel.TunnelServer.Addr)
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				for len(payload) >= 2 {
					n := 2 + int(binary.BigEndian.Uint16(payload))
					for q := payload[2:n]; len(q) >= kcp.IKCP_OVERHEAD; q = q[kcp.IKCP_OVERHEAD+binary.LittleEndian.Uint32(q[20:]):] {
						if sn := binary.LittleEndian.Uint32(q[12:]); q[4] == kcp.IKCP_CMD_PUSH && sn >= next {
							next, largest = sn+1, max(largest, n-2)
						}
					}
					payload = payload[n:]
				}
			}}, err
		}
		connectTunnel(t, tunnel).Close()
		for _, names := range [][]string{{"t.example.com"}, {"a-domain-with-a-long-name.example.com", "t.example.com"}} {
			list, err := newDomainList(mustParseNames(t, names...), d.current.Load())
			if err != nil {
				t.Fatal(err)
			}
			d.current.Store(list)
			mu.Lock()
			largest = 0
			mu.Unlock()
			stream, err := tunnel.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			stream.SetDeadline(time.Now().Add(40 * time.Second))
			if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			if expected := d.mtu([]uint16{recordType}, maxNameLen); largest != expected {
				t.Errorf("names of %d octets, %v: the largest packet has %d bytes, expected %d", maxQnameLen, list, largest, expected)
			}
			mu.Unlock()
		}
	}
}

// While the list changes again and again, the clients of domains that stay notice nothing.
func TestDomainsChangeUnderLoad(t *testing.T) {
	setRecordType(t, "cname")
	f := newDomainFile(t, "t.example.com")
	d := f.domains()
	d.interval = time.Millisecond
	hook := recordLog(t, log.InfoLevel)
	relayAddr, pubkey, _, refused := newDomainServer(t, d, func(conn net.Conn) { io.Copy(conn, conn) })
	var clients sync.WaitGroup
	for i := range 3 {
		tunnel := newClient(t, relayAddr, pubkey)
		defer tunnel.Close()
		tunnel.TunnelServer.RecordType = "cname"
		stream := connectTunnel(t, tunnel)
		clients.Go(func() {
			for range 5 {
				if err := roundTrip(stream, 10_000); err != nil {
					t.Errorf("client %d: %v", i, err)
					return
				}
			}
		})
	}
	var done atomic.Bool
	go func() { clients.Wait(); done.Store(true) }()
	for i := 0; !done.Load() || i < 100; i++ {
		f.set([]string{strings.Repeat("x", i%40+1) + ".example.com", "t.example.com"}[i%2:]...)
		time.Sleep(time.Millisecond)
	}
	if added, removed := logged(hook, "domain added"), logged(hook, "domain removed"); added < 5 || removed < 5 {
		t.Errorf("%d domains added and %d removed", added, removed)
	}
	if n := refused.Load(); n > 0 {
		t.Errorf("%d queries refused", n)
	}
	if n := logged(hook, "the domains stay"); n > 0 && runtime.GOOS != "windows" { // it can refuse to read a file that is just being replaced
		t.Errorf("%d times, the server could not read the file", n)
	}
}

// The program answers for the domains of the options, or of the file, and says which ones. Other
// programs read these lines.
func TestDomainOptions(t *testing.T) {
	const started = "effective MTU"
	file := newDomainFile(t, "t.example.com", "u.example.com")
	wrong := newDomainFile(t, "t.example.com", "a.t.example.com")
	empty := newDomainFile(t)
	const both = "level=info msg=\"serving domain: t.example.com\"\n TIME level=info msg=\"serving domain: u.example.com\"\n"
	for _, test := range []struct {
		args     string
		expected string
		starts   bool
	}{
		{"-domain t.example.com", "level=info msg=\"serving domain: t.example.com\"\n", true},
		{"-domain t.example.com -domain u.example.com", both, true},
		{"-domain t.example.com -domain T.example.com. -domain u.example.com", both, true},
		{"-domain-file " + file.name, both, true},
		{"-domain-file " + file.name + " -domain t.example.com", "only one of -domain and -domain-file may be used", false},
		{"-domain-file= ", "the -domain option is required, or -domain-file", false},
		{"-domain= ", "the -domain option is required, or -domain-file", false},
		{"-domain t.example.com -domain= ", "the -domain option is required, or -domain-file", false},
		{"-domain t.example.com -domain a..b", `invalid domain "a..b"`, false},
		{"-domain t.example.com,u.example.com", `invalid domain "t.example.com,u.example.com": a domain has only the letters`, false},
		{"-domain .", `invalid domain ".": a domain has only the letters`, false},
		{"-domain my_t.example.com", "level=info msg=\"serving domain: my_t.example.com\"\n", true},
		{"-domain t.example.com -domain a.t.example.com", "a.t.example.com is below t.example.com", false},
		{"-domain-file " + wrong.name, "a.t.example.com is below t.example.com", false},
		{"-domain-file " + file.name + ".missing", "cannot read the domains: ", false},
		{"-domain-file " + empty.name, "cannot read the domains: " + empty.name + ": there is no domain", false},
		{"-domain t.example.com -upstream unix:app.sock", "for a Unix socket, the path must have a slash", true},
		{"-domain t.example.com -upstream unix:8000", "for a Unix socket, the path must have a slash", true},
	} {
		output := regexp.MustCompile(`time="[^"]*"`).ReplaceAllString(runServerProgram(t, started, test.args), " TIME")
		if !strings.Contains(output, test.expected) || strings.Contains(output, started) != test.starts {
			t.Errorf("%s: expected %q, got:\n%s", test.args, test.expected, output)
		}
	}
}

// The running program takes a new file within seconds.
func TestDomainFileOfProgram(t *testing.T) {
	file := newDomainFile(t, "t.example.com", "u.example.com")
	cmd := exec.Command(os.Args[0], "-udp", "127.0.0.1:0", "-domain-file", file.name, "-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9")
	cmd.Env = append(os.Environ(), runServer+"=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	lines := bufio.NewScanner(stderr)
	// expect returns the line of the log with text.
	expect := func(text string) string {
		t.Helper()
		timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }) // the server looks once a second
		defer timer.Stop()
		var output string
		for lines.Scan() {
			if output += lines.Text() + "\n"; strings.Contains(lines.Text(), text) {
				return lines.Text()
			}
		}
		t.Fatalf("no %q in the log:\n%s", text, output)
		return ""
	}
	_, addr, _ := strings.Cut(strings.TrimSuffix(expect("DNS over TCP: listening on"), `"`), "listening on ")
	expect("effective MTU")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ask := func(domain string, qtype uint16) (flags uint16) {
		t.Helper()
		query := &dns.Message{Question: []dns.Question{{Name: mustParseNames(t, domain)[0], Type: qtype, Class: dns.ClassIN}}}
		buf, err := query.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Minute))
		if err := writeMessage(conn, buf); err != nil {
			t.Fatal(err)
		}
		if buf, err = readMessage(conn); err != nil {
			t.Fatal(err)
		}
		m, err := dns.MessageFromWireFormat(buf)
		if err != nil || len(m.Answer) > 0 {
			t.Fatalf("%s: %+v, %v", domain, m, err)
		}
		return m.Flags
	}
	serves := func(domain string, expected bool) {
		t.Helper()
		if flags := ask(domain, dns.RRTypeNS); flags != map[bool]uint16{true: 0x8400, false: 0x8003}[expected] {
			t.Errorf("%s: %04x, expected that the server has it: %v", domain, flags, expected)
		}
	}
	serves("t.example.com", true)
	serves("u.example.com", true)
	serves("v.example.com", false)
	// The NS record can be for a name above the domains, and BIND with strict minimisation asks for it.
	serves("example.com", true)
	serves("example.net", false)
	serves("ample.com", false)
	serves(".", false)
	serves("com", false) // no top-level domain has the record
	if flags := ask("example.com", dns.RRTypeA); flags != 0x8003 {
		t.Errorf("a query of type A for a name above the domains: %04x", flags)
	}
	file.set("v.example.com", "t.example.com", "")
	expect(`level=info msg="domain added: v.example.com"`)
	expect(`level=info msg="domain removed: u.example.com"`)
	serves("t.example.com", true)
	serves("u.example.com", false)
	serves("v.example.com", true)
	file.set("v.example.com", "t example.com")
	expect(`level=warning msg="the domains stay as they are: `)
	serves("t.example.com", true)
	serves("v.example.com", true)
	file.set("v.example.com", "t.example.com")
	expect(`level=info msg="the domain file is right again"`)
}
