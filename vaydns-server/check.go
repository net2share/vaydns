package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/process"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// checkedSettings is what -check prints: all that the server knows after it has read its settings and files, except for secrets. The names
// are public, and programs read them: they must not change within v0.4, but there can be more. A value with a flag has its name, and is written as the
// flag takes it.
type checkedSettings struct {
	Version   string `json:"version"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`

	PublicKey   string `json:"public_key"` // empty with a new key
	KeySource   string `json:"key_source"` // "file", "flag", or "new" if the server would make one at each start
	PrivkeyFile string `json:"privkey_file"`

	Domains        []string      `json:"domains"`
	DomainCount    int           `json:"domain_count"`
	DomainFile     string        `json:"domain_file"`
	ShortestDomain checkedDomain `json:"shortest_domain"` // the first one of this length
	LongestDomain  checkedDomain `json:"longest_domain"`

	UDP            string `json:"udp"`
	TCP            string `json:"tcp"`
	Upstream       string `json:"upstream"`
	Fallback       string `json:"fallback"`
	MTU            int    `json:"mtu"`
	IdleTimeout    string `json:"idle_timeout"`
	SessionTimeout string `json:"session_timeout"` // after which a session ends without a packet
	OutageTimeout  string `json:"outage_timeout"`  // the same for one that is in use
	Keepalive      string `json:"keepalive"`
	QueueSize      int    `json:"queue_size"`
	KCPWindowSize  int    `json:"kcp_window_size"`
	QueueOverflow  string `json:"queue_overflow"`
	SilentMemory   string `json:"max_silent_memory"`
	SilentBytes    int64  `json:"max_silent_memory_bytes"` // what this means here
	LogLevel       string `json:"log_level"`

	// AnswerBytes is how much data fits into an answer for a client with the default settings, for each record type that it can use. The
	// domain with the least room counts, because a client can use all of them.
	AnswerBytes map[string]int    `json:"answer_bytes"`
	Limits      checkedLimits     `json:"limits"`
	Deprecated  checkedDeprecated `json:"deprecated"`
	Warnings    []string          `json:"warnings"` // of a start, except for what only opening a port shows
}

// checkedDomain is what one domain allows alone, for clients with the default settings.
type checkedDomain struct {
	Name        string         `json:"name"`
	Length      int            `json:"length"`      // in characters
	QueryBytes  int            `json:"query_bytes"` // 0 if such clients cannot use it
	AnswerBytes map[string]int `json:"answer_bytes"`
}

type checkedLimits struct {
	MinMTU               int            `json:"min_mtu"`         // with less, the server does not start
	MinMTUByType         map[string]int `json:"min_mtu_by_type"` // with less, clients cannot use the type; only those for which -mtu matters
	MaxMTU               int            `json:"max_mtu"`
	MaxDomainLength      int            `json:"max_domain_length"` // in characters, for clients with the default settings
	MaxDomainFileBytes   int            `json:"max_domain_file_bytes"`
	MinQueueSize         int            `json:"min_queue_size"`
	MaxKCPWindowSize     int            `json:"max_kcp_window_size"`
	MaxPendingSessions   int            `json:"max_pending_sessions"`
	HandshakeTimeout     string         `json:"handshake_timeout"`
	UpstreamDialTimeout  string         `json:"upstream_dial_timeout"`
	MaxStreamsPerSession int            `json:"max_streams_per_session"`
	MaxTCPConnections    int            `json:"max_tcp_connections"`
	TCPIdleTimeout       string         `json:"tcp_idle_timeout"`
	MaxFallbackSenders   int            `json:"max_fallback_senders"`
	FallbackIdleTimeout  string         `json:"fallback_idle_timeout"`
	DomainFileInterval   string         `json:"domain_file_interval"`
	AnswerTTL            string         `json:"answer_ttl"`
	MaxMessageBytes      int            `json:"max_message_bytes"`     // a whole DNS query
	UDPReadBufferBytes   int            `json:"udp_read_buffer_bytes"` // what the server asks for; the system may allow less
}

// checkedDeprecated has the flags that go away in v0.5, and these names with them.
// -queue-size, -kcp-window-size and -queue-overflow are not here, because programs already read their names above. Those go away in v0.5 too.
type checkedDeprecated struct {
	DnsttCompat  bool   `json:"dnstt_compat"`
	ClientIDSize []int  `json:"clientid_size"` // all that the server accepts
	RecordType   string `json:"record_type"`
}

// print writes the settings to standard output, after it has added what follows from the domains and from global variables.
func (s *checkedSettings) print(list *domainList, wireConfig turbotunnel.WireConfig) error {
	s.GoVersion, s.Platform = runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH
	s.MTU = maxUDPPayload

	forms := make(map[string]uint16) // by name
	for _, form := range servedForms() {
		if recordType != allTypes {
			form = recordType
		}
		forms[typeName(form)] = formOf(form)
	}
	shortest, longest := list.domains[0], list.domains[0]
	for _, d := range list.domains {
		s.Domains = append(s.Domains, d.String())
		if n := len(d.String()); n < len(shortest.String()) {
			shortest = d
		} else if n > len(longest.String()) {
			longest = d
		}
	}
	s.DomainCount = len(s.Domains)
	about := func(d *tunnelDomain) checkedDomain {
		c := checkedDomain{d.String(), len(d.String()), queryBytes(nameLen(d.name)-1, wireConfig), make(map[string]int)}
		for name, form := range forms {
			if space := d.spaces[form]; space != nil {
				c.AnswerBytes[name] = space.sizes.mtu(usualNameLen) // as in the log
			}
		}
		return c
	}
	s.ShortestDomain, s.LongestDomain = about(shortest), about(longest)

	s.AnswerBytes = make(map[string]int)
	minMTUs := make(map[string]int)
	for name, form := range forms {
		if space := list.least[sizeGroup(form)]; space != nil && (nameBased(form) || list.domains[0].spaces[form] != nil) { // as in logSizes
			s.AnswerBytes[name] = space.sizes.mtu(usualNameLen)
		}
		if !nameBased(form) {
			minMTUs[name] = leastMTU(form)
		}
	}
	longestUsable := 0
	for queryBytes(1+longestUsable+1, wireConfig) > 0 {
		longestUsable++
	}
	s.Limits = checkedLimits{
		MinMTU:               minMTUs[typeName(servedForms()[0])], // see newTunnelDomain
		MinMTUByType:         minMTUs,
		MaxMTU:               maxClientPayload,
		MaxDomainLength:      longestUsable,
		MaxDomainFileBytes:   maxDomainFile,
		MinQueueSize:         minQueueSize,
		MaxKCPWindowSize:     kcpcheck.MaxWindow,
		MaxPendingSessions:   maxPendingSessions,
		HandshakeTimeout:     defaultHandshakeTimeout.String(),
		UpstreamDialTimeout:  upstreamDialTimeout.String(),
		MaxStreamsPerSession: maxStreams,
		MaxTCPConnections:    maxTCPConns,
		TCPIdleTimeout:       tcpTimeout.String(),
		MaxFallbackSenders:   maxFallbackSessions,
		FallbackIdleTimeout:  fallbackIdleTimeout.String(),
		DomainFileInterval:   domainFileInterval.String(),
		AnswerTTL:            (responseTTL * time.Second).String(),
		MaxMessageBytes:      maxQuery,
		UDPReadBufferBytes:   udpReadBuffer,
	}
	s.Deprecated = checkedDeprecated{wireConfig.IsDnstt(), []int{turbotunnel.DefaultClientIDSize, oldIDSize}, "all"}
	if wireConfig.ClientIDSize > 0 {
		s.Deprecated.ClientIDSize = []int{wireConfig.ClientIDSize}
	}
	if recordType != allTypes {
		s.Deprecated.RecordType = typeName(recordType)
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	out.SetEscapeHTML(false)
	return out.Encode(s)
}

// queryBytes returns how much data a client with the default settings puts into a query below a domain of so many octets, without the end of
// the name, or 0 if it cannot use the domain. See longDomain, and client.DNSNameCapacity.
func queryBytes(octets int, wireConfig turbotunnel.WireConfig) int {
	longestName, sizes := 101, []int{turbotunnel.DefaultClientIDSize, oldIDSize} // clients take the second size if the first one leaves little room
	if wireConfig.ClientIDSize > 0 {
		sizes = []int{wireConfig.ClientIDSize}
	}
	if wireConfig.IsDnstt() {
		longestName = 253
	}
	for i, size := range sizes {
		least := 25
		if i < len(sizes)-1 {
			least = 30 // see shortIDMTU in the client
		}
		wireConfig.ClientIDSize = size
		if n := (longestName-octets)*63/64*5/8 - wireConfig.DataOverhead(); n >= least {
			return n
		}
	}
	return 0
}

// checkFormatter lets only errors into the log, and collects the warnings. It is only for one goroutine: logrus calls a
// formatter without a lock.
type checkFormatter struct {
	log.Formatter
	warnings []string
}

func (f *checkFormatter) Format(entry *log.Entry) ([]byte, error) {
	switch {
	case entry.Level < log.WarnLevel:
		return f.Formatter.Format(entry)
	case entry.Level == log.WarnLevel && !slices.Contains(f.warnings, entry.Message): // -udp and -tcp can have the same one
		f.warnings = append(f.warnings, entry.Message)
	}
	return nil, nil
}

// hasKey returns whether one word of s is a key, or nearly one, such as in the output of -gen-key. The names in a path are not words: they
// can look the same, for example those of Docker's volumes.
func hasKey(s string) bool {
	words := strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'`“”‘’„,;:=()<>", r) })
	return slices.ContainsFunc(words, func(word string) bool {
		word = strings.TrimPrefix(strings.ToLower(word), "0x")
		return len(word) > 2*noise.KeyLen-5 && len(word) < 2*noise.KeyLen+5 && strings.Trim(word, "0123456789abcdef") == ""
	})
}

// refuseKeys ends the program if a flag that is not for a key has one. Otherwise, the message about the wrong value, or the output of
// -check, would show it. It must come before the flags are parsed: for a number, package flag shows the value.
func refuseKeys(args []string) {
	for i, arg := range args {
		name, value, ok := strings.Cut(arg, "=")
		if !ok && i > 0 {
			name, value = args[i-1], arg
		}
		f := flag.Lookup(strings.TrimLeft(name, "-"))
		if f == nil || !strings.HasPrefix(name, "-") || f.Name == "privkey" || f.Name == "privkey-file" || !hasKey(value) {
			continue
		}
		if _, err := os.Stat(value); err == nil {
			continue // a file with such a name
		}
		fmt.Fprintf(os.Stderr, "-%s: this is a key\n", f.Name)
		os.Exit(process.ExitConfig)
	}
}

// warnNoAddress warns if host has only digits and dots, and is no IP address: it is never a name either.
func warnNoAddress(source, host string) {
	if host != "" && strings.Trim(host, "0123456789.") == "" && net.ParseIP(host) == nil {
		log.Warnf("%s: %s is not an IP address", source, host)
	}
}

// checkAddr is net.ResolveUDPAddr for the address of the flag source, also for the ports of TCP. But it looks up no name: if the host is
// one, addr is nil.
func checkAddr(source, network, address string) (addr *net.UDPAddr, err error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	number, err := net.LookupPort(network, port)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if host == "" {
		ip = net.IPv6unspecified
	}
	if ip == nil {
		warnNoAddress(source, host)
		return nil, nil
	}
	return &net.UDPAddr{IP: ip, Port: number}, nil
}

// listenError returns err as net.Listen does.
func listenError(network string, err error) error {
	if err == nil {
		return nil
	}
	return &net.OpError{Op: "listen", Net: network, Err: err}
}
