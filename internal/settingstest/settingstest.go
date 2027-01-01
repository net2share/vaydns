// Package settingstest has settings of the client that are allowed and others that are
// not. The tests of the library and of the client program use the same table, because both
// must treat them alike.
package settingstest

import (
	"math"
	"strings"
	"time"
)

// A Setting is a value of one or more settings.
type Setting struct {
	Fields map[string]any // by the name in client.Resolver, TunnelServer or Tunnel
	Args   []string       // the same for the program; nil if it has no flag
	Err    string         // part of the error; empty if the setting is allowed
	Scope  Scope          // who returns the error
}

// Scope says who refuses a Setting. The program is stricter than the library in some points:
// it has never accepted these values, while the library has always worked with them.
type Scope int

const (
	Everywhere  Scope = iota // the step that uses it, ListenAndServe and the program
	ServeOnly                // ListenAndServe and the program; the single steps go on
	ProgramOnly              // only the program
)

const (
	Domain = "t.example.com"
	Addr   = "127.0.0.1:9" // of the resolver
)

// PubKey is a valid key.
var PubKey = strings.Repeat("01", 32)

type fields map[string]any

func args(s string) []string { return strings.Fields(s) }

// Settings are to be added to a tunnel over UDP with Domain, Addr and PubKey.
var Settings = []Setting{
	{fields{}, args(""), "", Everywhere},

	{fields{"KeepAlive": -time.Second}, args("-keepalive -1s"), "KeepAlive (-1s) must not be negative", Everywhere},
	{fields{"HandshakeTimeout": -time.Second}, nil, "HandshakeTimeout (-1s) must not be negative", Everywhere},
	{fields{"IdleTimeout": time.Second, "KeepAlive": time.Duration(0)}, args("-idle-timeout 1s -keepalive 0"), "KeepAlive (2s) must not be longer than IdleTimeout (1s)", Everywhere},
	{fields{"IdleTimeout": -time.Second}, args("-idle-timeout -1s"), "(-1s)", Everywhere},
	{fields{"IdleTimeout": time.Second}, args("-idle-timeout 1s"), "(1s)", Everywhere},
	{fields{"KeepAlive": 11 * time.Second}, args("-keepalive 11s"), "(10s)", Everywhere},
	{fields{"KeepAlive": 10 * time.Second}, args("-keepalive 10s"), "-keepalive (10s) must be less than -idle-timeout (10s)", ProgramOnly},
	{fields{"KeepAlive": 9 * time.Second}, args("-keepalive 9s"), "", Everywhere},
	{fields{"IdleTimeout": 1000000 * time.Hour}, args("-idle-timeout 1000000h"), "", Everywhere},
	{fields{"OpenStreamTimeout": -time.Second}, args("-open-stream-timeout -1s"), "(-1s)", ServeOnly},
	{fields{"SessionCheckInterval": -time.Second}, args("-session-check-interval -1s"), "(-1s)", ServeOnly},
	{fields{"ReconnectMinDelay": -time.Second}, args("-reconnect-min -1s"), "-reconnect-min (-1s) must be greater than 0", ProgramOnly},
	{fields{"ReconnectMaxDelay": -time.Second}, args("-reconnect-max -1s"), "-reconnect-max (-1s) must not be less than -reconnect-min (1s)", ProgramOnly},
	{fields{"ReconnectMinDelay": 3 * time.Second, "ReconnectMaxDelay": time.Second}, args("-reconnect-min 3s -reconnect-max 1s"),
		"-reconnect-max (1s) must not be less than -reconnect-min (3s)", ProgramOnly},
	{fields{"ReconnectMinDelay": time.Minute}, args("-reconnect-min 1m"), "-reconnect-max (30s) must not be less than -reconnect-min (1m0s)", ProgramOnly},
	{fields{"ReconnectMinDelay": time.Second, "ReconnectMaxDelay": time.Second}, args("-reconnect-min 1s -reconnect-max 1s"), "", Everywhere},
	{fields{"MaxStreams": -1}, args("-max-streams -1"), "", Everywhere},

	{fields{"PacketQueueSize": -1}, args("-queue-size -1"), "-queue-size (-1) must be greater than 0", ProgramOnly},
	{fields{"PacketQueueSize": 1}, args("-queue-size 1"), "", Everywhere},
	{fields{"KCPWindowSize": -1}, args("-kcp-window-size -1"), "-kcp-window-size (-1) must be between 0 and", ProgramOnly},
	{fields{"KCPWindowSize": 513}, args("-kcp-window-size 513"), "-kcp-window-size (513) must be between 0 and -queue-size (512)", ProgramOnly},
	{fields{"KCPWindowSize": 512}, args("-kcp-window-size 512"), "", Everywhere},
	{fields{"MaxStreamBuffer": 256<<10 - 1}, nil, "MaxStreamBuffer (262143 bytes) must be at least 262144", Everywhere},
	{fields{"MaxStreamBuffer": -1}, nil, "MaxStreamBuffer (-1 bytes) must be at least 262144", Everywhere},
	{fields{"MaxStreamBuffer": 256 << 10}, nil, "", Everywhere},
	{fields{"MaxStreamBuffer": 16 << 20}, nil, "MaxSessionBuffer (16777216 bytes) must be at least twice MaxStreamBuffer (16777216)", Everywhere},
	{fields{"MaxSessionBuffer": 512<<10 - 1}, nil, "MaxSessionBuffer (524287 bytes) must be at least twice MaxStreamBuffer (262144)", Everywhere},
	{fields{"MaxSessionBuffer": 512 << 10}, nil, "", Everywhere},
	{fields{"MaxSessionBuffer": 1 << 20, "MaxStreamBuffer": 1 << 20}, nil, "at least twice MaxStreamBuffer (1048576), or one paused download stops all others", Everywhere},
	{fields{"MaxSessionBuffer": 2 << 20, "MaxStreamBuffer": 1 << 20}, nil, "", Everywhere},
	{fields{"QueueOverflowMode": "banana"}, args("-queue-overflow banana"), `invalid queue overflow mode "banana"`, Everywhere},
	{fields{"QueueOverflowMode": "drop\n"}, []string{"-queue-overflow", "drop\n"}, `-queue-overflow: invalid queue overflow mode "drop\n"`, ProgramOnly},
	{fields{"QueueOverflowMode": "Block"}, args("-queue-overflow Block"), "", Everywhere},

	{fields{"RecordType": "cnmae"}, args("-record-type cnmae"), `unknown record type "cnmae"`, Everywhere},
	{fields{"RecordType": "CNAME"}, args("-record-type CNAME"), "", Everywhere},
	{fields{"RecordType": "65280"}, args("-record-type 65280"), "", Everywhere},
	{fields{"RecordType": "65534"}, args("-record-type 65534"), "", Everywhere},
	{fields{"RecordType": "65279"}, args("-record-type 65279"), "a number for private use from 65280 to 65534", Everywhere},
	{fields{"RecordType": "65535"}, args("-record-type 65535"), "a number for private use from 65280 to 65534", Everywhere},
	{fields{"RecordType": "16"}, args("-record-type 16"), "a number for private use from 65280 to 65534", Everywhere},
	{fields{"RecordType": "txt\n"}, []string{"-record-type", "txt\n"}, `-record-type: unknown record type "txt\n"`, ProgramOnly},
	// The type has no effect with DnsttCompat, which the log says.
	{fields{"RecordType": "cnmae", "DnsttCompat": true}, args("-record-type cnmae -dnstt-compat"), `-record-type: unknown record type "cnmae"`, ProgramOnly},
	{fields{"RecordType": "cname", "DnsttCompat": true}, args("-record-type cname -dnstt-compat"), "", Everywhere},

	// With DnsttCompat, the defaults are 10s and 2m.
	{fields{"DnsttCompat": true, "KeepAlive": 10 * time.Second}, args("-dnstt-compat -keepalive 10s"), "", Everywhere},
	{fields{"DnsttCompat": true, "KeepAlive": 121 * time.Second}, args("-dnstt-compat -keepalive 121s"), "(2m0s)", Everywhere},
	{fields{"DnsttCompat": true, "IdleTimeout": 9 * time.Second}, args("-dnstt-compat -idle-timeout 9s"), "(9s)", Everywhere},

	{fields{"ClientIDSize": -1}, args("-clientid-size -1"), "", Everywhere},
	{fields{"ClientIDSize": 40}, args("-clientid-size 40"), "decreasing ClientIDSize (currently 40)", Everywhere},
	{fields{"ClientIDSize": 40, "DnsttCompat": true}, args("-clientid-size 40 -dnstt-compat"), "", Everywhere}, // no effect
	{fields{"ClientIDSize": 1}, args("-clientid-size 1"), "", Everywhere},
	{fields{"MaxQnameLen": -1}, args("-max-qname-len -1"), "", Everywhere},
	{fields{"MaxQnameLen": 50}, args("-max-qname-len 50"), "increasing MaxQnameLen (currently 50)", Everywhere},
	{fields{"MaxQnameLen": 255}, args("-max-qname-len 255"), "", Everywhere}, // like 253
	{fields{"Addr": strings.Repeat("a", 43) + ".example.com", "MaxQnameLen": 101}, args("-domain " + strings.Repeat("a", 43) + ".example.com"), "try using a shorter domain or increasing MaxQnameLen (currently 101)", Everywhere},
	{fields{"MaxNumLabels": -1}, args("-max-num-labels -1"), "", Everywhere},
	{fields{"MaxNumLabels": 1}, args("-max-num-labels 1"), "", Everywhere},
	{fields{"MTU": -1}, nil, "", Everywhere},
	{fields{"MTU": 24}, nil, "MTU (24) must be at least 25", Everywhere},
	{fields{"MTU": 25}, nil, "", Everywhere},
	{fields{"MTU": 1000}, nil, "", Everywhere}, // an upper limit
	{fields{"RPS": -1.0}, args("-rps -1"), "", Everywhere},
	{fields{"RPS": math.NaN()}, args("-rps NaN"), "", Everywhere},
	{fields{"RPS": math.Inf(1)}, args("-rps Inf"), "", Everywhere},
	{fields{"Resolver.RPS": -1.0}, args("-rps-per-resolver -1"), "", Everywhere},
	{fields{"Resolver.RPS": math.NaN()}, args("-rps-per-resolver NaN"), "", Everywhere},
	{fields{"Resolver.RPS": math.Inf(1)}, args("-rps-per-resolver Inf"), "", Everywhere},

	{fields{"Addr": " t.example.com"}, []string{"-domain", " t.example.com"}, "the domain has a space at one end", Everywhere},
	{fields{"Addr": "t.example.com\n"}, []string{"-domain", "t.example.com\n"}, "the domain has a space at one end", Everywhere},
	{fields{"Addr": "t.example.com.\u00a0"}, []string{"-domain", "t.example.com.\u00a0"}, "the domain has a space at one end", Everywhere},
	{fields{"Addr": "t.exa\x00mple.com"}, nil, "or a control character", Everywhere},
	{fields{"Addr": "https://t.example.com"}, args("-domain https://t.example.com"), "a URL is not a domain", Everywhere},
	// All these names work with a server that has the same.
	{fields{"Addr": "."}, args("-domain ."), "", Everywhere},
	{fields{"Addr": "T.Example.COM."}, args("-domain T.Example.COM."), "", Everywhere},
	{fields{"Addr": "_dns.t_1.example.com"}, args("-domain _dns.t_1.example.com"), "", Everywhere},
	{fields{"Addr": "a+b*c!d@e.0/26.\"q\".example.com"}, args("-domain a+b*c!d@e.0/26.\"q\".example.com"), "", Everywhere},
	{fields{"Addr": "a b.a:53.example.com"}, []string{"-domain", "a b.a:53.example.com"}, "", Everywhere},
	{fields{"Addr": "bücher.نمونه\u200cها.example"}, args("-domain bücher.نمونه\u200cها.example"), "", Everywhere},
	{fields{"Addr": strings.Repeat("a", 63) + ".example.com", "MaxQnameLen": 253}, args("-max-qname-len 253 -domain " + strings.Repeat("a", 63) + ".example.com"), "", Everywhere},

	{fields{"PubKey": ""}, args("-pubkey="), "key", Everywhere},
	{fields{"PubKey": "0101"}, args("-pubkey 0101"), "length is 2, expected 32", Everywhere},
	{fields{"PubKey": PubKey + "\n"}, []string{"-pubkey", PubKey + "\n"}, "invalid hex key", Everywhere},

	{fields{"ResolverAddr": "192.0.2.1"}, args("-udp= -udp 192.0.2.1"), `invalid ResolverAddr "192.0.2.1"`, Everywhere},
	{fields{"ResolverType": "quic"}, nil, `ResolverType: unsupported resolver type: "quic" (want udp, tcp, dot or doh)`, Everywhere},
	{fields{"ResolverType": "tcp", "ResolverAddr": "192.0.2.1"}, args("-udp= -tcp 192.0.2.1"), `invalid ResolverAddr "192.0.2.1"`, Everywhere},
	{fields{"ResolverType": "doh", "ResolverAddr": "resolver.example/dns-query"}, args("-udp= -doh resolver.example/dns-query"), `invalid ResolverAddr "resolver.example"`, Everywhere},
	{fields{"ResolverType": "dot", "ResolverAddr": "resolver.example"}, args("-udp= -dot resolver.example"), `invalid ResolverAddr "resolver.example"`, Everywhere},
	{fields{"UDPWorkers": -1}, args("-udp-workers -1"), "", Everywhere},
	{fields{"UDPWorkers": 200}, args("-udp-workers 200"), "", Everywhere},
	{fields{"UDPTimeout": -time.Second}, args("-udp-timeout -1s"), "", Everywhere},
	{fields{"UDPQueriesPerSocket": -2}, args("-udp-queries-per-socket -2"), "UDPQueriesPerSocket (-2) must be at least 1, or -1", Everywhere},
	{fields{"UDPQueriesPerSocket": -1}, args("-udp-queries-per-socket -1"), "", Everywhere},
	{fields{"UDPQueriesPerSocket": 10}, args("-udp-queries-per-socket 10"), "", Everywhere},

	// Also for a resolver without TLS.
	{fields{"Fingerprints": "Chorme"}, args("-utls Chorme"), `Fingerprints: unknown TLS fingerprint "Chorme"`, Everywhere},
	{fields{"Fingerprints": "None"}, args("-utls None"), `Fingerprints: unknown TLS fingerprint "None"`, Everywhere},
	{fields{"Fingerprints": "0*Firefox"}, args("-utls 0*Firefox"), "Fingerprints: all weights are zero", Everywhere},
	{fields{"Fingerprints": "Chrome,,Firefox"}, args("-utls Chrome,,Firefox"), "Fingerprints: unexpected", Everywhere},
	{fields{"Fingerprints": "none"}, args("-utls none"), "", Everywhere},
	{fields{"Fingerprints": "3*chrome,2*FIREFOX,none"}, args("-utls 3*chrome,2*FIREFOX,none"), "", Everywhere},
}
