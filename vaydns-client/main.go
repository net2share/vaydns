// vaydns-client is the client end of a DNS tunnel.
//
// Usage:
//
//	vaydns-client {-doh URL|-dot ADDR|-tcp ADDR|-udp ADDR}... [-pubkey HEX|-pubkey-file FILENAME] -domain DOMAIN -listen LOCALADDR
package main

import (
	"cmp"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/buildinfo"
	"github.com/net2share/vaydns/internal/process"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
)

var version string // set by the linker in the programs of a release

func readKeyFromFile(filename string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return noise.ReadKey(f)
}

// flagNames has the flags for the settings of the library, which calls them by its fields.
// The domain and the key are not among them: NewTunnelServer has other messages for these.
var flagNames = map[string]string{
	"ResolverAddr":         "-udp", // or another one, see nameResolvers
	"Fingerprints":         "-utls",
	"RecordType":           "-record-type",
	"DnsttCompat":          "-dnstt-compat",
	"ClientIDSize":         "-clientid-size",
	"MaxQnameLen":          "-max-qname-len",
	"MaxNumLabels":         "-max-num-labels",
	"RPS":                  "-rps",
	"Resolver.RPS":         "-rps-per-resolver",
	"IdleTimeout":          "-idle-timeout",
	"KeepAlive":            "-keepalive",
	"OpenStreamTimeout":    "-open-stream-timeout",
	"MaxStreams":           "-max-streams",
	"ReconnectMinDelay":    "-reconnect-min",
	"ReconnectMaxDelay":    "-reconnect-max",
	"SessionCheckInterval": "-session-check-interval",
	"HandshakeTimeout":     "handshake-timeout", // there is no flag
	"PacketQueueSize":      "-queue-size",
	"KCPWindowSize":        "-kcp-window-size",
	"QueueOverflowMode":    "-queue-overflow",
	"UDPWorkers":           "-udp-workers",
	"UDPTimeout":           "-udp-timeout",
	"UDPSharedSocket":      "-udp-shared-socket",
	"UDPQueriesPerSocket":  "-udp-queries-per-socket",
	"UDPAcceptErrors":      "-udp-accept-errors",
}

var word = regexp.MustCompile(`[^\s():=,;]+`)

// withFlagNames replaces the names of settings in a message of the library.
func withFlagNames(message string) string {
	return word.ReplaceAllStringFunc(message, func(w string) string { return cmp.Or(flagNames[w], w) })
}

// resolverFlag is a flag that adds a resolver of one type each time it is given. An empty value takes
// the ones before it back, as it did when only the last value counted. In v0.5, it is an error.
type resolverFlag struct {
	resolverType client.ResolverType
	list         *[]client.Resolver
}

func (f resolverFlag) String() string { return "" }

func (f resolverFlag) Set(addr string) error {
	if addr == "" {
		*f.list = slices.DeleteFunc(*f.list, func(r client.Resolver) bool { return r.ResolverType == f.resolverType })
		return nil
	}
	*f.list = append(*f.list, client.Resolver{ResolverType: f.resolverType, ResolverAddr: addr})
	return nil
}

// domainFlag adds a tunnel domain each time it is given. An empty value takes those before it back, as with resolverFlag.
type domainFlag struct{ list *[]string }

func (f domainFlag) String() string { return "" }

func (f domainFlag) Set(name string) error {
	if name == "" {
		*f.list = nil
		return nil
	}
	*f.list = append(*f.list, name)
	return nil
}

// newTunnelServer is client.NewTunnelServer for one or more domains.
func newTunnelServer(domains []string, pubkey string) (ts client.TunnelServer, err error) {
	var list []dns.Name
	for i, name := range domains {
		if strings.Contains(name, ",") {
			return ts, fmt.Errorf("invalid domain %q: use -domain once for each domain", name)
		}
		if ts, err = client.NewTunnelServer(name, pubkey); err != nil {
			return ts, err
		}
		list = append(list, ts.Addr)
		flagNames[fmt.Sprintf("Domains[%d]", i)] = "-domain"
	}
	if len(list) > 1 {
		ts.Addr, ts.Domains = nil, list
	}
	return ts, nil
}

// nameResolvers makes messages of the library about the resolvers use the flags they come from.
func nameResolvers(resolvers []client.Resolver) {
	if len(resolvers) == 1 {
		flagNames["ResolverAddr"] = "-" + string(resolvers[0].ResolverType)
		return
	}
	flagNames["ResolverAddr"] = "address"
	for i, r := range resolvers {
		flagNames[fmt.Sprintf("Resolvers[%d]", i)] = "-" + string(r.ResolverType)
	}
}

// formatter is for the log, where warnings and errors about the settings end up too.
type formatter struct{ log.TextFormatter }

func (f *formatter) Format(entry *log.Entry) ([]byte, error) {
	entry.Message = withFlagNames(entry.Message)
	return f.TextFormatter.Format(entry)
}

func main() {
	var showVersion bool
	var resolvers []client.Resolver
	var domains []string
	var listenAddr string
	var pubkeyFilename string
	var pubkeyString string
	var utlsDistribution string
	var maxQnameLen int
	var maxNumLabels int
	var rpsLimit float64
	var rpsPerResolver float64
	var idleTimeoutStr string
	var keepAliveStr string
	var reconnectMinStr string
	var reconnectMaxStr string
	var sessionCheckIntervalStr string
	var openStreamTimeoutStr string
	var maxStreams int
	var udpWorkers int
	var udpSharedSocket bool
	var udpTimeoutStr string
	var udpAcceptErrors bool
	var udpQueriesPerSocket int
	var compatDnstt bool
	var clientIDSize int
	var recordTypeStr string
	var queueSize int
	var kcpWindowSize int
	var queueOverflowStr string

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `Usage:
  %[1]s {-doh URL|-dot ADDR|-tcp ADDR|-udp ADDR}... -pubkey-file PUBKEYFILE -domain DOMAIN -listen LOCALADDR

Examples:
  %[1]s -doh https://resolver.example/dns-query -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
  %[1]s -dot resolver.example:853 -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000

`, os.Args[0])
		flag.CommandLine.VisitAll(func(f *flag.Flag) {
			if f.Name == "session-check-interval" {
				return
			}
			fmt.Fprintf(flag.CommandLine.Output(), "  -%s", f.Name)
			name, usage := flag.UnquoteUsage(f)
			if len(name) > 0 {
				fmt.Fprintf(flag.CommandLine.Output(), " %s", name)
			}
			if len(f.DefValue) > 0 {
				fmt.Fprintf(flag.CommandLine.Output(), " (default %s)", f.DefValue)
			}
			if len(usage) > 0 {
				fmt.Fprintf(flag.CommandLine.Output(), "\n    \t%s", usage)
			}
			fmt.Fprint(flag.CommandLine.Output(), "\n")
		})
		labels := client.FingerprintNames()
		fmt.Fprintf(flag.CommandLine.Output(), `
Known TLS fingerprints for -utls are:
`)
		i := 0
		for i < len(labels) {
			var line strings.Builder
			fmt.Fprintf(&line, "  %s", labels[i])
			w := 2 + len(labels[i])
			i++
			for i < len(labels) && w+1+len(labels[i]) <= 72 {
				fmt.Fprintf(&line, " %s", labels[i])
				w += 1 + len(labels[i])
				i++
			}
			fmt.Fprintln(flag.CommandLine.Output(), line.String())
		}
	}
	flag.Var(resolverFlag{client.ResolverTypeDOH, &resolvers}, "doh", "`URL` of a DoH resolver; -doh, -dot, -tcp and -udp can be given several times, and mixed, to use all these resolvers together; with -tcp or -udp, everybody on the way can see the tunnel domain")
	flag.Var(resolverFlag{client.ResolverTypeDOT, &resolvers}, "dot", "`address` of a DoT resolver")
	flag.StringVar(&pubkeyString, "pubkey", "", fmt.Sprintf("server public key (%d hex digits)", noise.KeyLen*2))
	flag.StringVar(&pubkeyFilename, "pubkey-file", "", "read server public key from file")
	flag.Var(resolverFlag{client.ResolverTypeUDP, &resolvers}, "udp", "`address` of a UDP DNS resolver (not encrypted)")
	flag.Var(resolverFlag{client.ResolverTypeTCP, &resolvers}, "tcp", "`address` of a TCP DNS resolver (not encrypted)")
	flag.StringVar(&utlsDistribution, "utls",
		client.DefaultFingerprints,
		"choose TLS fingerprint from weighted distribution")
	flag.Var(domainFlag{&domains}, "domain", "tunnel `domain` (e.g., t.example.com); several domains of the same server can be given, to use all of them together (server v0.4.0 or later)")
	flag.StringVar(&listenAddr, "listen", "", "TCP address to listen on for local connections (e.g., 127.0.0.1:7000)")
	flag.IntVar(&maxQnameLen, "max-qname-len", client.DefaultMaxQnameLen, "maximum total QNAME length in wire format (0 = default, 253 with -dnstt-compat); v0.5 has -max-name-length instead, which counts the characters, one less")
	flag.IntVar(&maxNumLabels, "max-num-labels", 0, "maximum number of data labels in query name (0 = unlimited)")
	flag.Float64Var(&rpsLimit, "rps", 0, "limit outgoing DNS queries per second, for all resolvers together (0 = unlimited)")
	flag.Float64Var(&rpsPerResolver, "rps-per-resolver", 0, "the same limit for each resolver by itself (0 = none of its own); with -rps, both count")
	flag.StringVar(&idleTimeoutStr, "idle-timeout", client.DefaultIdleTimeout.String(), "session idle timeout (e.g. 10s, 1m); reconnects after 1.5 times this without data from the server, or after 12 times this, at most 2m, but at least twice this, if it does not answer at all")
	flag.StringVar(&keepAliveStr, "keepalive", client.DefaultKeepAlive.String(), "keepalive ping interval (e.g. 2s, 500ms); must be less than idle-timeout")
	flag.StringVar(&reconnectMinStr, "reconnect-min", client.DefaultReconnectDelay.String(), "minimum delay before retrying session creation (e.g. 500ms, 1s)")
	flag.StringVar(&reconnectMaxStr, "reconnect-max", client.DefaultReconnectMaxDelay.String(), "maximum delay before retrying session creation (e.g. 5s, 30s)")
	flag.StringVar(&sessionCheckIntervalStr, "session-check-interval", client.DefaultSessionCheckInterval.String(), "deprecated, but works as before in v0.4; goes away in v0.5: pause before the next local connection is accepted after an error such as too many open files (e.g. 100ms, 500ms)")
	flag.StringVar(&openStreamTimeoutStr, "open-stream-timeout", client.DefaultOpenStreamTimeout.String(), "how long a new connection may wait until it gets through (e.g. 5s, 20s; at most 30s)")
	flag.IntVar(&maxStreams, "max-streams", client.DefaultMaxStreams, "max concurrent streams per session (0 = unlimited)")
	flag.IntVar(&udpWorkers, "udp-workers", client.DefaultUDPWorkers, "number of concurrent UDP worker goroutines")
	flag.BoolVar(&udpSharedSocket, "udp-shared-socket", false, "use a single shared UDP socket instead of many")
	flag.StringVar(&udpTimeoutStr, "udp-timeout", client.DefaultUDPResponseTimeout.String(), "per-query UDP response timeout (e.g. 200ms, 1s)")
	flag.IntVar(&udpQueriesPerSocket, "udp-queries-per-socket", client.DefaultUDPQueriesPerSocket, "queries that a UDP worker sends from one socket before it opens a new one (-1 = keep the socket)")
	flag.BoolVar(&udpAcceptErrors, "udp-accept-errors", false, "accept the first DNS response, also an error or an empty one, instead of filtering them (disables censorship evasion)")
	flag.BoolVar(&compatDnstt, "dnstt-compat", false, "deprecated, goes away in v0.5: use original dnstt wire format (8-byte ClientID, padding prefixes)")
	flag.IntVar(&clientIDSize, "clientid-size", 0, "deprecated, but works as before in v0.4; goes away in v0.5: client ID size in bytes; 0 means 4, or 2 if the server does not understand 4, as before v0.3.0, or if a query has almost no room for data (ignored when -dnstt-compat is set)")
	flag.StringVar(&recordTypeStr, "record-type", "txt", "DNS record type for downstream data (txt, null, cname, a, aaaa, mx, ns, srv, caa, private, https, ptr), or the number of a type for private use from 65280 to 65534; private is 65399")
	flag.IntVar(&queueSize, "queue-size", turbotunnel.QueueSize, "deprecated, but works as before in v0.4; goes away in v0.5: packet queue size for transport and DNS layers; the default is best")
	flag.IntVar(&kcpWindowSize, "kcp-window-size", 0, "deprecated, but works as before in v0.4; goes away in v0.5: KCP send/receive window size in packets (0 = queue-size/2, which is best)")
	flag.StringVar(&queueOverflowStr, "queue-overflow", string(turbotunnel.DefaultQueueOverflowMode), "deprecated, but works as before in v0.4; goes away in v0.5: queue overflow behavior: drop (which is best) or block")

	var logLevel string
	flag.StringVar(&logLevel, "log-level", "info", "log level (debug, info, warning, error)")
	flag.BoolVar(&showVersion, "v", false, "print version and exit")
	process.ParseFlags()

	if showVersion {
		fmt.Println(buildinfo.Version(version))
		os.Exit(0)
	}

	level, err := log.ParseLevel(logLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid log level: %s\n", logLevel)
		os.Exit(process.ExitConfig)
	}
	log.SetLevel(level)
	log.SetFormatter(&formatter{log.TextFormatter{FullTimestamp: true, TimestampFormat: "2006-01-02 15:04:05"}})

	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "unexpected positional arguments\n")
		flag.Usage()
		os.Exit(process.ExitConfig)
	}
	if len(domains) == 0 {
		fmt.Fprintf(os.Stderr, "the -domain option is required\n")
		os.Exit(process.ExitConfig)
	}
	if listenAddr == "" {
		fmt.Fprintf(os.Stderr, "the -listen option is required\n")
		os.Exit(process.ExitConfig)
	}
	log.Infof("using domain: %s", strings.Join(domains, ", "))

	// Resolve public key.
	var pubkeyHex string
	if pubkeyFilename != "" && pubkeyString != "" {
		fmt.Fprintf(os.Stderr, "only one of -pubkey and -pubkey-file may be used\n")
		os.Exit(process.ExitConfig)
	} else if pubkeyFilename != "" {
		pubkey, err := readKeyFromFile(pubkeyFilename)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read pubkey from file: %v%s\n", err, process.AccessHint(err))
			os.Exit(process.ExitCode(err))
		}
		pubkeyHex = hex.EncodeToString(pubkey)
	} else if pubkeyString != "" {
		pubkeyHex = pubkeyString
	}
	if pubkeyHex == "" {
		fmt.Fprintf(os.Stderr, "the -pubkey or -pubkey-file option is required\n")
		os.Exit(process.ExitConfig)
	}

	if len(resolvers) == 0 {
		fmt.Fprintf(os.Stderr, "one of -doh, -dot, -tcp, or -udp is required\n")
		os.Exit(process.ExitConfig)
	}
	nameResolvers(resolvers)

	// Parse durations.
	idleTimeout, err := time.ParseDuration(idleTimeoutStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -idle-timeout: %v\n", err)
		os.Exit(process.ExitConfig)
	}
	keepAlive, err := time.ParseDuration(keepAliveStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -keepalive: %v\n", err)
		os.Exit(process.ExitConfig)
	}
	reconnectMinDelay, err := time.ParseDuration(reconnectMinStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -reconnect-min: %v\n", err)
		os.Exit(process.ExitConfig)
	}
	reconnectMaxDelay, err := time.ParseDuration(reconnectMaxStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -reconnect-max: %v\n", err)
		os.Exit(process.ExitConfig)
	}
	sessionCheckInterval, err := time.ParseDuration(sessionCheckIntervalStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -session-check-interval: %v\n", err)
		os.Exit(process.ExitConfig)
	}
	openStreamTimeout, err := time.ParseDuration(openStreamTimeoutStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -open-stream-timeout: %v\n", err)
		os.Exit(process.ExitConfig)
	}
	udpTimeout, err := time.ParseDuration(udpTimeoutStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -udp-timeout: %v\n", err)
		os.Exit(process.ExitConfig)
	}

	given := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	// Some defaults are different with -dnstt-compat.
	if compatDnstt {
		log.Warnf("-dnstt-compat is deprecated and goes away in v0.5. If the server is VayDNS, leave it out on both sides. For a dnstt server, use the original dnstt-client.")
		if !given["max-qname-len"] {
			maxQnameLen = 0 // the default of the library
		}
		if !given["idle-timeout"] {
			idleTimeout = client.DnsttIdleTimeout
		}
		if !given["keepalive"] {
			keepAlive = client.DnsttKeepAlive
		}
	} else if given["clientid-size"] {
		log.Warnf("-clientid-size is deprecated, but works as before in v0.4, so keep it if you need it; it goes away in v0.5")
	}
	for _, name := range []string{"queue-size", "kcp-window-size", "queue-overflow", "session-check-interval"} {
		if given[name] {
			log.Warnf("-%s is deprecated, but works as before in v0.4; it goes away in v0.5. Leave it out: the default is best", name)
		}
	}

	// The library checks the settings. It goes on with some values that this program has
	// never accepted: for programs that use it, 0 means the default, for example.
	_, recordTypeErr := dns.ParseRecordType(recordTypeStr)
	_, queueOverflowErr := turbotunnel.ParseQueueOverflowMode(queueOverflowStr)
	for _, check := range []struct {
		ok      bool
		message string
	}{
		{utlsDistribution != "", "-utls must not be empty"},
		{recordTypeErr == nil, fmt.Sprintf("-record-type: %v", recordTypeErr)},
		{keepAlive < idleTimeout, fmt.Sprintf("-keepalive (%v) must be less than -idle-timeout (%v)", keepAlive, idleTimeout)},
		{reconnectMinDelay > 0, fmt.Sprintf("-reconnect-min (%v) must be greater than 0", reconnectMinDelay)},
		{reconnectMaxDelay >= reconnectMinDelay, fmt.Sprintf("-reconnect-max (%v) must not be less than -reconnect-min (%v)", reconnectMaxDelay, reconnectMinDelay)},
		{sessionCheckInterval > 0, fmt.Sprintf("-session-check-interval (%v) must be greater than 0", sessionCheckInterval)},
		{openStreamTimeout > 0, fmt.Sprintf("-open-stream-timeout (%v) must be greater than 0", openStreamTimeout)},
		{queueSize > 0, fmt.Sprintf("-queue-size (%d) must be greater than 0", queueSize)},
		{kcpWindowSize >= 0 && kcpWindowSize <= queueSize, fmt.Sprintf("-kcp-window-size (%d) must be between 0 and -queue-size (%d)", kcpWindowSize, queueSize)},
		{queueOverflowErr == nil, fmt.Sprintf("-queue-overflow: %v", queueOverflowErr)},
		{udpQueriesPerSocket != 0, "-udp-queries-per-socket must not be 0"},
	} {
		if !check.ok {
			fmt.Fprintln(os.Stderr, check.message)
			os.Exit(process.ExitConfig)
		}
	}
	process.ExitOnSignal()
	process.RaiseNetBindService()

	ts, err := newTunnelServer(domains, pubkeyHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(process.ExitConfig)
	}
	ts.DnsttCompat = compatDnstt
	ts.ClientIDSize = clientIDSize
	ts.MaxQnameLen = maxQnameLen
	ts.MaxNumLabels = maxNumLabels
	ts.RPS = rpsLimit
	ts.RecordType = recordTypeStr

	for i := range resolvers {
		r := &resolvers[i]
		r.Fingerprints = utlsDistribution
		r.RPS = rpsPerResolver
		r.UDPWorkers = udpWorkers
		r.UDPSharedSocket = udpSharedSocket
		r.UDPTimeout = udpTimeout
		r.UDPAcceptErrors = udpAcceptErrors
		r.UDPQueriesPerSocket = udpQueriesPerSocket
	}
	tunnel := &client.Tunnel{
		TunnelServer:         ts,
		IdleTimeout:          idleTimeout,
		KeepAlive:            keepAlive,
		OpenStreamTimeout:    openStreamTimeout,
		MaxStreams:           maxStreams,
		ReconnectMinDelay:    reconnectMinDelay,
		ReconnectMaxDelay:    reconnectMaxDelay,
		SessionCheckInterval: sessionCheckInterval,
		PacketQueueSize:      queueSize,
		KCPWindowSize:        kcpWindowSize,
		QueueOverflowMode:    turbotunnel.QueueOverflowMode(queueOverflowStr),
	}

	if len(resolvers) == 1 {
		tunnel.Resolver = resolvers[0]
	} else {
		tunnel.Resolvers = resolvers
	}

	// This checks all settings before it opens the port, and logs them.
	err = tunnel.ListenAndServe(listenAddr)
	if err != nil {
		process.Fail(err, process.ExitCode(err))
	}
}
