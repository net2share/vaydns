// vaydns-server is the server end of a DNS tunnel.
//
// Usage:
//
//	vaydns-server -gen-key [-force] [-privkey-file PRIVKEYFILE] [-pubkey-file PUBKEYFILE]
//	vaydns-server -udp ADDR [-privkey PRIVKEY|-privkey-file PRIVKEYFILE] [-fallback FALLBACKADDR] -domain DOMAIN|-domain-file DOMAINFILE -upstream UPSTREAMADDR
//
// Example:
//
//	vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
//	vaydns-server -udp :53 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000
//
// With fallback for non-DNS traffic:
//
//	vaydns-server -udp :53 -privkey-file server.key -fallback 127.0.0.1:8888 -domain t.example.com -upstream 127.0.0.1:8000
//
// To generate a persistent server private key, first run with the -gen-key
// option. By default the generated private and public keys are printed to
// standard output. To save them to files instead, use the -privkey-file and
// -pubkey-file options. A file that exists and is not empty is replaced only
// with -force.
//
//	vaydns-server -gen-key
//	vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
//
// You can give the server's private key as a file or as a hex string.
//
//	-privkey-file server.key
//	-privkey 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
//
// The -udp option controls the address that will listen for incoming DNS
// queries. The server also listens for DNS over TCP there, which resolvers use
// after timeouts and for responses that are too large for them over UDP. The
// -tcp option sets another address for it, or turns it off with "none".
//
// The -mtu option controls the maximum size of response UDP payloads. If a
// query allows less than its response needs, the resolver has to ask again over
// TCP; if TCP does not work for this resolver, it gets a FORMERR. The default
// value is maxUDPPayload.
//
// The -fallback option specifies a UDP address (host:port). If an incoming
// packet is not a valid DNS message, it will be forwarded to this address.
// This acts as a simple UDP proxy for non-DNS traffic, allowing another
// service to run on the same port. It does so for at most 4096 senders at a
// time; when one more comes, the one that has been silent the longest is
// dropped.
//
// The -domain option specifies the root of the DNS zone reserved for the
// tunnel. See README for instructions on setting it up. It can be given several
// times. The -domain-file option reads the domains from a file instead, which can
// change while the server runs.
//
// The -upstream option specifies the TCP address to which incoming tunnelled
// streams will be forwarded, or the path of a Unix socket after "unix:".
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/jellydator/ttlcache/v3"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/buildinfo"
	"github.com/net2share/vaydns/internal/cut"
	"github.com/net2share/vaydns/internal/datagram"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/process"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/internal/survive"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

const (
	defaultIdleTimeout = 10 * time.Second
	defaultKeepAlive   = 2 * time.Second
	// Bound the pre-smux handshake so half-open KCP sessions cannot linger
	// indefinitely and consume server resources.
	defaultHandshakeTimeout = 15 * time.Second

	// How to set the TTL field in Answer resource records.
	responseTTL = 60

	// How long we may wait for downstream data before sending an empty
	// response. If a query of the client with another question comes in
	// while we are waiting, we'll send an empty response anyway and restart
	// the delay timer for the next response. A repeated query waits for the
	// same response instead.
	//
	// This number should be less than 2 seconds, which in 2019 was reported
	// to be the query timeout of the Quad9 DoH server.
	// https://dnsencryption.info/imc19-doe.html Section 4.2, Finding 2.4
	maxResponseDelay = 1 * time.Second

	// For how long at most only queries of the same client end the wait. If
	// another client has sent one, the wait ends after this time, so that new data
	// goes into a response that is in time. Clients up to v0.2.9 wait 500 ms for a
	// response over UDP, from when they send the query. This is less, because more
	// data may be on its way to them, and the round trip is taken off.
	ownResponseDelay = 400 * time.Millisecond

	// udpReadBuffer is how much the kernel may hold of the queries that arrive while the server
	// is busy. Linux allows twice as much, a bit more than its default, and drops the others. With
	// a larger one, a full server on one processor reads more queries at once than KCP can take. Then
	// it has to drop their packets itself, after most of the work.
	udpReadBuffer = 128 << 10

	// How many copies of sendLoop there are. Clients that share one end the
	// wait of each other's queries.
	numSendLoops = 256

	// How long to wait for a TCP connection to upstream to be established.
	upstreamDialTimeout = 30 * time.Second

	// How long a fallback session can be idle before being torn down.
	fallbackIdleTimeout = 2 * time.Minute

	// How many fallback sessions there can be at the same time. Each has a
	// socket of its own.
	maxFallbackSessions = 4096

	// The UDP payload size that clients announce, and the size of their
	// buffer for responses.
	maxClientPayload = 4096

	// The maximum size of a query.
	maxQuery = 4096

	// The smallest value of -queue-size.
	minQueueSize = 32
)

var (
	// We don't send UDP payloads larger than this, in an attempt to avoid
	// network-layer fragmentation. 1280 is the minimum IPv6 MTU, 40 bytes
	// is the size of an IPv6 header (though without any extension headers),
	// and 8 bytes is the size of a UDP header.
	//
	// Control this value with the -mtu command-line option.
	//
	// https://dnsflagday.net/2020/#message-size-considerations
	// "An EDNS buffer size of 1232 bytes will avoid fragmentation on nearly
	// all current networks."
	//
	// On 2020-04-19, the Quad9 resolver was seen to have a UDP payload size
	// of 1232. Cloudflare's was 1452, and Google's was 4096.
	maxUDPPayload = 1280 - 40 - 8

	// recordType is the only DNS record type that the server answers, or allTypes.
	// Set from the -record-type command-line flag.
	recordType uint16 = dns.RRTypeTXT
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ServerStats tracks query processing statistics.
type ServerStats struct {
	total   uint64
	success uint64
}

func (s *ServerStats) incTotal()   { atomic.AddUint64(&s.total, 1) }
func (s *ServerStats) incSuccess() { atomic.AddUint64(&s.success, 1) }
func (s *ServerStats) log() {
	total := atomic.LoadUint64(&s.total)
	success := atomic.LoadUint64(&s.success)
	log.Debugf("stats | total: %d | success: %d", total, success)
}

// generateKeypair generates a private key and the corresponding public key. If
// privkeyFilename and pubkeyFilename are respectively empty, it prints the
// corresponding key to standard output; otherwise it saves the key to the given
// file name. The private key is saved with mode 0400 and the public key is
// saved with 0666 (before umask). If one of the files exists and is not empty,
// both stay as they are, unless force is set. Existing files that are written
// keep their mode. With force, an existing file is replaced by a new one once
// both keys are written, where that is possible; other hard links of it keep the
// old key. In case of any error, it attempts to delete any files it has created
// before returning.
func generateKeypair(privkeyFilename, pubkeyFilename string, force bool) (err error) {
	// Check both files before anything is written.
	if !force {
		for _, filename := range []string{privkeyFilename, pubkeyFilename} {
			if err := checkNotOverwritten(filename); err != nil {
				return err
			}
		}
	}

	// Filenames to delete in case of error (avoid leaving partially written
	// files).
	var toDelete []string
	defer func() {
		for _, filename := range toDelete {
			fmt.Fprintf(os.Stderr, "deleting partially written file %s\n", filename)
			if closeErr := os.Remove(filename); closeErr != nil {
				fmt.Fprintf(os.Stderr, "cannot remove %s: %v\n", filename, closeErr)
				if err == nil {
					err = closeErr
				}
			}
		}
	}()

	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		return err
	}
	pubkey := noise.PubkeyFromPrivkey(privkey)

	// Whether two names are of one file is found out below for new ones.
	differentFiles := errors.New("the private and the public key need different files")
	if a, err := os.Stat(privkeyFilename); err == nil && a.Mode().IsRegular() {
		if b, err := os.Stat(pubkeyFilename); err == nil && os.SameFile(a, b) {
			return differentFiles
		}
	}

	// Open both files before writing, so that existing keys stay as they are
	// if one of them cannot be opened.
	open := func(filename string, perm os.FileMode) (*os.File, error) {
		f, err := os.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			toDelete = append(toDelete, filename)
		} else if errors.Is(err, os.ErrExist) {
			// This also creates the target of a link that has none.
			_, statErr := os.Stat(filename)
			f, err = os.OpenFile(filename, os.O_RDWR|os.O_CREATE, perm)
			if err == nil && errors.Is(statErr, os.ErrNotExist) {
				if target, err := filepath.EvalSymlinks(filename); err == nil {
					toDelete = append(toDelete, target)
				}
			}
		}
		return f, err
	}
	privFile := &keyFile{name: privkeyFilename, perm: 0400, key: privkey}
	pubFile := &keyFile{name: pubkeyFilename, perm: 0666, key: pubkey}
	defer privFile.discard()
	defer pubFile.discard()
	for _, file := range []*keyFile{privFile, pubFile} {
		if file.name == "" {
			continue
		}
		if file == pubFile && privFile.f != nil && isSameRegularFile(privFile.f, file.name) {
			return differentFiles
		}
		// With force, an existing file is not touched before both keys are
		// written.
		if force {
			if file.replacement, err = prepareReplacement(file.name, keyLine(file.key)); err != nil {
				return err
			}
			if file.replacement != nil {
				continue
			}
		}
		created := len(toDelete)
		if file.f, err = open(file.name, file.perm); err != nil {
			return err
		}
		file.created = len(toDelete) > created
	}

	// The public key is written first, so that an existing private key stays if
	// that fails. Where both go to one stream, the private key stays first.
	files := []*keyFile{pubFile, privFile}
	if privFile.f != nil && pubFile.f != nil && isSameStream(privFile.f, pubFile.f) {
		slices.Reverse(files)
	}
	for _, file := range files {
		if file.f != nil {
			// Whether a file that stays gets a new key.
			info, err := file.f.Stat()
			stays := !file.created && err == nil && info.Mode().IsRegular()
			if err := writeKeyFile(file.f, file.key); err != nil {
				return mismatch(err, pubFile, privFile)
			}
			file.changed = stays
		}
	}
	if err := replaceKeyFiles(pubFile, privFile); err != nil {
		return mismatch(err, pubFile, privFile)
	}

	// All good, allow the written files to remain.
	toDelete = nil

	if privkeyFilename != "" {
		fmt.Printf("privkey written to %s\n", privkeyFilename)
	} else {
		fmt.Printf("privkey %x\n", privkey)
	}
	if pubkeyFilename != "" {
		fmt.Printf("pubkey  written to %s\n", pubkeyFilename)
	} else {
		fmt.Printf("pubkey  %x\n", pubkey)
	}
	if privkeyFilename != "" {
		hintReadable(privkeyFilename)
	}

	return nil
}

// hintReadable says so if others than its owner can read the private key file. A file
// that was there keeps its mode. It is not changed, because some setups need it so.
func hintReadable(filename string) {
	info, err := os.Stat(filename)
	if err != nil || !info.Mode().IsRegular() || isStandardStream(info) || !othersCanRead(info) {
		return
	}
	fmt.Fprintf(os.Stderr, "warning: others than its owner can read %s (mode %04o); \"chmod go-r\" prevents that\n", filename, info.Mode().Perm())
}

// checkNotOverwritten returns an error if writing a key to filename would
// overwrite something. That is not so for a new or empty file, or for a device
// or a pipe.
func checkNotOverwritten(filename string) error {
	info, err := os.Stat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil // opening it reports other errors
	}
	return fmt.Errorf("%s exists and is not empty; -force replaces it", filename)
}

// isSameRegularFile reports whether filename names the regular file f.
func isSameRegularFile(f *os.File, filename string) bool {
	a, errA := f.Stat()
	b, errB := os.Stat(filename)
	return errA == nil && errB == nil && a.Mode().IsRegular() && os.SameFile(a, b)
}

// isSameStream reports whether a and b are one file.
func isSameStream(a, b *os.File) bool {
	infoA, errA := a.Stat()
	infoB, errB := b.Stat()
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// writeKeyFile writes key over the content of f and closes f. A regular file is
// cut to the length of the key only after that, so that it keeps its content if
// the write fails.
func writeKeyFile(f *os.File, key []byte) error {
	return writeKeyContent(f, keyLine(key))
}

// writeKeyContent is writeKeyFile with the key in the form of a file.
func writeKeyContent(f *os.File, content []byte) error {
	_, err := f.Write(content)
	var info os.FileInfo
	if err == nil {
		info, err = f.Stat()
	}
	if err == nil && info.Mode().IsRegular() {
		var n int64
		if n, err = f.Seek(0, io.SeekCurrent); err == nil {
			err = f.Truncate(n)
		}
	}
	if err2 := f.Close(); err == nil {
		err = err2
	}
	return err
}

// readKeyFromFile reads a key from a named file.
func readKeyFromFile(filename string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return noise.ReadKey(f)
}

// handleStream bidirectionally connects a client stream with the TCP address or
// Unix socket upstream. ctx ends with the session of the stream. If the session ends before
// the client has finished, the upstream gets what has arrived and then a reset, so that it does
// not take a part of an upload for all of it. For Unix sockets, see the package cut.
func handleStream(ctx context.Context, sessions *sessionTable, stream *smux.Stream, upstream string, conv uint32) error {
	upstreamConn, err := dialUpstream(ctx, upstream)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("stream %08x:%d connect upstream: %v", conv, stream.ID(), err)
	}
	guard := cut.NewGuard(upstreamConn)
	defer guard.Close()
	// Once the session has ended, nothing can reach the client. The upstream
	// gets a moment to take what is left, and no more.
	stop := context.AfterFunc(ctx, func() {
		time.AfterFunc(sessions.sessionEndTimeout, func() {
			upstreamConn.SetDeadline(time.Now())
		})
	})
	defer stop()

	var wg sync.WaitGroup
	var closed atomic.Bool // whether we have closed the stream
	var unread atomic.Bool // whether the upstream was still sending when the client took no more
	wg.Add(2)
	go func() {
		defer wg.Done()
		src := &cut.Reader{R: upstreamConn}
		_, err := io.Copy(stream, src)
		// io.EOF is from the stream: the client has closed it. net.ErrClosed is from the other
		// goroutine, when the session has ended.
		if err != nil && err != io.EOF && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, net.ErrClosed) {
			log.Warnf("stream %08x:%d copy stream←upstream: %v", conv, stream.ID(), err)
		}
		if err != nil && src.Err == nil {
			// The client takes no answer any more, but the upstream may not have got all of
			// its data yet. It may not read that either while nobody takes what it sends, so
			// this has a limit.
			unread.Store(true)
			upstreamConn.SetWriteDeadline(time.Now().Add(sessions.finishedTimeout))
			return
		}
		closed.Store(true)
		upstreamConn.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		stop := watchReader(upstreamConn)
		upstreamErr, streamErr := cut.Copy(upstreamConn, stream)
		if stop() && upstreamErr != nil {
			// The program reads no more, but it can still send, so the stream stays. The rest of the
			// upload is dropped: unread data of some streams would block the whole session.
			upstreamErr, streamErr = cut.Copy(io.Discard, stream)
		}
		err := cmp.Or(upstreamErr, streamErr)
		if err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, os.ErrDeadlineExceeded) {
			log.Warnf("stream %08x:%d copy upstream←stream: %v", conv, stream.ID(), err)
		}
		if errors.Is(upstreamErr, os.ErrDeadlineExceeded) && unread.Load() {
			guard.Close() // it has had enough time
			return
		}
		if streamErr != nil && !closed.Load() || errors.Is(upstreamErr, os.ErrDeadlineExceeded) {
			ctx, cancel := context.WithTimeout(context.Background(), sessions.sessionEndTimeout)
			defer cancel()
			guard.WaitDelivered(ctx)
			guard.Close()
			return
		}
		guard.Finished()
		upstreamConn.CloseWrite()
		if err == nil {
			// The client has closed the stream, so it takes no answer
			// any more.
			upstreamConn.SetReadDeadline(time.Now().Add(sessions.finishedTimeout))
		}
	}()
	wg.Wait()
	stream.Close()
	if unread.Load() {
		// The end of a connection with unread data is a reset, which drops what is on its way.
		ctx, cancel := context.WithTimeout(context.Background(), sessions.finishedTimeout)
		defer cancel()
		guard.WaitDelivered(ctx)
	}

	return nil
}

// streamBuffer returns MaxStreamBuffer. Clients since v0.4.2 see in it that the server is v0.3.0 or later: from 256 KiB to less than 1 MiB,
// which older ones had.
func streamBuffer(kcpWindowSize int) int { return min(max(256<<10, 2*150*kcpWindowSize), 1<<20) }

// acceptStreams wraps a KCP session in a Noise channel and an smux.Session,
// then awaits smux streams. It passes each stream to handleStream.
func acceptStreams(conn *kcp.UDPSession, sessions *sessionTable, privkey []byte, upstream string, keepAlive time.Duration, kcpWindowSize int) error {
	// Put a Noise channel on top of the KCP conn.
	defer sessions.remove(conn)
	rw, err := serverNoiseHandshake(conn, sessions, privkey, defaultHandshakeTimeout)
	if err != nil {
		if !sessions.remove(conn) {
			return errTooManyPending
		}
		return err
	}
	log.Infof("session %08x ready", conn.GetConv())

	// Put an smux session on top of the encrypted Noise channel.
	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveInterval = keepAlive
	smuxConfig.KeepAliveTimeout = math.MaxInt64 // the session table ends it instead
	// Data that an upstream does not take waits in the receive buffer, up to
	// MaxStreamBuffer for each stream. When the 4 MB of MaxReceiveBuffer are used
	// up, all streams of the session are blocked, so a few must not be enough for
	// that. A larger buffer would let every client use more memory. A single upload
	// needs twice what KCP can have under way, at most 150 bytes in each packet,
	// because smux tells the client only after half of the buffer that there is room.
	smuxConfig.MaxStreamBuffer = streamBuffer(kcpWindowSize)
	// Clients end a session when no frame begins for some time, and on a slow
	// path, one of 32 KB (the default) takes too long. With its header of 8
	// bytes, a full frame fits into one Noise message of 4096.
	smuxConfig.MaxFrameSize = 4096 - 8
	sess, err := smux.Server(&smuxConn{ReadWriteCloser: rw, conn: conn, sessions: sessions}, smuxConfig)
	if err != nil {
		return err
	}
	defer sess.Close()
	sessions.serve(conn, sess)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var handled atomic.Int64 // streams, with their connections to the upstream
	closing := make(chan struct{}, maxClosing)
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				continue
			}
			return err
		}
		// Closing it tells the client, and the connection of its program ends. Close can
		// wait long for the path, and the next streams must not wait for that.
		if handled.Load() >= int64(sessions.maxStreams) {
			sessions.streamsWarning.log(log.Warnf, "session %08x has %d streams open, which is the limit; closing new ones", conn.GetConv(), sessions.maxStreams)
			closing <- struct{}{}
			go func() {
				stream.Close()
				<-closing
			}()
			continue
		}
		handled.Add(1)
		log.Debugf("stream %08x:%d ready", conn.GetConv(), stream.ID())
		go func() {
			defer func() {
				handled.Add(-1) // before Close, which can wait for the path
				log.Debugf("stream %08x:%d closed", conn.GetConv(), stream.ID())
				sessions.streamClosed(conn) // first, because Close can wait until after the outage
				stream.Close()
			}()
			err := handleStream(ctx, sessions, stream, upstream, conn.GetConv())
			if err != nil {
				log.Warnf("stream %08x:%d handleStream: %v", conn.GetConv(), stream.ID(), err)
			}
		}()
	}
}

// errHandshake is in the error of a session whose Noise handshake failed, which
// anyone can cause.
var errHandshake = errors.New("noise handshake")

// serverNoiseHandshake performs the server-side Noise handshake with a deadline.
// This prevents half-open KCP sessions from hanging forever before smux starts.
func serverNoiseHandshake(conn *kcp.UDPSession, sessions *sessionTable, privkey []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	// The server writes only once the client's message has checked out.
	rw, err := noise.NewServer(&sessionConn{UDPSession: conn, sessions: sessions}, privkey)
	conn.SetDeadline(time.Time{}) // clear deadline after the handshake
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHandshake, err)
	}
	return rw, nil
}

// acceptSessions listens for incoming KCP connections and passes them to
// acceptStreams.
func acceptSessions(ln *kcp.Listener, sessions *sessionTable, privkey []byte, mtu int, upstream string, keepAlive time.Duration, kcpWindowSize int) error {
	sessions.window = kcpWindowSize
	for {
		conn, err := ln.AcceptKCP()
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				continue
			}
			return err
		}
		// Permit coalescing the payloads of consecutive sends.
		conn.SetStreamMode(true)
		// Disable the dynamic congestion window (limit only by the
		// maximum of local and remote static windows).
		conn.SetNoDelay(
			0, // default nodelay
			// The interval in ms. A longer one collects more acknowledgements in
			// one answer. The client asks for more after each answer with a packet,
			// so with fewer answers, short downloads get slower.
			10,
			0, // default resend
			1, // nc=1 => congestion window off
		)
		conn.SetWindowSize(kcpWindowSize, kcpWindowSize)
		if rc := conn.SetMtu(mtu); !rc {
			panic(rc)
		}
		sessions.add(conn)
		go func() {
			defer func() {
				log.Debugf("session %08x closed", conn.GetConv())
				conn.Close()
			}()
			err := acceptStreams(conn, sessions, privkey, upstream, keepAlive, kcpWindowSize)
			if errors.Is(err, errTooManyPending) {
				log.Debugf("session %08x: %v", conn.GetConv(), err)
			} else if errors.Is(err, errHandshake) {
				sessions.handshakeWarning.log(log.Warnf, "session %08x accept streams: %v", conn.GetConv(), err)
			} else if err != nil && !errors.Is(err, io.ErrClosedPipe) {
				log.Warnf("session %08x accept streams: %v", conn.GetConv(), err)
			}
		}()
	}
}

// nextPacket reads the next length-prefixed packet from r using the VayDNS
// wire format. It returns io.EOF only when there were 0 bytes remaining to
// read from r. It returns io.ErrUnexpectedEOF when EOF occurs in the middle
// of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	eof := func(err error) error {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}

	prefix, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	p := make([]byte, int(prefix))
	_, err = io.ReadFull(r, p)
	return p, eof(err)
}

// nextPacketDnstt reads the next packet from r using the original dnstt wire
// format with padding awareness. A prefix byte >= 224 indicates padding: the
// value (prefix - 224) gives the number of padding bytes that follow and are
// discarded. A prefix byte < 224 is a data length prefix. This handles both
// data packets (3 bytes padding) and poll packets (8 bytes padding).
func nextPacketDnstt(r *bytes.Reader) ([]byte, error) {
	eof := func(err error) error {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}

	for {
		prefix, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if prefix >= 224 {
			paddingLen := int64(prefix - 224)
			if _, err := io.CopyN(io.Discard, r, paddingLen); err != nil {
				return nil, eof(err)
			}
		} else {
			p := make([]byte, int(prefix))
			_, err = io.ReadFull(r, p)
			return p, eof(err)
		}
	}
}

// The most records, of all four sections together, that we parse in a query. A
// query has one question and at most a few other records.
const maxQueryRecords = 8

// parseQuery parses a DNS message, unless its header announces more records than
// a query has.
func parseQuery(buf []byte) (dns.Message, error) {
	if len(buf) >= 12 {
		records := 0
		for i := 4; i < 12; i += 2 {
			records += int(binary.BigEndian.Uint16(buf[i:]))
		}
		if records > maxQueryRecords {
			return dns.Message{}, fmt.Errorf("%d records in a query", records)
		}
	}
	return dns.MessageFromWireFormat(buf)
}

// isBadVers returns whether resp has the error BADVERS, for which Rcode() is
// dns.RcodeNoError: the upper bits are in the OPT record.
func isBadVers(resp *dns.Message) bool {
	return len(resp.Additional) > 0 && resp.Additional[0].TTL != 0
}

// responseFor constructs a response dns.Message that is appropriate for query.
// Along with the dns.Message, it returns the query's decoded data payload. If
// the returned dns.Message is nil, it means that there should be no response to
// this query. If the returned dns.Message has an Rcode() of dns.RcodeNoError,
// the message is a candidate for for carrying downstream data in a TXT record.
func responseFor(query *dns.Message, domain dns.Name) (*dns.Message, []byte) {
	responsePayloadSize := uint16(maxUDPPayload)
	if int(responsePayloadSize) != maxUDPPayload {
		responsePayloadSize = 0xffff
	}

	resp := &dns.Message{
		ID:       query.ID,
		Flags:    0x8000, // QR = 1, RCODE = no error
		Question: query.Question,
	}

	if query.Flags&0x8000 != 0 {
		// QR != 0, this is not a query. Don't even send a response.
		return nil, nil
	}

	// Check for EDNS(0) support. Include our own OPT RR only if we receive
	// one from the requester.
	// https://tools.ietf.org/html/rfc6891#section-6.1.1
	// "Lack of presence of an OPT record in a request MUST be taken as an
	// indication that the requester does not implement any part of this
	// specification and that the responder MUST NOT include an OPT record
	// in its response."
	for _, rr := range query.Additional {
		if rr.Type != dns.RRTypeOPT {
			continue
		}
		if len(resp.Additional) != 0 {
			// https://tools.ietf.org/html/rfc6891#section-6.1.1
			// "If a query message with more than one OPT RR is
			// received, a FORMERR (RCODE=1) MUST be returned."
			resp.Flags |= dns.RcodeFormatError
			log.Debugf("FORMERR: more than one OPT RR")
			return resp, nil
		}
		resp.Additional = append(resp.Additional, dns.RR{
			Name:  dns.Name{},
			Type:  dns.RRTypeOPT,
			Class: responsePayloadSize, // responder's UDP payload size
			TTL:   0,
			Data:  []byte{},
		})
		additional := &resp.Additional[0]

		version := (rr.TTL >> 16) & 0xff
		if version != 0 {
			// https://tools.ietf.org/html/rfc6891#section-6.1.1
			// "If a responder does not implement the VERSION level
			// of the request, then it MUST respond with
			// RCODE=BADVERS."
			resp.Flags |= dns.ExtendedRcodeBadVers & 0xf
			additional.TTL = (dns.ExtendedRcodeBadVers >> 4) << 24
			log.Debugf("BADVERS: EDNS version %d != 0", version)
			return resp, nil
		}
	}

	// There must be exactly one question.
	if len(query.Question) != 1 {
		resp.Flags |= dns.RcodeFormatError
		log.Debugf("FORMERR: too few or too many questions (%d)", len(query.Question))
		return resp, nil
	}
	question := query.Question[0]
	// Check the name to see if it ends in our chosen domain, and extract
	// all that comes before the domain if it does.
	prefix, ok := question.Name.TrimSuffix(domain)
	if !ok {
		// Not a name we are authoritative for.
		resp.Flags |= dns.RcodeNameError
		log.Debugf("NXDOMAIN: not authoritative for %s", question.Name)
		return resp, nil
	}
	resp.Flags |= 0x0400 // AA = 1

	if query.Opcode() != 0 {
		// We don't support OPCODE != QUERY.
		resp.Flags |= dns.RcodeNotImplemented
		log.Debugf("NOTIMPL: unrecognized OPCODE %d", query.Opcode())
		return resp, nil
	}

	if !isServed(question.Type) {
		// We only support the types that can carry data, or the configured one.
		resp.Flags |= dns.RcodeNameError
		// No log message here; it's common for recursive resolvers to
		// send NS or A queries when the client only asked for a TXT. I
		// suspect this is related to QNAME minimization, but I'm not
		// sure. https://tools.ietf.org/html/rfc7816
		return resp, nil
	}

	encoded := make([]byte, 0, 255)
	for _, label := range prefix {
		encoded = append(encoded, label...)
	}
	for i, c := range encoded {
		if 'a' <= c && c <= 'z' {
			encoded[i] = c - 'a' + 'A'
		}
	}
	payload := make([]byte, base32Encoding.DecodedLen(len(encoded)))
	n, err := base32Encoding.Decode(payload, encoded)
	if err != nil {
		// Base32 error, make like the name doesn't exist.
		resp.Flags |= dns.RcodeNameError
		log.Debugf("NXDOMAIN: base32 decoding: %v", err)
		return resp, nil
	}
	payload = payload[:n]

	return resp, payload
}

// requesterPayloadSize returns the size of responses that a query allows.
func requesterPayloadSize(query *dns.Message) int {
	// https://tools.ietf.org/html/rfc6891#section-6.1.1 "Values lower than
	// 512 MUST be treated as equal to 512."
	size := 512
	for _, rr := range query.Additional {
		if rr.Type == dns.RRTypeOPT {
			size = max(size, int(rr.Class))
		}
	}
	return size
}

// record represents a DNS message appropriate for a response to a previously
// received query, along with metadata necessary for sending the response.
// recvLoop sends instances of record to sendLoop via a channel. sendLoop
// receives instances of record and may fill in the message's Answer section
// before sending it.
type record struct {
	Resp     *dns.Message
	Addr     net.Addr
	ClientID turbotunnel.ClientID
	Answer   *answer   // nil in a response without data, such as an error; it has the domain and the sizes
	Size     int       // the maximum size of the response, or 0 to refuse the query
	TCP      bool      // whether the resolver can ask again over TCP
	OnlyTCP  bool      // whether it must do that to get more
	Repeated bool      // whether the same question came before
	EndWait  time.Time // if not zero, there is only this: when the query before it stops waiting
}

// --- Fallback NAT logic for non-DNS packets ---

// UDPAddrKey is a comparable struct that can be used as a map key to represent
// a net.UDPAddr. It's designed to be highly performant by avoiding allocations.
//
// A net.UDPAddr cannot be a map key directly because its IP field is a slice,
// and slices are not comparable in Go. We solve this by converting the IP
// slice to a fixed-size [16]byte array, which is comparable. A 16-byte
// array can hold both IPv4 and IPv6 addresses.
type UDPAddrKey struct {
	IP   [16]byte
	Port int
	Zone string // For IPv6 link-local addresses
}

// NewAddrKey converts a *net.UDPAddr into a comparable UDPAddrKey.
// This function is designed to be allocation-free.
func NewAddrKey(addr *net.UDPAddr) UDPAddrKey {
	var key UDPAddrKey
	// The IP field in UDPAddr is a slice. We copy its contents into a
	// fixed-size 16-byte array. The IP.To16() method ensures that the
	// IP is in a 16-byte format, suitable for both IPv4 and IPv6.
	// This copy is the key to making the struct comparable.
	copy(key.IP[:], addr.IP.To16())
	key.Port = addr.Port
	key.Zone = addr.Zone
	return key
}

// listenDNS opens the socket for DNS over UDP.
func listenDNS(addr string) (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	if c, ok := conn.(*net.UDPConn); ok {
		c.SetReadBuffer(udpReadBuffer) // the kernel may allow less, which is no error
	}
	return conn, nil
}

// isListenAddr returns whether packets sent to addr come to the server itself,
// which listens on listen. local are the addresses of this machine. As a
// -fallback, such an address would make each packet go around forever.
func isListenAddr(addr, listen *net.UDPAddr, local []net.Addr) bool {
	if addr.Port != listen.Port {
		return false
	}
	if !listen.IP.IsUnspecified() {
		if addr.IP == nil || addr.IP.IsUnspecified() {
			return listen.IP.Equal(net.IPv6loopback) // the system sends such packets to ::1
		}
		return addr.IP.Equal(listen.IP)
	}
	// The server listens on all addresses, IPv4 and IPv6.
	if addr.IP == nil || addr.IP.IsUnspecified() || addr.IP.IsLoopback() {
		return true
	}
	return slices.ContainsFunc(local, func(a net.Addr) bool {
		ipNet, ok := a.(*net.IPNet)
		return ok && ipNet.IP.Equal(addr.IP)
	})
}

// FallbackManager handles forwarding of non-DNS UDP packets using a TTL cache
// to manage client sessions.
type FallbackManager struct {
	sessions     *ttlcache.Cache[UDPAddrKey, net.PacketConn]
	mainConn     net.PacketConn
	fallbackAddr net.Addr

	// Warnings that can come with every packet.
	fullWarning, socketWarning, sendWarning, readWarning, replyWarning limitedWarning
}

// NewFallbackManager creates a new manager for forwarding non-DNS packets.
func NewFallbackManager(mainConn net.PacketConn, fallbackAddr net.Addr) *FallbackManager {
	log.Infof("non-DNS packets will be forwarded to %s", fallbackAddr)

	// Past the capacity, the session that has had no packet from its client
	// for the longest time makes room.
	cache := ttlcache.New(ttlcache.WithTTL[UDPAddrKey, net.PacketConn](fallbackIdleTimeout),
		ttlcache.WithCapacity[UDPAddrKey, net.PacketConn](maxFallbackSessions))
	cache.OnEviction(func(ctx context.Context, reason ttlcache.EvictionReason, i *ttlcache.Item[UDPAddrKey, net.PacketConn]) {
		// This function is called when a client session expires due to
		// inactivity, or makes room for a new one.
		// Closing the connection will cause the corresponding forwardReplies goroutine to exit.
		i.Value().Close()
	})

	// Start a goroutine to clean up expired items from the cache periodically.
	go cache.Start()

	return &FallbackManager{
		sessions:     cache,
		mainConn:     mainConn,
		fallbackAddr: fallbackAddr,
	}
}

// HandlePacket finds or creates a fallback session for the given client address
// and forwards the packet to the fallback server. Activity on a session (i.e.,
// a call to this function) refreshes its timeout.
func (m *FallbackManager) HandlePacket(packet []byte, clientAddr net.Addr) {
	clientKey := NewAddrKey(clientAddr.(*net.UDPAddr))

	// Get the session from the cache. This also refreshes the TTL.
	item := m.sessions.Get(clientKey)
	var proxyConn net.PacketConn

	if item == nil {
		// Session doesn't exist, create a new one. One that has expired may
		// still be in the cache: delete it, or its socket is never closed.
		m.sessions.Delete(clientKey)
		newConn, err := net.ListenPacket("udp", ":0")
		if err != nil {
			m.socketWarning.log(log.Errorf, "failed to create fallback socket for %v: %v", clientKey, err)
			return
		}
		proxyConn = newConn // Use the new connection

		if m.sessions.Len() >= maxFallbackSessions {
			m.fullWarning.log(log.Warnf, "%d fallback sessions, the most there can be: the one that has been silent the longest makes room", maxFallbackSessions)
		}
		// Add the new session to the cache.
		// The TTL is set to the default defined in the cache constructor.
		m.sessions.Set(clientKey, newConn, ttlcache.DefaultTTL)
		log.Debugf("created new fallback session for %s via %s", clientAddr.String(), newConn.LocalAddr())

		// Start a goroutine to forward replies for this new session.
		go m.forwardReplies(newConn, clientAddr)

	} else {
		// Session exists, use the existing connection.
		proxyConn = item.Value()
	}

	// Forward the client's packet to the fallback address.
	_, err := proxyConn.WriteTo(packet, m.fallbackAddr)
	if err != nil {
		m.sendWarning.log(log.Errorf, "fallback write to %s for client %v failed: %v", m.fallbackAddr, clientKey, err)
	}
}

// forwardReplies reads from a session's proxy connection (which receives packets
// from the fallback server) and forwards them to the original client via the
// main server connection. This method runs in its own goroutine for each session
// and exits when the proxy connection is closed by the cache's eviction handler.
func (m *FallbackManager) forwardReplies(proxyConn net.PacketConn, clientAddr net.Addr) {
	defer log.Debugf("ending fallback reply forwarder for %s", clientAddr.String())

	raw, err := proxyConn.(syscall.Conn).SyscallConn()
	if err != nil {
		m.readWarning.log(log.Errorf, "fallback read from proxy conn for %s failed: %v", clientAddr, err)
		return
	}
	for {
		buf, n, err := readReply(proxyConn, raw)
		if err != nil {
			// Error is expected when the connection is closed by the eviction handler.
			// net.ErrClosed is the specific error returned in this case.
			if !errors.Is(err, net.ErrClosed) {
				m.readWarning.log(log.Errorf, "fallback read from proxy conn for %s failed: %v", clientAddr, err)
			}
			return // Exit goroutine.
		}

		// Got a reply from the fallback server. Forward it to the original client.
		_, writeErr := m.mainConn.WriteTo(buf[:n], clientAddr)
		replyBuffers.Put(buf)
		if writeErr != nil {
			m.replyWarning.log(log.Errorf, "fallback write to client %s failed: %v", clientAddr, writeErr)
			// If we can't write to the client, we don't need to do anything special.
			// The session will eventually time out and be cleaned up if the client
			// stops sending packets.
		}
	}
}

// recvLoop repeatedly calls dnsConn.ReadFrom, extracts the packets contained in
// the incoming DNS queries, and puts them on ttConn's incoming queue. Whenever
// a query calls for a response, constructs a partial response and passes it to
// sendLoop over ch. Invalid DNS packets are passed to the FallbackManager.
//
// If wireConfig.ClientIDSize is 0, each client can have a ClientID of 4 or 2 bytes.
func recvLoop(domains *domains, dnsConn survive.Reader, ttConn *turbotunnel.QueuePacketConn, answers *recentAnswers, paths *clientPaths, names *shortNames, ch chan<- *record, fallbackMgr *FallbackManager, stats *ServerStats, wireConfig turbotunnel.WireConfig) error {
	var pause time.Duration       // after the next temporary error
	buf := make([]byte, maxQuery) // nothing keeps a part of it

	for {
		n, addr, err := datagram.ReadFrom(dnsConn, buf)
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				log.Warnf("ReadFrom temporary error: %v; retrying in %v", err, pause)
				time.Sleep(pause)
				pause = min(max(2*pause, 5*time.Millisecond), time.Second)
				continue
			}
			return err
		}
		pause = 0

		stats.incTotal()

		// Got a packet. Try to parse it as a DNS message.
		query, err := parseQuery(buf[:n])
		if err != nil {
			if fallbackMgr != nil {
				// Packet is not a valid DNS message, forward it if fallback is configured.
				fallbackMgr.HandlePacket(buf[:n], addr)
			} else {
				log.Debugf("cannot parse DNS query from %s: %v", addr, err)
			}
			continue
		}

		size := min(requesterPayloadSize(&query), maxUDPPayload)
		_, overTCP := addr.(*tcpConn)
		if overTCP {
			size = math.MaxUint16
		}

		var name dns.Name
		if len(query.Question) == 1 {
			name = query.Question[0].Name
		}
		list := domains.current.Load()
		domain, prefix, isBelow := list.find(name)
		resp, payload := responseFor(&query, domain.name)
		idSize := wireConfig.ClientIDSize
		if idSize == 0 {
			idSize = idSizeOf(payload)
		}
		var space *answerSpace
		// Whether the query has the whole name of a client, but is not from it: many resolvers ask for
		// each name with another type first, by themselves, and anybody who sees it can repeat it.
		isForeign := false
		if len(payload) >= idSize {
			qtype := query.Question[0].Type
			if space = domain.spaces[formOf(qtype)]; space == nil {
				payload = nil // there is too little room for this type
			} else if recordType == allTypes {
				if who := paths.whoAsks(payload, idSize, qtype, time.Now()); who != fromClient {
					isForeign, payload = who == fromOther, nil
				}
			}
		}
		// Extract the ClientID from the payload.
		var clientID turbotunnel.ClientID
		var ans *answer
		var isSmall, canUseTCP, repeated bool
		if isForeign {
			// The answer has no error and no data. After it, a resolver goes on with the query of
			// the client, whose packets come again with it.
		} else if len(payload) < idSize {
			// Payload is not long enough to contain a ClientID.
			if resp != nil && resp.Rcode() == dns.RcodeNoError && !isBadVers(resp) {
				resp.Flags |= dns.RcodeNameError
				log.Debugf("NXDOMAIN: %d bytes are too short to contain a ClientID", len(payload))
			}
			if resp != nil && resp.Rcode() == dns.RcodeNameError {
				qtype := query.Question[0].Type
				if isBelow && names.exists(domain, prefix, qtype, addr, time.Now()) {
					resp.Flags &^= dns.RcodeNameError // no error, but also no data
				} else if !isBelow && qtype == dns.RRTypeNS && list.isAbove(name) {
					resp.Flags = resp.Flags&^dns.RcodeNameError | 0x0400 // the same, and AA = 1
				}
			}
		} else {
			names.isWhole(domain, prefix, addr, time.Now())
			if !wireConfig.IsDnstt() {
				checkIDSize(payload, idSize, wireConfig)
			}
			question := payload
			clientID = turbotunnel.ClientID(string(payload[:idSize]))
			payload = payload[idSize:]
			now := time.Now()
			var isLate bool
			if size < maxUDPPayload {
				isLate, isSmall, canUseTCP = paths.small(clientID, addr, answers.has(space, question), now)
			} else if !overTCP {
				paths.full(clientID, addr, now)
			}
			if isLate && !nameBased(query.Question[0].Type) {
				// The client may not wait for the answer any more, and
				// would lose the packets in it. Those in the query are
				// old, and an old ACK would tell KCP that the round
				// trip is long. If we refuse the query, the resolver
				// also returns to full-size responses sooner, and does
				// not repeat the query again and again.
				size, payload = 0, nil
				canUseTCP = paths.try(clientID, addr, now)
			} else if ans, repeated = answers.get(space, question, now); repeated {
				payload = nil // KCP has these packets already
			}
			paths.query(clientID, nameLen(name), now)
			if overTCP {
				paths.arrived(clientID, addr, ans.told.Load())
				paths.overTCP(clientID, now, ans.truncated.Load())
			}
			// Pull out the packets contained in the payload.
			r := bytes.NewReader(payload)
			for {
				var p []byte
				var err error
				if wireConfig.IsDnstt() {
					p, err = nextPacketDnstt(r)
				} else {
					p, err = nextPacket(r)
				}
				if err != nil {
					break
				}
				// Feed the incoming packet to KCP.
				paths.received(clientID, p, now)
				queueKCP(ttConn, p, clientID)
			}
		}
		// If a response is called for, pass it to sendLoop via the channel.
		if resp != nil {
			if ans != nil {
				stats.incSuccess()
			}
			select {
			case ch <- &record{Resp: resp, Addr: addr, ClientID: clientID, Answer: ans, Size: size,
				TCP: canUseTCP, OnlyTCP: isSmall && canUseTCP, Repeated: repeated}:
			default:
			}
		}
	}
}

// fillerLen is how many bytes an empty packet has in an answer.
const fillerLen = 2

// roomForFiller returns how many bytes shorter the packets of KCP must be, so that there is room
// for a filler if answers of the record type can get one.
func roomForFiller(rrType uint16) int {
	if nameBased(rrType) {
		return fillerLen
	}
	return 0
}

// encodeResponsePayload encodes the downstream payload into the DNS response
// Answer section using the record type from the query's Question.
func encodeResponsePayload(rec *record, data []byte, domain dns.Name) error {
	qtype := rec.Resp.Question[0].Type
	switch formOf(qtype) {
	case dns.RRTypeA, dns.RRTypeAAAA:
		chunkSize, encode := 4, dns.EncodeRDataA
		if qtype == dns.RRTypeAAAA {
			chunkSize, encode = 16, dns.EncodeRDataAAAA
		}
		if len(data) > dns.MultiRRCapacity(math.MaxInt, chunkSize) {
			return fmt.Errorf("%d bytes are too much for the records of a response", len(data))
		}
		chunks := encode(data)
		rec.Resp.Answer = make([]dns.RR, len(chunks))
		for i, chunk := range chunks {
			rec.Resp.Answer[i] = dns.RR{
				Name:  rec.Resp.Question[0].Name,
				Type:  qtype,
				Class: rec.Resp.Question[0].Class,
				TTL:   responseTTL,
				Data:  chunk,
			}
		}
	case dns.RRTypeNULL, dns.RRTypePRIVATE:
		rec.Resp.Answer[0].Data = dns.EncodeRDataNULL(data)
	case dns.RRTypeCAA:
		rec.Resp.Answer[0].Data = dns.EncodeRDataCAA(data)
	case dns.RRTypeHTTPS:
		rec.Resp.Answer[0].Data = dns.EncodeRDataHTTPS(data)
	case dns.RRTypeCNAME, dns.RRTypePTR:
		rdata, err := dns.EncodeRDataCNAME(data, domain)
		if err != nil {
			return fmt.Errorf("EncodeRDataCNAME: %w", err)
		}
		rec.Resp.Answer[0].Data = rdata
	case dns.RRTypeNS:
		rdata, err := dns.EncodeRDataNS(data, domain)
		if err != nil {
			return fmt.Errorf("EncodeRDataNS: %w", err)
		}
		rec.Resp.Answer[0].Data = rdata
	case dns.RRTypeMX:
		rdata, err := dns.EncodeRDataMX(data, domain)
		if err != nil {
			return fmt.Errorf("EncodeRDataMX: %w", err)
		}
		rec.Resp.Answer[0].Data = rdata
	case dns.RRTypeSRV:
		rdata, err := dns.EncodeRDataSRV(data, domain)
		if err != nil {
			return fmt.Errorf("EncodeRDataSRV: %w", err)
		}
		rec.Resp.Answer[0].Data = rdata
	default:
		rec.Resp.Answer[0].Data = dns.EncodeRDataTXT(data)
	}
	return nil
}

// sendLoops passes the records from ch on to numSendLoops copies of sendLoop, all
// records of a client to the same one, so that clients do not end the wait of
// each other's queries before ownResponseDelay. Repeated queries end no wait.
//
// Error responses are sent at once. They also end the wait of all queries that
// came from the same resolver: Unbound sends a query of its own for each name
// first, which gets an error, and slows down when the server takes long.
func sendLoops(dnsConn net.PacketConn, paths *clientPaths, ttConn *turbotunnel.QueuePacketConn, sessions *sessionTable, ch <-chan *record) error {
	var loops [numSendLoops]struct {
		ch       chan *record
		waiting  bool      // about the last query; it may have been answered
		until    time.Time // when queries of other clients begin to end the wait
		ending   bool      // whether there was one, so that the wait ends at that time
		resolver netip.Addr
	}
	failed := make(chan error, numSendLoops)
	var running sync.WaitGroup
	defer running.Wait() // after their channels are closed
	for i := range loops {
		ch := make(chan *record, cap(ch))
		defer close(ch)
		loops[i].ch = ch
		running.Go(func() {
			if err := sendLoop(dnsConn, paths, ttConn, sessions, ch); err != nil {
				failed <- err
			}
		})
	}
	for {
		var rec *record
		select {
		case rec = <-ch:
		case err := <-failed:
			return err
		}
		if rec == nil {
			return nil
		}
		now, resolver := time.Now(), ipOf(rec.Addr)
		own := -1
		if rec.Answer != nil {
			own = sendLoopOf(rec.ClientID)
		}
		for i := range loops {
			loop := &loops[i]
			if !loop.waiting || i == own || rec.Repeated {
				continue
			}
			until := loop.until
			if rec.Answer == nil && loop.resolver == resolver {
				until = now
			} else if loop.ending {
				continue // the sendLoop knows
			}
			loop.ending, loop.waiting = true, until.After(now)
			select {
			case loop.ch <- &record{EndWait: until}:
			default:
			}
		}
		if rec.Answer == nil {
			if err := sendResponse(dnsConn, paths, rec); err != nil {
				return err
			}
			continue
		}
		loop := &loops[own]
		if !loop.waiting || !rec.Repeated {
			loop.until, loop.ending = now.Add(ownResponseDelay-paths.roundTrip(rec.ClientID)), false
		}
		loop.waiting, loop.resolver = true, resolver
		select {
		case loop.ch <- rec:
		default:
		}
	}
}

var sendLoopSeed = maphash.MakeSeed()

// sendLoopOf returns the index of the sendLoop for a client.
func sendLoopOf(clientID turbotunnel.ClientID) int {
	return int(maphash.String(sendLoopSeed, string(clientID)) % numSendLoops)
}

// sendLoop repeatedly receives records from ch. Those that represent an error
// response, it sends on the network immediately. Those that represent a
// response capable of carrying data, it packs full of as many packets as will
// fit, then sends it. All queries that ask the same question get the same packets.
func sendLoop(dnsConn net.PacketConn, paths *clientPaths, ttConn *turbotunnel.QueuePacketConn, sessions *sessionTable, ch <-chan *record) error {
	var nextRec *record
	var payload bytes.Buffer
	for {
		rec := nextRec
		nextRec = nil

		if rec == nil {
			var ok bool
			rec, ok = <-ch
			if !ok {
				break
			}
		}
		if !rec.EndWait.IsZero() {
			continue
		}

		recs := []*record{rec} // the queries that wait for this answer
		wasReady := rec.Answer != nil && rec.Answer.ready
		if rec.Answer != nil && !rec.Answer.ready {
			// If it's a non-error response, we can fill the Answer
			// section with downstream packets.
			payload.Reset()
			tooSmall := false // the response, even for one packet
			room := rec.room()
			// We loop and bundle as many packets from OutgoingQueue
			// into the response as will fit. Any packet that would
			// overflow the capacity of the DNS response, we stash
			// to be bundled into a future response.
			until := time.Now().Add(maxResponseDelay)
			timer := time.NewTimer(maxResponseDelay)
			for _, p := range sessions.repeats(rec.ClientID, room) {
				payload.Write(binary.BigEndian.AppendUint16(payload.AvailableBuffer(), uint16(len(p))))
				payload.Write(p)
				timer.Reset(0) // the response need not wait
			}
			// missing is clientPaths.missing, but returns nil if this response has no room for the
			// segment. Then the query waits as usual.
			missing := func() ([]byte, time.Duration) {
				p, wait := paths.missing(rec.ClientID, time.Now())
				if p == nil || len(p) > room || !fits(p, room, recs) {
					return nil, 0
				}
				sessions.stamp(p[2:], rec.ClientID)
				return p, wait
			}
			if p, wait := missing(); p != nil && payload.Len() == 0 {
				until = time.Now().Add(wait)
				timer.Reset(wait)
			}
			unstash, outgoing := ttConn.Unstash(rec.ClientID), ttConn.OutgoingQueue(rec.ClientID)
			lost := sessions.lostOnes(rec.ClientID)
			for {
				var p []byte
				// Prioritize taking a packet first from the
				// stash, then one that was lost, then from the outgoing queue, then
				// finally check for the expiration of the timer
				// or for a receive on ch (indicating a new
				// query that we must respond to).
				select {
				case p = <-unstash: // before all others: the next one that does not fit needs its place
				default:
					select {
					case p = <-lost:
					default:
						select {
						case p = <-lost:
						case p = <-outgoing:
						default:
							select {
							case p = <-lost:
							case p = <-outgoing:
							case <-timer.C:
							case nextRec = <-ch:
								if nextRec == nil {
									break
								}
								if left := time.Until(nextRec.EndWait); left > 0 {
									if payload.Len() == 0 && nextRec.EndWait.Before(until) { // else it is not waiting, or not for so long
										timer.Reset(left)
									}
									nextRec = nil
									continue
								}
								if nextRec.Answer == nil {
									break
								}
								// A repeated query is no reason
								// to end the wait.
								if nextRec.Answer == rec.Answer && len(recs) < maxRepeated {
									recs = append(recs, nextRec)
									nextRec = nil
									continue
								}
								if nextRec.Answer.ready {
									sessions.leavesAgain(nextRec)
									if err := sendResponse(dnsConn, paths, nextRec); err != nil {
										return err
									}
									nextRec = nil
									continue
								}
							}
						}
					}
				}
				if 2+len(p) > rec.Answer.space.sizes[0] {
					// It is for a type with more room, or from before this domain was
					// added, which is longer than the others. It can never go out here,
					// and must not hold up the packets behind it. If the client still
					// needs it, KCP sends it again, perhaps for another query.
					sessions.leaves(p, rec.ClientID, rec.Addr)
					continue
				}
				// We wait for the first packet in a bundle
				// only. The second and later packets must be
				// immediately available or they will be omitted
				// from this bundle.
				timer.Reset(0)

				if len(p) == 0 {
					// timer expired or receive on ch, we
					// are done with this response.
					if payload.Len() == 0 {
						if p, wait := missing(); wait <= 0 {
							payload.Write(p)
						}
					}
					break
				}

				if int(uint16(len(p))) != len(p) {
					panic(len(p))
				}
				alone := sessions.goesAlone(p, rec.ClientID)
				if alone && payload.Len() > 0 {
					ttConn.Stash(p, rec.ClientID)
					break
				}
				length := payload.Len()
				payload.Write(binary.BigEndian.AppendUint16(payload.AvailableBuffer(), uint16(len(p))))
				payload.Write(p)
				if length > 0 && payload.Len() > room || !fits(payload.Bytes(), room, recs) {
					// Stash this packet to send in the next
					// response.
					ttConn.Stash(p, rec.ClientID)
					payload.Truncate(length)
					// The packet may be from a time when the client had
					// sent only shorter names. Then this response stays
					// empty, and the next poll has room for the packet.
					tooSmall = length == 0 && !slices.ContainsFunc(recs, (*record).isFullSize)
					break
				}
				sessionPacketConn{ttConn, sessions}.left(p, rec.ClientID, rec.Addr)
				if alone {
					break
				}
			}
			timer.Stop()
			rec.Answer.payload = bytes.Clone(payload.Bytes()) // without spare capacity
			rec.Answer.ready = !tooSmall
			paths.sentAs(rec.ClientID, rec.Resp.Question[0].Type, rec.Answer.payload)
			rec.Answer.before = paths.sent(rec.ClientID, rec.Answer.payload, time.Now())
			if rec.Answer.before%2 != 0 && nameBased(rec.Resp.Question[0].Type) {
				// See fillers in the client: some networks drop messages with certain
				// words, and the same data always gives the same letters. An empty packet,
				// which is only its length, makes all letters after it other ones.
				if p := append(make([]byte, fillerLen), rec.Answer.payload...); len(p) <= room && fits(p, room, recs) {
					rec.Answer.payload = p
				}
			}
		}

		for i, rec := range recs {
			if i > 0 || wasReady {
				sessions.leavesAgain(rec)
			}
			if err := sendResponse(dnsConn, paths, rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// room returns how much data the largest usual response to the query has. Only a query with an
// Answer has room.
func (rec *record) room() int {
	return rec.Answer.space.sizes[nameLen(rec.Resp.Question[0].Name)]
}

// isFullSize returns whether a response over UDP may be as large as any.
func (rec *record) isFullSize() bool { return rec.Size == maxUDPPayload }

// fits returns whether the resolver can get a response with data for at least one
// of recs, which ask the same question. room is how much fits into a full-size one.
func fits(data []byte, room int, recs []*record) bool {
	size := 0
	for _, rec := range recs {
		// If the resolver never accepts more, only TCP can carry the data. Otherwise,
		// it waits for a query that has room for it, because this one may get lost.
		if rec.OnlyTCP || rec.Size > maxUDPPayload || rec.isFullSize() && len(data) <= room {
			return true
		}
		size = max(size, rec.Size)
	}
	if size == maxUDPPayload {
		return false
	}
	buf, err := recs[0].response(data, recs[0].Answer.space.domain)
	return err == nil && len(buf) <= size
}

// response returns the response with data.
func (rec *record) response(data []byte, domain dns.Name) ([]byte, error) {
	rec.Resp.Answer = []dns.RR{
		{
			Name:  rec.Resp.Question[0].Name,
			Type:  rec.Resp.Question[0].Type,
			Class: rec.Resp.Question[0].Class,
			TTL:   responseTTL,
			Data:  nil, // will be filled in below
		},
	}
	if err := encodeResponsePayload(rec, data, domain); err != nil {
		return nil, err
	}
	return rec.Resp.WireFormat()
}

// isLarge returns whether a repetition can be larger than usual. before is how often the data was sent before.
//
// Some networks lose responses that are larger than usual, see payloadSizes. So only every second repetition is larger, and from the
// sixth one on, when the usual ones have not arrived either, three of four.
func isLarge(before int) bool { return before > 0 && (before%2 == 0 || before > 6 && before%4 == 3) }

// largeBefore returns how many repetitions before this one could be larger.
func largeBefore(before int) (n int) {
	for i := range before {
		if isLarge(i) {
			n++
		}
	}
	return n
}

// otherBorders returns the response buf, whose data was sent before, with the borders between the
// strings of the TXT record at other places. Some networks silently drop messages that have
// certain bytes in a row, and then the same data would never arrive. A border between them, which
// is the length of the next string, breaks the row.
//
// We do not know the bytes, so there are as many borders as possible, and they move each time. With
// one after every 6 bytes, which is what fits beside a full packet, a row of three bytes is broken
// after at most three attempts. This needs most of -mtu, so only some repetitions have more borders, see isLarge.
func (rec *record) otherBorders(buf []byte) ([]byte, error) {
	data := rec.Answer.payload
	round := largeBefore(rec.Answer.before)
	stringsFor := func(n int) int { return max((n+254)/255, 1) } // how many EncodeRDataTXT makes
	limit := maxUDPPayload
	if !isLarge(rec.Answer.before) {
		limit = len(buf) - len(data) - stringsFor(len(data)) + rec.room() + stringsFor(rec.room())
	}
	most := stringsFor(len(data)) + min(limit, rec.Size) - len(buf)
	if most <= stringsFor(len(data))+1 {
		return buf, nil
	}
	n := (len(data) + most - 2) / (most - 1) // the first string can be a short one more
	n += n % 2                               // even, because the borders move by 2 bytes
	if n == 4 {
		n = 6 // there is less room beside a query with data, and both must have the same places
	}
	// After all even places come the odd ones: the length n can be a part of the row itself.
	first := (2*round + 2*round/n) % n
	var rdata []byte
	if first > 0 && first < len(data) {
		rdata, data = append([]byte{byte(first)}, data[:first]...), data[first:]
	}
	for s := range slices.Chunk(data, n) {
		rdata = append(append(rdata, byte(len(s))), s...)
	}
	rec.Resp.Answer[0].Data = rdata
	return rec.Resp.WireFormat()
}

// otherCuts returns the response buf, whose data was sent before, with the data cut into its A or AAAA records at other places. This is
// for the same reason as otherBorders: the cuts break a row of bytes.
//
// Each filler before the data moves the cuts by 2 bytes. A record has 3 bytes of data with A, so one filler is enough to break each
// row of three bytes. With AAAA, it has 15, so that takes up to 7. Only about 1 of 250 rows remains, because what comes at a cut can make
// the same one. A full packet needs one record more for this, so only some repetitions have fillers, see isLarge.
func (rec *record) otherCuts(buf []byte) []byte {
	if !isLarge(rec.Answer.before) {
		return buf
	}
	fillers := 1
	if rec.Resp.Question[0].Type == dns.RRTypeAAAA {
		fillers += largeBefore(rec.Answer.before) % 7
	}
	other, err := rec.response(append(make([]byte, fillers*fillerLen), rec.Answer.payload...), rec.Answer.space.domain)
	if err != nil || len(other) > min(maxUDPPayload, rec.Size) { // also over TCP not more than -mtu
		return buf
	}
	return other
}

// sendResponse sends one response. It returns an error only if dnsConn is closed.
func sendResponse(dnsConn net.PacketConn, paths *clientPaths, rec *record) error {
	var buf []byte
	var err error
	if rec.Answer == nil {
		buf, err = rec.Resp.WireFormat()
	} else if rec.Answer.ready {
		buf, err = rec.response(rec.Answer.payload, rec.Answer.space.domain)
		if err == nil && rec.Answer.before > 0 {
			switch rec.Resp.Question[0].Type {
			case dns.RRTypeTXT:
				buf, err = rec.otherBorders(buf)
			case dns.RRTypeA, dns.RRTypeAAAA:
				buf = rec.otherCuts(buf)
			}
		}
	}
	if err == nil && (len(buf) == 0 || len(buf) > rec.Size) {
		rec.Resp.Answer = nil
		if rec.TCP || rec.Answer != nil && (rec.Answer.truncated.Load() != nil || paths.tryNew(rec.ClientID, rec.Addr, time.Now())) {
			// The resolver has to ask again over TCP. If the same answer was truncated before, that
			// response may have got lost.
			// https://tools.ietf.org/html/rfc2181#section-9
			rec.Resp.Flags |= 0x0200 // TC = 1
			if now := time.Now(); rec.Answer != nil {
				rec.Answer.truncated.CompareAndSwap(nil, &now)
				rec.Answer.tell(rec.Addr)
				paths.toldToUseTCP(rec.ClientID, now)
				paths.toldNetwork(rec.ClientID, rec.Addr, now)
			}
			log.Debugf("truncated: the response needs more than %d bytes", rec.Size)
		} else {
			rec.Resp.Flags |= dns.RcodeFormatError
			log.Debugf("FORMERR: the response needs more than %d bytes", rec.Size)
		}
		buf, err = rec.Resp.WireFormat()
	}
	if err != nil {
		log.Errorf("encode response: %v", err)
		return nil
	}

	if conn, ok := rec.Addr.(*tcpConn); ok {
		conn.respond(buf)
		return nil
	}
	_, err = dnsConn.WriteTo(buf, rec.Addr)
	if err != nil {
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err, ok := err.(net.Error); ok && err.Temporary() {
			temporaryResponseWarning.log(log.Warnf, "WriteTo temporary error: %v", err)
		} else {
			responseWarning.log(log.Warnf, "WriteTo error: %v", err)
		}
	}
	return nil
}

// maxNameLen is the most octets that a name can have.
const maxNameLen = 255

// classicSize is the limit of DNS over UDP without EDNS. A resolver cannot state a smaller one.
// https://tools.ietf.org/html/rfc1035#section-4.2.1
const classicSize = 512

// nameLen returns how many octets a name has in a DNS message.
func nameLen(name dns.Name) int {
	n := 1 // the end of the name
	for _, label := range name {
		n += 1 + len(label)
	}
	return n
}

// nameOf returns a name of n octets, at least 3.
func nameOf(n int) dns.Name {
	var name dns.Name
	for n--; n > 0; n -= 1 + len(name[len(name)-1]) {
		size := min(n, 64)
		if n-size == 1 {
			size-- // the last label needs two octets
		}
		name = append(name, bytes.Repeat([]byte("A"), size-1))
	}
	return name
}

// maxPayload returns how many bytes of data fit into a response of this type and of at
// most limit bytes to a query with a name of so many octets. It counts them, because building
// responses for all lengths of a name takes up to 100 MB of memory. The tests compare
// it with responses like those that clients get.
func maxPayload(rrType uint16, limit, octets int, domain dns.Name) int {
	// The header, the question and the OPT record always take the same. Each answer
	// has a pointer to the name and 10 bytes before its data.
	room := limit - 12 - (octets + 4) - (1 + 10)
	const answer = 2 + 10
	size := 0
	switch formOf(rrType) {
	case dns.RRTypeA:
		size = dns.MultiRRCapacity(room/(answer+4), 4)
	case dns.RRTypeAAAA:
		size = dns.MultiRRCapacity(room/(answer+16), 16)
	case dns.RRTypeNULL, dns.RRTypePRIVATE:
		size = room - answer
	case dns.RRTypeCAA:
		size = room - answer - 2 - len("issue") // the flags, the length of the tag and the tag
	case dns.RRTypeHTTPS:
		size = room - answer - len(dns.EncodeRDataHTTPS(nil))
	case dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypeMX, dns.RRTypeSRV, dns.RRTypePTR:
		// The longest name for the data is reached first. It has the data in base32,
		// with a length before each 63 characters, and then the domain.
		room = maxNameLen - nameLen(domain)
		size = (room - (room+63)/64) * 5 / 8
	default: // TXT, with a length before each 255 bytes
		room -= answer
		size = room - (room+255)/256
	}
	return max(size, 0)
}

// payloadSizes holds how many bytes of data to put into a response at most, for each
// length of the name in the query.
//
// It is what fits beside the longest name, whatever the name is, as in all servers up to
// v0.2.9. So the responses to shorter names stay smaller than -mtu. With the room of short
// names, downloads would be faster, but some networks lose larger responses without an
// error. A tunnel that has worked there would still connect, and then downloads would stop.
// Only some responses with data that was sent before use the room, see otherBorders.
//
// Only with a -mtu of up to classicSize do responses use all of it, because the longest
// name would take half of that.
type payloadSizes [maxNameLen + 1]int

// There are the same sizes for all of the types, those of the one with the least room.
func newPayloadSizes(types []uint16, domain dns.Name) *payloadSizes {
	var sizes payloadSizes
	for n := range sizes {
		longest := maxNameLen
		if maxUDPPayload <= classicSize {
			longest = n
		}
		sizes[n] = leastPayload(types, maxUDPPayload, longest, domain)
	}
	return &sizes
}

// leastPayload returns the least maxPayload of these types.
func leastPayload(types []uint16, limit, octets int, domain dns.Name) int {
	least := math.MaxInt
	for _, t := range types {
		least = min(least, maxPayload(t, limit, octets, domain))
	}
	return least
}

// mtu returns the size of the largest packet that fits, with its length in 2 bytes, into
// the response to a query with a name of so many octets.
func (s *payloadSizes) mtu(nameLen int) int { return s[nameLen] - 2 }

// usualNameLen is the length of the names of a client with the default -max-qname-len.
const usualNameLen = 102

// log logs the size of packets, and warns if there would be more room with a smaller -mtu.
func (s *payloadSizes) log(types []uint16, domain dns.Name) {
	mtu, usual := s.mtu(maxNameLen), s.mtu(usualNameLen)
	if usual == mtu {
		log.Infof("effective MTU %d", mtu)
	} else {
		log.Infof("effective MTU %d, and %d for clients with the default -max-qname-len", mtu, usual)
	}
	classic := func(nameLen int) int { return leastPayload(types, classicSize, nameLen, domain) - 2 }
	if maxUDPPayload > classicSize && classic(maxNameLen) >= minMTU && classic(usualNameLen) > usual {
		log.Warnf("there is more room for data with -mtu %d (%d bytes for clients with the default -max-qname-len) than with -mtu %d (%d)",
			classicSize, classic(usualNameLen), maxUDPPayload, usual)
	}
}

// minMTU is the smallest packet size for KCP that is of any use.
const minMTU = 80

// tooSmallError says what has to change when responses are too small.
func tooSmallError(rrType uint16, domain dns.Name) error {
	switch {
	case recordType == allTypes:
		return fmt.Errorf("-mtu must be at least %d, but is %d", leastMTU(rrType), maxUDPPayload)
	case !nameBased(rrType):
		return fmt.Errorf("-mtu must be at least %d with -record-type %s, but is %d", leastMTU(rrType), typeName(recordType), maxUDPPayload)
	}
	return fmt.Errorf("%s: the domain is too long for -record-type %s: it can have at most %d characters", domain, typeName(recordType), longestDomain(rrType))
}

// leastMTU returns the smallest -mtu for a type that has its data not in a name.
func leastMTU(rrType uint16) int {
	limit := 0
	for maxPayload(rrType, limit, maxNameLen, nil)-2 < minMTU {
		limit++
	}
	return limit
}

// longestDomain returns how many characters a domain can have at most for a type that has its data in
// a name below it, so that -mtu does not matter.
func longestDomain(rrType uint16) (characters int) {
	for maxPayload(rrType, 0, maxNameLen, nameOf(characters+1+2))-2 >= minMTU {
		characters++
	}
	return characters
}

// longDomain returns a warning if clients with the default settings cannot use the domain. They
// send names of at most 100 characters, which need room for the ClientID, a length byte and a
// packet of 25 bytes.
func longDomain(domain dns.Name, wireConfig turbotunnel.WireConfig) string {
	if wireConfig.IsDnstt() {
		return "" // its names are longer
	}
	octets := 0
	for _, label := range domain {
		octets += 1 + len(label)
	}
	// for the length bytes of the labels, and base32
	fits := func(octets, size int) bool {
		return (101-octets)*63/64*5/8 >= turbotunnel.WireConfig{ClientIDSize: size}.DataOverhead()+25
	}
	longest := func(size int) (characters int) {
		for fits(1+characters+1, size) {
			characters++
		}
		return characters
	}
	const small = 2 // clients use it if there is no room for more
	size := wireConfig.ClientIDSize
	if size <= 0 {
		size = small
	}
	if fits(octets, size) {
		return ""
	}
	warning := fmt.Sprintf("the domain is too long for clients with the default -max-qname-len: use one of at most %d characters", longest(size))
	switch {
	case size <= small:
	case fits(octets, small):
		warning += ", or leave out -clientid-size"
	default:
		warning += fmt.Sprintf(", or of %d without -clientid-size", longest(small))
	}
	return warning
}

func run(privkey []byte, domains *domains, upstream string, dnsConn net.PacketConn, dnsListener net.Listener, fallbackAddr *net.UDPAddr, idleTimeout time.Duration, keepAlive time.Duration, queueSize int, kcpWindowSize int, queueOverflowMode turbotunnel.QueueOverflowMode, wireConfig turbotunnel.WireConfig, configure ...func(*sessionTable)) error {
	var sending sync.WaitGroup
	defer sending.Wait() // for what still writes to dnsConn, which ends when that is closed
	defer dnsConn.Close()

	log.Infof("pubkey %x", noise.PubkeyFromPrivkey(privkey))

	// We have a variable amount of room in which to encode downstream
	// packets in each response, because each response must contain the
	// query's Question section, which is of variable length. But KCP cuts
	// data into packets before we know which query they answer. So a session
	// starts with packets that fit even in the worst case of a maximum-length
	// name. With a small -mtu, they get larger once we know the longest name that
	// its client sends, see payloadSizes. A client can use each of the domains, so
	// packets fit below the longest one. And they fit into the types that it uses.
	domains.current.Load().logSizes()
	if domains.file != "" {
		done, ended := make(chan struct{}), make(chan struct{})
		defer func() { close(done); <-ended }()
		go func() {
			defer close(ended)
			domains.watch(wireConfig, done)
		}()
	}

	// Start up the virtual PacketConn for turbotunnel.
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, idleTimeout*2, queueSize, queueOverflowMode)
	defer ttConn.Close() // nobody serves the sessions any more after this, so they end
	sessions := newSessionTable(idleTimeout)
	for _, f := range configure {
		f(sessions)
	}
	ln, err := kcp.ServeConn(nil, 0, 0, sessionPacketConn{ttConn, sessions})
	if err != nil {
		return fmt.Errorf("opening KCP listener: %v", err)
	}
	defer ln.Close()
	var tcp *tcpQueries
	if dnsListener != nil {
		tcp = newTCPQueries(dnsListener, maxTCPConns, tcpTimeout)
	}
	answers, paths, names := newRecentAnswers(), newClientPaths(tcp), newShortNames()
	served := servedForms()
	sessions.ended = paths.ended
	sessions.queued = func(id turbotunnel.ClientID) int { return len(ttConn.OutgoingQueue(id)) }
	sessions.dropQueued = func(id turbotunnel.ClientID) {
		for queue := ttConn.OutgoingQueue(id); ; {
			select {
			case <-queue:
			default:
				return
			}
		}
	}
	sessions.skipOutage = paths.skipOutage
	sessions.mtu = func(id turbotunnel.ClientID, namesAreKnown bool) (mtu, basis int) {
		nameLen := maxNameLen
		if namesAreKnown {
			nameLen, basis = paths.longestName(id), 1
		}
		groups := served
		if len(served) > 1 {
			var number int
			groups, number = paths.typesOf(id, time.Now())
			basis += 2 * number
		}
		return domains.mtu(groups, nameLen), basis
	}
	go func() {
		// Before the first data of a session is cut, its size becomes that for its client.
		err := acceptSessions(ln, sessions, privkey, domains.mtu(served, maxNameLen), upstream, keepAlive, kcpWindowSize)
		if err != nil {
			log.Warnf("accept sessions: %v", err)
		}
	}()

	ch := make(chan *record, 100)
	defer close(ch)

	// Create a fallback manager if an address is specified.
	var fallbackMgr *FallbackManager
	if fallbackAddr != nil {
		fallbackMgr = NewFallbackManager(dnsConn, fallbackAddr)
	}

	stats := &ServerStats{}
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				stats.log()
			case <-done:
				return
			}
		}
	}()

	if tcp != nil {
		tcpDone := make(chan struct{})
		defer func() { tcp.Close(); <-tcpDone }()
		go func() {
			defer close(tcpDone)
			survive.Loop(tcp, logPanic, func(tcp survive.Reader) error {
				return recvLoop(domains, tcp, ttConn, answers, paths, names, ch, nil, stats, wireConfig)
			})
		}()
	}

	sending.Go(func() {
		err := sendLoops(dnsConn, paths, ttConn, sessions, ch)
		if err != nil {
			log.Warnf("sendLoop: %v", err)
		}
	})

	process.Ready() // the ports are open, and all files are read
	return survive.Loop(dnsConn, logPanic, func(dnsConn survive.Reader) error {
		return recvLoop(domains, dnsConn, ttConn, answers, paths, names, ch, fallbackMgr, stats, wireConfig)
	})
}

var version string // set by the linker in the programs of a release

func main() {
	var showVersion bool
	var genKey bool
	var force bool
	var check bool
	var domainArgs []string
	var domainFile string
	var upstream string
	var privkeyFilename string
	var privkeyString string
	var pubkeyFilename string
	var udpAddr string
	var tcpAddr string
	var fallbackAddrString string
	var idleTimeoutStr string
	var keepAliveStr string
	var compatDnstt bool
	var clientIDSize int
	var recordTypeStr string
	var queueSize int
	var kcpWindowSize int
	var maxSilentMemoryStr string
	var queueOverflowStr string

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `Usage:
  %[1]s -gen-key [-force] -privkey-file PRIVKEYFILE -pubkey-file PUBKEYFILE
  %[1]s [-check] -udp ADDR -privkey-file PRIVKEYFILE [-fallback FALLBACKADDR] -domain DOMAIN|-domain-file DOMAINFILE -upstream UPSTREAMADDR

Example:
  %[1]s -gen-key -privkey-file server.key -pubkey-file server.pub
  %[1]s -udp :53 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000
  %[1]s -udp :53 -privkey-file server.key -fallback 127.0.0.1:8888 -domain t.example.com -upstream 127.0.0.1:8000

`, os.Args[0])
		flag.PrintDefaults()
	}
	flag.BoolVar(&genKey, "gen-key", false, "generate a server keypair; print to stdout or save to files")
	flag.BoolVar(&check, "check", false, "check the settings and files, print the values in effect as JSON, and exit without opening a port")
	flag.BoolVar(&force, "force", false, "with -gen-key, replace key files that exist and are not empty")
	flag.IntVar(&maxUDPPayload, "mtu", maxUDPPayload, "maximum size of DNS responses")
	flag.StringVar(&privkeyString, "privkey", "", fmt.Sprintf("server private key (%d hex digits)", noise.KeyLen*2))
	flag.StringVar(&privkeyFilename, "privkey-file", "", "read server private key from file (with -gen-key, write to file)")
	flag.StringVar(&pubkeyFilename, "pubkey-file", "", "with -gen-key, write server public key to file")
	flag.StringVar(&udpAddr, "udp", "", "UDP address to listen on (required)")
	flag.StringVar(&tcpAddr, "tcp", "", "TCP address to listen on for DNS over TCP, or \"none\", for example if another program needs the port (default: the address of -udp)")
	flag.StringVar(&fallbackAddrString, "fallback", "", "UDP endpoint to forward non-DNS packets to (e.g., 127.0.0.1:8888), for at most 4096 senders at a time")
	flag.Func("domain", "tunnel `domain` (e.g., t.example.com); can be given several times", func(s string) error {
		domainArgs = append(domainArgs, s)
		return nil
	})
	flag.StringVar(&domainFile, "domain-file", "", "read the tunnel domains from this file instead, one in each line; the server looks at it once a second, and takes changes without a restart")
	flag.StringVar(&upstream, "upstream", "", "TCP address to forward tunneled connections to (e.g., 127.0.0.1:8000), or a Unix socket (e.g., unix:/run/app.sock)")
	// idle-timeout: if no packet is received from a client for twice this
	// long, the tunnel session is considered dead and torn down. Should
	// match the client's -idle-timeout.
	flag.StringVar(&idleTimeoutStr, "idle-timeout", defaultIdleTimeout.String(), "session idle timeout (e.g. 10s, 1m); a session ends after twice this time without any packet from the client, or after 12 times this time, at most 2m, but at least twice this time, if it has an open connection or one has closed less than a minute before")
	// keepalive: how often smux sends keepalive pings. Must be shorter than
	// idle-timeout. Should match the client's -keepalive value.
	flag.StringVar(&keepAliveStr, "keepalive", defaultKeepAlive.String(), "keepalive ping interval (e.g. 2s, 500ms); must be less than idle-timeout")
	flag.BoolVar(&compatDnstt, "dnstt-compat", false, "deprecated, goes away in v0.5: use original dnstt wire format (8-byte ClientID, padding prefixes)")
	flag.IntVar(&clientIDSize, "clientid-size", 0, "deprecated, but works as before in v0.4; goes away in v0.5: accept only clients with this client ID size in bytes (default 4 and 2, the defaults of clients since v0.3.0 and before). With many clients, 4 is better, because those with 2 bytes can get the same ID and interrupt each other; then clients before v0.3.0 can only connect if they set 4 too. Ignored when -dnstt-compat is set")
	flag.StringVar(&recordTypeStr, "record-type", "", "deprecated, goes away in v0.5: without it, the server answers every record type, each client with the one that it uses. With it, only this one: txt, null, cname, a, aaaa, mx, ns, srv, caa, private, https, ptr, or a number from 65280 to 65534")
	flag.IntVar(&queueSize, "queue-size", turbotunnel.QueueSize, "deprecated, but works as before in v0.4; goes away in v0.5: packet queue size for DNS tunnel transport, at least 32; the default is best")
	flag.IntVar(&kcpWindowSize, "kcp-window-size", 0, "deprecated, but works as before in v0.4; goes away in v0.5: KCP send/receive window size in packets (0 = queue-size/2, which is best)")
	flag.StringVar(&maxSilentMemoryStr, "max-silent-memory", "auto", "how much memory, in MB, sessions can hold together while they wait for clients that are silent, for example in an outage; above it, the most silent one ends (auto = as long as enough memory is left, and at most half of all memory, or 1 GB if that is more; none = no session waits for longer than twice -idle-timeout)")
	flag.StringVar(&queueOverflowStr, "queue-overflow", string(turbotunnel.DefaultQueueOverflowMode), "deprecated, but works as before in v0.4; goes away in v0.5: queue overflow behavior: drop (which is best) or block")

	var logLevel string
	flag.StringVar(&logLevel, "log-level", "info", "log level (debug, info, warning, error)")
	flag.BoolVar(&showVersion, "v", false, "print version and exit")
	refuseKeys(os.Args[1:])
	process.ParseFlags()

	if showVersion {
		fmt.Println(buildinfo.Version(version))
		os.Exit(0)
	}

	level, err := log.ParseLevel(logLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "-log-level: invalid log level: %s\n", logLevel)
		os.Exit(process.ExitConfig)
	}
	log.SetLevel(level)
	log.SetFormatter(&log.TextFormatter{FullTimestamp: true, TimestampFormat: "2006-01-02 15:04:05"})

	var checked checkFormatter
	if check {
		checked.Formatter = log.StandardLogger().Formatter
		log.SetFormatter(&checked)
		log.SetLevel(log.WarnLevel)
	}

	recordType = allTypes
	if recordTypeStr != "" {
		recordType, err = dns.ParseRecordType(recordTypeStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "-record-type: %v\n", err)
			os.Exit(process.ExitConfig)
		}
	}

	if genKey {
		// -gen-key mode.
		if flag.NArg() != 0 || check || privkeyString != "" || udpAddr != "" || fallbackAddrString != "" || len(domainArgs) > 0 || domainFile != "" || upstream != "" || idleTimeoutStr != defaultIdleTimeout.String() || keepAliveStr != defaultKeepAlive.String() {
			flag.Usage()
			os.Exit(process.ExitConfig)
		}
		if err := generateKeypair(privkeyFilename, pubkeyFilename, force); err != nil {
			fmt.Fprintf(os.Stderr, "cannot generate keypair: %v%s\n", err, process.AccessHint(err))
			os.Exit(process.ExitCode(err))
		}
	} else {
		// Ordinary server mode.
		process.ExitOnSignal()
		process.RaiseNetBindService()
		if flag.NArg() != 0 {
			fmt.Fprintf(os.Stderr, "unexpected positional arguments\n")
			flag.Usage()
			os.Exit(process.ExitConfig)
		}
		if len(domainArgs) > 0 && domainFile != "" {
			fmt.Fprintf(os.Stderr, "only one of -domain and -domain-file may be used\n")
			os.Exit(process.ExitConfig)
		}
		if domainFile == "" && (len(domainArgs) == 0 || slices.Contains(domainArgs, "")) {
			fmt.Fprintf(os.Stderr, "the -domain option is required, or -domain-file\n")
			os.Exit(process.ExitConfig)
		}
		if upstream == "" {
			fmt.Fprintf(os.Stderr, "the -upstream option is required\n")
			os.Exit(process.ExitConfig)
		}
		var names []dns.Name
		for _, arg := range domainArgs {
			name, err := parseDomain(arg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "-domain: invalid domain %+q: %v\n", arg, err)
				os.Exit(process.ExitConfig)
			}
			names = append(names, name)
		}
		var domainFileContent []byte
		if domainFile != "" {
			domainFileContent, err = readDomainFile(domainFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "-domain-file: cannot read the domains: %v%s\n", err, process.AccessHint(err))
				os.Exit(process.ExitCode(err))
			}
			names, err = parseDomainFile(domainFileContent)
			if err != nil {
				fmt.Fprintf(os.Stderr, "-domain-file: cannot read the domains: %s: %v\n", domainFile, err)
				os.Exit(process.ExitConfig)
			}
			if len(names) == 0 {
				fmt.Fprintf(os.Stderr, "-domain-file: cannot read the domains: %s: there is no domain\n", domainFile)
				os.Exit(process.ExitConfig)
			}
		}
		// We keep upstream as a string in order to eventually pass it
		// to net.Dial in handleStream. But for the sake of displaying
		// an error or warning at startup, rather than only when the
		// first stream occurs, we apply some parsing and name
		// resolution checks here.
		if network, path := splitUpstream(upstream); network == "unix" {
			if err := checkSocketPath(path); err != nil {
				fmt.Fprintf(os.Stderr, "-upstream %s: %v\n", upstream, err)
				os.Exit(process.ExitConfig)
			}
			warnMissingSocket(path)
		} else {
			upstreamHost, _, err := net.SplitHostPort(upstream)
			if err != nil {
				// host:port format is required in all cases, so
				// this is a fatal error.
				fmt.Fprintf(os.Stderr, "-upstream: cannot parse upstream address %+q: %v\n", upstream, err)
				os.Exit(process.ExitConfig)
			}
			var upstreamIPAddr *net.IPAddr
			if check && upstreamHost != "" { // -check looks up no names
				upstreamIPAddr = &net.IPAddr{IP: net.IPv6unspecified}
				warnNoAddress("-upstream", upstreamHost)
				if upstreamHost == "unix" {
					log.Warnf("-upstream %s is a host and a port; for a Unix socket, the path must have a slash, as in unix:./app.sock", upstream)
				}
			} else {
				upstreamIPAddr, err = net.ResolveIPAddr("ip", upstreamHost)
			}
			if err != nil {
				// Failure to resolve the host portion is only a
				// warning. The name will be re-resolved on each
				// net.Dial in handleStream.
				hint := ""
				if upstreamHost == "unix" {
					hint = "; for a Unix socket, the path must have a slash, as in unix:./app.sock"
				}
				log.Warnf("cannot resolve upstream host %+q: %v%s", upstreamHost, err, hint)
			} else if upstreamIPAddr.IP == nil {
				// Handle the special case of an empty string
				// for the host portion, which resolves to a nil
				// IP. This is a fatal error as we will not be
				// able to dial this address.
				fmt.Fprintf(os.Stderr, "-upstream: cannot parse upstream address %+q: missing host in address\n", upstream)
				os.Exit(process.ExitConfig)
			}
		}

		if udpAddr == "" {
			fmt.Fprintf(os.Stderr, "the -udp option is required\n")
			os.Exit(process.ExitConfig)
		}
		// With -check, nothing is opened, and only the form of the addresses counts.
		listenUDP, listenTCP, resolve := listenDNS, net.Listen, net.ResolveUDPAddr
		var listenAddr *net.UDPAddr
		if check {
			listenUDP = func(addr string) (_ net.PacketConn, err error) {
				listenAddr, err = checkAddr("-udp", "udp", addr)
				return nil, listenError("udp", err)
			}
			listenTCP = func(network, addr string) (net.Listener, error) {
				source := "-tcp"
				if addr == udpAddr {
					source = "-udp" // as without -tcp
				}
				_, err := checkAddr(source, network, addr)
				return nil, listenError(network, err)
			}
			resolve = func(network, addr string) (*net.UDPAddr, error) { return checkAddr("-fallback", network, addr) }
		}
		dnsConn, err := listenUDP(udpAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "-udp: opening UDP listener: %v\n", err)
			os.Exit(process.ExitCode(err))
		}
		var dnsListener net.Listener
		switch tcpAddr {
		case "none":
		case "":
			tcpAddr = udpAddr
			dnsListener, err = listenTCP("tcp", tcpAddr)
			if err != nil {
				log.Warnf("no DNS over TCP, which some resolvers need: %v; free this port, or set -tcp none if another program needs it", err)
			}
		default:
			dnsListener, err = listenTCP("tcp", tcpAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "-tcp: opening TCP listener: %v\n", err)
				os.Exit(process.ExitCode(err))
			}
		}

		if dnsListener != nil {
			log.Infof("DNS over TCP: listening on %v", dnsListener.Addr())
		}

		var fallbackAddr *net.UDPAddr
		if fallbackAddrString != "" {
			fallbackAddr, err = resolve("udp", fallbackAddrString)
			if err != nil {
				fmt.Fprintf(os.Stderr, "-fallback: cannot resolve fallback address %+q: %v\n", fallbackAddrString, err)
				os.Exit(process.ExitCode(err))
			}
			// Without the addresses, the check is only less complete.
			local, _ := net.InterfaceAddrs()
			if dnsConn != nil {
				listenAddr = dnsConn.LocalAddr().(*net.UDPAddr)
			}
			if listenAddr != nil && fallbackAddr != nil && isListenAddr(fallbackAddr, listenAddr, local) {
				fmt.Fprintf(os.Stderr, "-fallback %+q is an address that the server itself listens on\n", fallbackAddrString)
				os.Exit(process.ExitConfig)
			}
		}

		if pubkeyFilename != "" {
			fmt.Fprintf(os.Stderr, "-pubkey-file may only be used with -gen-key\n")
			os.Exit(process.ExitConfig)
		}
		if force {
			fmt.Fprintf(os.Stderr, "-force may only be used with -gen-key\n")
			os.Exit(process.ExitConfig)
		}

		var privkey []byte
		if privkeyFilename != "" && privkeyString != "" {
			fmt.Fprintf(os.Stderr, "only one of -privkey and -privkey-file may be used\n")
			os.Exit(process.ExitConfig)
		} else if privkeyFilename != "" {
			var err error
			privkey, err = readKeyFromFile(privkeyFilename)
			if err != nil && hasKey(privkeyFilename) { // the message must not show it
				fmt.Fprintf(os.Stderr, "-privkey-file: this is a key, and not the name of a file\n")
				os.Exit(process.ExitConfig)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "-privkey-file: cannot read privkey from file: %v%s\n", err, process.AccessHint(err))
				os.Exit(process.ExitCode(err))
			}
		} else if privkeyString != "" {
			var err error
			privkey, err = noise.DecodeKey(privkeyString)
			if err != nil {
				fmt.Fprintf(os.Stderr, "-privkey: privkey format error: %v\n", err)
				os.Exit(process.ExitConfig)
			}
		}
		if len(privkey) == 0 {
			log.Warnf("generating a temporary one-time keypair")
			log.Infof("use the -privkey or -privkey-file option for a persistent server keypair")
			var err error
			privkey, err = noise.GeneratePrivkey()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}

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
		explicitFlags := make(map[string]bool)
		flag.Visit(func(f *flag.Flag) {
			explicitFlags[f.Name] = true
		})
		if keepAlive == 0 { // the default, as in the client
			keepAlive = defaultKeepAlive
			explicitFlags["keepalive"] = false
		}
		if compatDnstt {
			// Override vaydns defaults with dnstt-compatible values unless
			// the user explicitly set them.
			if !explicitFlags["idle-timeout"] {
				idleTimeout = 2 * time.Minute
			}
			if !explicitFlags["keepalive"] {
				keepAlive = 10 * time.Second
			}
		}
		if keepAlive < 0 {
			fmt.Fprintf(os.Stderr, "-keepalive (%s) must not be negative\n", keepAlive)
			os.Exit(process.ExitConfig)
		}
		if keepAlive >= idleTimeout {
			if explicitFlags["keepalive"] {
				fmt.Fprintf(os.Stderr, "-keepalive (%s) must be less than -idle-timeout (%s)\n", keepAlive, idleTimeout)
			} else {
				fmt.Fprintf(os.Stderr, "-idle-timeout (%s) must be more than -keepalive (%s)\n", idleTimeout, keepAlive)
			}
			os.Exit(process.ExitConfig)
		}
		if maxUDPPayload > maxClientPayload {
			log.Warnf("-mtu %d is more than the %[2]d bytes that clients accept; using %[2]d", maxUDPPayload, maxClientPayload)
			maxUDPPayload = maxClientPayload
		}
		if queueSize < minQueueSize {
			fmt.Fprintf(os.Stderr, "-queue-size (%d) must be at least %d\n", queueSize, minQueueSize)
			os.Exit(process.ExitConfig)
		}
		maxSilentMemory, err := silentMemory(maxSilentMemoryStr, "/")
		if err != nil {
			fmt.Fprintf(os.Stderr, "-max-silent-memory: %v\n", err)
			os.Exit(process.ExitConfig)
		}
		if kcpWindowSize < 0 {
			fmt.Fprintf(os.Stderr, "-kcp-window-size (%d) must be >= 0\n", kcpWindowSize)
			os.Exit(process.ExitConfig)
		}
		if kcpWindowSize == 0 {
			kcpWindowSize = queueSize / 2
			if kcpWindowSize < 1 {
				kcpWindowSize = 1
			}
		}
		if kcpWindowSize > queueSize {
			fmt.Fprintf(os.Stderr, "-kcp-window-size (%d) must be <= -queue-size (%d)\n", kcpWindowSize, queueSize)
			os.Exit(process.ExitConfig)
		}
		if kcpWindowSize > kcpcheck.MaxWindow {
			log.Warnf("a KCP window of %d packets is more than KCP can use; using %d", kcpWindowSize, kcpcheck.MaxWindow)
			kcpWindowSize = kcpcheck.MaxWindow
		}
		queueOverflowMode, err := turbotunnel.ParseQueueOverflowMode(queueOverflowStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid -queue-overflow: %v\n", err)
			os.Exit(process.ExitConfig)
		}
		log.Infof("transport config: queue-size=%d kcp-window-size=%d queue-overflow=%s", queueSize, kcpWindowSize, queueOverflowMode)
		for _, name := range []string{"queue-size", "kcp-window-size", "queue-overflow"} {
			if explicitFlags[name] {
				log.Warnf("-%s is deprecated, but works as before in v0.4; it goes away in v0.5. Leave it out: the default is best", name)
			}
		}

		var wireConfig turbotunnel.WireConfig
		if compatDnstt {
			log.Warnf("-dnstt-compat is deprecated and goes away in v0.5. If your clients are VayDNS, leave it out on both sides. For dnstt clients, use the original dnstt-server with the same key file.")
			if recordType != dns.RRTypeTXT && recordType != allTypes {
				log.Warnf("-dnstt-compat forces record-type to txt; ignoring -record-type %s", recordTypeStr)
			}
			recordType = dns.RRTypeTXT
			wireConfig = turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}
		} else {
			if clientIDSize <= 0 && explicitFlags["clientid-size"] {
				fmt.Fprintf(os.Stderr, "-clientid-size must be positive\n")
				os.Exit(process.ExitConfig)
			}
			if explicitFlags["clientid-size"] {
				log.Warnf("-clientid-size is deprecated, but works as before in v0.4, so keep it if you need it; it goes away in v0.5")
			}
			wireConfig = turbotunnel.WireConfig{ClientIDSize: clientIDSize}
		}
		if recordTypeStr != "" && !compatDnstt {
			log.Warnf("-record-type is deprecated and goes away in v0.5: leave it out, then each client can use the record type that works for it")
		}
		log.Infof("wire config: clientid-size=%s compat=%v", idSizes(wireConfig), wireConfig.Compat)
		served, err := newDomains(names)
		if err != nil {
			if !strings.HasPrefix(err.Error(), "-mtu ") { // each message names the flag that is wrong, before any other
				source := "-domain"
				if domainFile != "" {
					source = "-domain-file"
				}
				err = fmt.Errorf("%s: %w", source, err)
			}
			process.Fail(err, process.ExitConfig)
		}
		served.file, served.seen = domainFile, string(domainFileContent)
		for _, d := range served.current.Load().domains {
			log.Infof("serving domain: %s", d)
			d.warnIfLong(wireConfig)
		}

		if explicitFlags["mtu"] && nameBased(recordType) {
			log.Warnf("with -record-type %s, responses have about 400 bytes, and up to 554 if clients set a larger -max-qname-len; a smaller -mtu makes the tunnel slower, and a larger one does not help", recordTypeStr)
		}

		if check {
			list := served.current.Load()
			list.logSizes() // for its warnings
			outageTimeout := patience(idleTimeout)
			if maxSilentMemory == 0 {
				outageTimeout = 2 * idleTimeout
			}
			settings := checkedSettings{
				Version:        buildinfo.Version(version),
				KeySource:      "new",
				PrivkeyFile:    privkeyFilename,
				DomainFile:     domainFile,
				UDP:            udpAddr,
				TCP:            tcpAddr,
				Upstream:       upstream,
				Fallback:       fallbackAddrString,
				IdleTimeout:    idleTimeout.String(),
				SessionTimeout: (2 * idleTimeout).String(),
				OutageTimeout:  outageTimeout.String(),
				Keepalive:      keepAlive.String(),
				QueueSize:      queueSize,
				KCPWindowSize:  kcpWindowSize,
				QueueOverflow:  string(queueOverflowMode),
				SilentMemory:   maxSilentMemoryStr,
				SilentBytes:    maxSilentMemory,
				LogLevel:       level.String(),
				Warnings:       append([]string{}, checked.warnings...),
			}
			if privkeyFilename != "" {
				settings.KeySource = "file"
			} else if privkeyString != "" {
				settings.KeySource = "flag"
			}
			if settings.KeySource != "new" {
				settings.PublicKey = noise.EncodeKey(noise.PubkeyFromPrivkey(privkey))
			}
			if err := settings.print(list, wireConfig); err != nil {
				process.Fail(err, 1)
			}
			return
		}

		err = run(privkey, served, upstream, dnsConn, dnsListener, fallbackAddr, idleTimeout, keepAlive, queueSize, kcpWindowSize, queueOverflowMode, wireConfig,
			func(t *sessionTable) {
				t.maxSilentMemory = maxSilentMemory
				go watchMemory(t, "/", nil)
			})
		if err != nil {
			log.Fatalf("%v", err)
		}
	}
}
