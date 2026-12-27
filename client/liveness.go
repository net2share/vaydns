package client

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/smux"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

const (
	// maxStall is for how many times maxSilence a session goes on while data arrives
	// but no message gets complete. On very slow and lossy paths, that can take almost
	// a minute. But when only small answers get through, a lost large one never
	// arrives. The server has the same limit.
	maxStall = 5
	// resumeTime is how long to wait for data after the whole program was stopped for
	// some time, for example by the system of a phone.
	resumeTime = 3 * time.Second
)

// liveness tells whether the server still sends data in a session. On a slow or
// lossy path, it can take long until an smux frame is complete or lost data has
// arrived again, so this looks at the single packets.
type liveness struct {
	conv  atomic.Uint32 // KCP conversation
	start time.Time
	data  atomic.Int64 // when data arrived last; since start
	wait  atomic.Int64 // when smux began to wait for data, or 0 if it does not; since start
}

func newLiveness() *liveness {
	return &liveness{start: time.Now()}
}

func (l *liveness) now() int64 { return int64(time.Since(l.start)) }

// left returns how long the session may still go on if nothing changes, and otherwise
// why it ends. late is by how much the timer of watch was too late.
//
// When local connections do not take their data, smux stops reading: then it is not
// the server that is silent.
func (l *liveness) left(maxSilence, late time.Duration) (time.Duration, string) {
	wait := l.wait.Load()
	if wait == 0 {
		return maxSilence, ""
	}
	now := l.now()
	silent := time.Duration(now - max(wait, l.data.Load()))
	stalled := time.Duration(now - wait)
	left := min(maxSilence-silent, maxStall*maxSilence-stalled)
	switch {
	case left > 0:
		return left, ""
	case late > time.Second: // what has arrived in the meantime is not read yet
		return resumeTime, ""
	case silent >= maxSilence:
		return 0, fmt.Sprintf("no data from the server for %v", silent.Round(time.Second))
	default:
		return 0, fmt.Sprintf("no complete data from the server for %v, only parts", stalled.Round(time.Second))
	}
}

// watch closes a session when smux cannot read it any more, or when it is dead.
func (l *liveness) watch(sess *smux.Session, maxSilence time.Duration) {
	failed := make(chan error, 1)
	go func() {
		// The server opens no streams, so this waits until smux stops reading.
		var err error
		for err == nil {
			_, err = sess.AcceptStream()
		}
		failed <- err
	}()
	due := time.Now().Add(maxSilence)
	timer := time.NewTimer(maxSilence)
	defer timer.Stop()
	for {
		select {
		case <-sess.CloseChan():
			return
		case err := <-failed:
			if !sess.IsClosed() && shouldLogCopyError(err) {
				log.Warnf("session %08x: %v", l.conv.Load(), err)
			}
			sess.Close()
			return
		case <-timer.C:
			left, reason := l.left(maxSilence, time.Since(due))
			if left <= 0 {
				log.Warnf("session %08x: %s", l.conv.Load(), reason)
				sess.Close()
				return
			}
			due = time.Now().Add(left)
			timer.Reset(left)
		}
	}
}

// livePacketConn is what KCP reads from. It passes on only the packets that KCP
// can take.
type livePacketConn struct {
	net.PacketConn
	*liveness
}

func (c livePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	for err == nil && !kcpcheck.Valid(p[:n]) {
		n, addr, err = c.PacketConn.ReadFrom(p)
	}
	if err == nil && hasData(p[:n], c.conv.Load()) {
		c.data.Store(c.now())
	}
	return n, addr, err
}

// hasData reports whether a packet of a KCP conversation has a data segment. A
// server that has been restarted only acknowledges what it gets.
func hasData(p []byte, conv uint32) bool {
	for len(p) >= kcp.IKCP_OVERHEAD && binary.LittleEndian.Uint32(p) == conv {
		if p[4] == kcp.IKCP_CMD_PUSH {
			return true
		}
		n := binary.LittleEndian.Uint32(p[20:])
		p = p[kcp.IKCP_OVERHEAD:]
		if uint64(n) > uint64(len(p)) {
			break
		}
		p = p[n:]
	}
	return false
}

// liveChannel is what smux reads from.
type liveChannel struct {
	io.ReadWriteCloser
	*liveness
}

func (c liveChannel) Read(p []byte) (int, error) {
	c.wait.Store(c.now())
	n, err := c.ReadWriteCloser.Read(p)
	c.wait.Store(0)
	return n, err
}
