package client

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Check returns an error if a setting can never work, with the name of the field. It does not
// send anything. Connect, Dial and Serve begin with the same check, so this is for programs
// that call them later, or in another goroutine. It can be called at any time.
func (t *Tunnel) Check() error {
	t.mu.Lock()
	settings := t.copySettings()
	t.mu.Unlock()
	settings.applyDefaults()
	return settings.check()
}

// Connect connects to the tunnel server, unless there is a session already. It makes one
// attempt. If that fails, it closes all that it has opened and returns a *ConnectError. If
// it succeeds, the session stays open for later calls, until Close.
//
// A program does not have to call Connect: Dial and Serve connect by themselves. It is for
// finding out whether a resolver and the settings work, and for connecting in advance.
//
// All calls of Connect, Dial, Serve and ListenAndServe on a tunnel share one session and one
// attempt to connect. When ctx is done, Connect returns, but the attempt goes on for others
// and for later calls. It ends by itself, at the latest after the time to connect to the
// resolver and HandshakeTimeout, or with Close.
//
// Unlike Dial, Connect does not care about the pause after a failure, so a program that calls
// it again and again has to wait in between. Only a call just when a session is ending that
// began less than ReconnectMinDelay ago returns an error at once, and the next one connects.
//
// If the server has been silent for a suspicious time, Connect waits for a sign of life, at most
// OpenStreamTimeout, or for a new session, as Dial does. Servers before v0.2.7 are often silent
// for some seconds, so that can take up to 2.5 seconds although all is well. After Close,
// Connect returns an error that matches net.ErrClosed.
func (t *Tunnel) Connect(ctx context.Context) error {
	l, err := t.linkFor(ctx, useSession)
	if err != nil {
		return err
	}
	_, err = withSession(ctx, l, true, func(s *session) (struct{}, error) {
		return struct{}{}, l.waitForLife(ctx, s, l.suspicious(s))
	})
	return err
}

// linkFor is shareLink for a call with the context ctx.
func (t *Tunnel) linkFor(ctx context.Context, use linkUse) (*link, error) {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return nil, errClosed
	}
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return t.shareLink(use)
}

// withSession calls f with the session, for Connect or Dial. If the session has ended then,
// it tries once more with a new one. now is that of link.get.
func withSession[T any](ctx context.Context, l *link, now bool, f func(*session) (T, error)) (result T, err error) {
	for retried := false; ; retried = true {
		s, err := l.get(ctx, now)
		if err != nil {
			return result, err
		}
		result, err := f(s)
		switch {
		case err == nil:
			return result, nil
		case l.ctx.Err() != nil:
			return result, context.Cause(l.ctx)
		case ctx.Err() != nil && !errors.Is(err, context.Cause(ctx)): // both at the same time
			return result, fmt.Errorf("%w (%w)", context.Cause(ctx), err)
		case ctx.Err() != nil:
			return result, err
		case retried || !s.IsClosed():
			return result, &ConnectError{Err: err, reason: "the tunnel does not work"}
		}
	}
}

// Dial opens a stream to the program behind the tunnel server. It connects first if there is
// no session, and also when the last one is lost, so a program does not have to do anything
// about that. See Connect for what the calls share.
//
//   - Dial makes one attempt to connect, or waits for the one that is under way. If it
//     fails, Dial returns its error, and nothing goes on in the background. A later call tries
//     again, but not at once: after a failure, there is a pause of ReconnectMinDelay, which
//     doubles with each further one, up to 5 seconds, or ReconnectMinDelay if that is longer.
//     Until it is over, Dial returns the last error immediately. That is a *ConnectError.
//   - If the session ends while Dial opens the stream, Dial tries once more with a new one.
//   - If MaxStreams streams are open, Dial waits until one of them is closed.
//   - ctx is only for opening. When it is done, Dial returns an error that wraps its cause.
//     The stream stays open until it is closed, until the session is lost, or until Close.
//     Without a limit in ctx, Dial can take more than a minute, and with MaxStreams forever.
//
// Dial does not wait for the program behind the server, so an error of that comes with the
// first Read. When a session is lost, the tunnel notices it only after 1.5 times IdleTimeout,
// or after up to 2 minutes if the server does not answer anything at all, see IdleTimeout. A stream
// from that time fails later. But when nothing has come from the server for 2.5 times KeepAlive, Dial
// waits for a sign of life, at most OpenStreamTimeout, or for a new session.
//
// Read of the stream returns io.EOF only if the server has closed it. When the session is
// lost, that is another error, which matches net.ErrClosed. The program has to close the
// stream in any case. Dial can be called from several goroutines. After Close, it returns an
// error that matches net.ErrClosed.
func (t *Tunnel) Dial(ctx context.Context) (net.Conn, error) {
	l, err := t.linkFor(ctx, useSession)
	if err != nil {
		return nil, err
	}
	return withSession(ctx, l, false, func(s *session) (net.Conn, error) {
		stream, release, err := l.open(ctx, s, l.settings.logger())
		if err != nil {
			return nil, err
		}
		conn := newStreamConn(stream, s.conn.GetConv(), l.settings.ownMemory().current()[0])
		conn.release = release
		return conn, nil
	})
}

// Serve accepts connections from ln and forwards each through a stream of its own. ln can be
// any net.Listener, for example for TCP or a Unix socket. Serve connects to the tunnel server
// by itself, also when nobody uses ln, and tries again after every failure and when the
// session is lost, with a pause that grows from ReconnectMinDelay to ReconnectMaxDelay. While
// a connection waits, it is at most 5 seconds, or ReconnectMinDelay if that is longer. A new
// call of Serve does not take over a long pause. It connects at once, unless the last attempt
// has failed and began less than ReconnectMinDelay ago. See OnState for how to learn of
// failures, and Connect for what the calls share.
//
// Connections that arrive while there is no session wait for it. So do those above
// MaxStreams. An error of ln that is temporary (net.Error has a method for that), such as too
// many open files, does not end Serve: it tries again after SessionCheckInterval.
//
// When the server has finished a connection, the program sees its end. When the session is lost
// or Serve ends before that, the program gets an error over TCP, connection reset by peer, after
// all data that has arrived. So it does not take a part of a download for all of it. Unix
// sockets have no such error.
//
// Serve returns when ctx is done, with its cause (see context.Cause), when ln fails or is
// closed, with that error, or because of Close, always with an error that matches
// net.ErrClosed. It closes ln, once, and all connections that it has accepted. If the last
// call of Serve returns, the session ends and everything is closed, unless Connect or Dial was
// used as well: then the session stays until Close or until it is lost.
func (t *Tunnel) Serve(ctx context.Context, ln net.Listener) (err error) {
	closeListener := closeOnce(func() { ln.Close() })
	defer closeListener()
	l, err := t.linkFor(ctx, useServe)
	if err != nil {
		return err
	}
	defer func() { t.leaveLink(l, err) }() // also if the program recovers from a panic in Accept
	f := &forwarder{link: l, ln: ln, close: closeListener, log: l.settings.slogLogger()}
	if err := l.add(f, nil); err != nil {
		return err
	}
	return f.serve(ctx)
}

// closeOnce returns a function that calls f the first time. Later calls wait until that has
// returned, but only for a moment: the listener of a program may close the tunnel, which then
// closes the listener, and that would wait for itself.
func closeOnce(f func()) func() {
	var called atomic.Bool
	done := make(chan struct{})
	return func() {
		if called.CompareAndSwap(false, true) {
			defer close(done)
			f()
			return
		}
		timer := time.NewTimer(100 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		}
	}
}

// ListenAndServe is like Serve with a TCP listener for listenAddr, such as "127.0.0.1:7000".
// The address must not be empty; ":7000" listens on all networks. Only Close or an error of
// the listener ends it. Unlike Serve, it can be called again after Close, and then reads the
// settings again. Without a Logger, it logs with the standard logger of logrus.
func (t *Tunnel) ListenAndServe(listenAddr string) (err error) {
	l, err := t.shareLink(useListenAndServe)
	if err != nil {
		return err
	}
	defer func() { t.leaveLink(l, err) }()
	return l.listenAndServe(listenAddr)
}

func (l *link) listenAndServe(listenAddr string) error {
	if listenAddr == "" { // net.Listen would take a random port on all networks
		return errors.New("the listen address is empty")
	}
	localAddr, err := lookup(l.ctx, net.ResolveTCPAddr, "tcp", listenAddr)
	if l.ctx.Err() != nil {
		return context.Cause(l.ctx)
	}
	if err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	log := l.settings.listenLogger()
	if log == logrusLogger { // otherwise, shareLink has logged it
		l.settings.logSettings(log.Infof)
		log.Infof("effective MTU %d", l.firstMTU)
	}

	f := &forwarder{link: l, log: log}
	if err := l.add(f, func() error {
		ln, err := net.ListenTCP("tcp", localAddr)
		if err != nil {
			return fmt.Errorf("opening local listener: %w", err)
		}
		f.ln, f.close = ln, closeOnce(func() { ln.Close() })
		return nil
	}); err != nil {
		return err
	}
	log.Infof("listening on %v", f.ln.Addr())
	return f.serve(context.Background())
}

// Close ends everything: the session with all streams, attempts to connect, and the calls of
// Connect, Dial, Serve and ListenAndServe that are running, which return an error that
// matches net.ErrClosed. When it returns, all listeners are closed. Data that a slow program
// has not taken yet is lost. Close can be called at any time, also from several goroutines
// and from OnState or OnResolverState.
//
// It does not wait for the last goroutines, but they end soon. Until then, Logger can still
// get some messages, and DialerControl, DialContext and Open some calls. A request to a DoH
// resolver that does not answer ends only after up to a minute. The Initiate* steps and a
// function of the program that does not look at its context can take longer.
//
// After Close, Connect, Dial and Serve return such an error, also if they were not used
// before. ListenAndServe and the Initiate* steps can be started again.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	t.closed = true
	l := t.link
	t.link = nil
	if l != nil { // while no other link can begin
		t.states.close(&l.source)
	} else {
		t.states.close(nil)
	}
	t.lastAttempt.Store(nil) // only ListenAndServe can start again, and it has never waited
	closeLayers := t.replace(transport{})
	if t.cancel != nil {
		t.cancel(errClosed)
		t.ctx, t.cancel = nil, nil
	}
	t.mu.Unlock()

	if l != nil {
		l.close()
	}
	closeLayers()
	return nil
}

// State says whether a tunnel has a session with the tunnel server. Later versions may have
// more states.
type State int

const (
	StateDisconnected State = iota // there is no session, or the server is silent, see SilentError
	StateConnected                 // there is a session, and the server answers
)

func (s State) String() string {
	if s == StateConnected {
		return "connected"
	}
	return "disconnected"
}

// stateQueue passes on the states to Tunnel.OnState in the right order. It calls it from a
// goroutine of its own, which only runs when there is something to say. So OnState cannot
// hold up the tunnel, and can use it. A tunnel has one queue for all its links, because a new
// one can begin while OnState still gets the states of the last one.
type stateQueue struct {
	mu      sync.Mutex
	waiting []stateChange
	running bool
}

// stateSource is what a link needs for its states.
type stateSource struct {
	onState         func(State, error)   // or nil
	onResolverState func(ResolverStatus) // or nil
	log             logger

	// Protected by the queue.
	connected bool // whether there is a session: the last state is StateConnected, or has a SilentError
	closed    bool // whether there are no more states
}

type stateChange struct {
	from  *stateSource
	state State
	err   error

	resolver *resolverChange // for OnResolverState instead, or nil
}

type resolverChange struct {
	of     *resolverCondition
	status ResolverStatus
}

// maxStates is how many states may wait for OnState before failures of attempts are left out.
// They would use more and more memory if OnState never returned.
const maxStates = 100

func (q *stateQueue) add(from *stateSource, state State, err error) {
	if from.onState == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if from.closed {
		return
	}
	_, isSilent := err.(*SilentError)
	from.connected = state == StateConnected || isSilent
	if len(q.waiting) >= maxStates && state == StateDisconnected {
		last := len(q.waiting) - 1
		for last >= 0 && q.waiting[last].resolver != nil {
			last--
		}
		if last >= 0 && q.waiting[last].state == StateDisconnected {
			q.waiting = slices.Delete(q.waiting, last, last+1)
		}
	}
	q.append(stateChange{from: from, state: state, err: err})
}

// addResolver is add for a new state of a resolver. If too many wait, only the last one of each resolver does.
func (q *stateQueue) addResolver(from *stateSource, r *resolverCondition, status ResolverStatus) {
	if from.onResolverState == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if from.closed {
		return
	}
	if len(q.waiting) >= maxStates {
		if i := slices.IndexFunc(q.waiting, func(change stateChange) bool { return change.resolver != nil && change.resolver.of == r }); i >= 0 {
			q.waiting = slices.Delete(q.waiting, i, i+1)
		}
	}
	q.append(stateChange{from: from, resolver: &resolverChange{r, status}})
}

// append is for add and end, which hold q.mu.
func (q *stateQueue) append(change stateChange) {
	q.waiting = append(q.waiting, change)
	if !q.running {
		q.running = true
		go q.run()
	}
}

// end is for the end of a link with a reason, before another one can begin. If it is still
// connected, OnState gets StateDisconnected, and nothing after that. Closing the session takes
// some time, and the states of the next link must not come first.
func (q *stateQueue) end(from *stateSource, reason error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if from.onState != nil && from.connected && !from.closed {
		q.append(stateChange{from: from, state: StateDisconnected, err: reason})
	}
	from.closed = true
}

func (q *stateQueue) run() {
	for q.next() {
	}
}

// next calls OnState for the oldest state, and returns whether to go on.
func (q *stateQueue) next() (more bool) {
	q.mu.Lock()
	if len(q.waiting) == 0 {
		q.running = false
		q.mu.Unlock()
		return false
	}
	change := q.waiting[0]
	q.waiting = q.waiting[1:]
	q.mu.Unlock()

	name, returned := "OnState", false
	defer func() {
		if returned {
			return
		}
		if v := recover(); v != nil {
			logPanic(change.from.log, name, v, string(debug.Stack()))
			more = true
		} else { // runtime.Goexit ends this goroutine, as testing.T.FailNow does
			go q.run()
		}
	}()
	if change.resolver != nil {
		name = "OnResolverState"
		change.from.onResolverState(change.resolver.status)
	} else {
		change.from.onState(change.state, change.err)
	}
	returned = true
	return true
}

// close is for Close. It drops all states that OnState has not got yet, and later ones of the
// current link, whose source is from, or nil if there is none.
func (q *stateQueue) close(from *stateSource) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if from != nil {
		from.closed = true
	}
	q.waiting = nil
}

// link is what the calls of Connect, Dial, Serve and ListenAndServe on a tunnel share: the
// session, and run, the only goroutine that connects. It lasts until Close, or until the
// last Serve ends if nobody has called Connect or Dial.
type link struct {
	settings   *Tunnel // a copy of the tunnel, so that a program can change the original
	mtu        int
	firstMTU   int             // the same, or a bit more, see shortIDMTU
	shortDelay time.Duration   // the longest pause while a program is waiting
	ctx        context.Context // until the end of the link
	cancel     context.CancelCauseFunc
	states     *stateQueue // of the tunnel, as lastAttempt
	// lastAttempt is when the last attempt to connect began, or nil if that has led to a
	// session. A program may call Serve in a loop with a listener that fails at once.
	lastAttempt *atomic.Pointer[time.Time]
	source      stateSource
	fullLog     rarely         // about MaxStreams
	runs        sync.WaitGroup // of run

	mu         sync.Mutex // can be locked while Tunnel.mu is, but not the other way round
	kept       bool       // whether Connect or Dial was called
	serving    int        // calls of Serve and ListenAndServe
	newServe   bool       // whether one of them has begun without a session since run last looked
	forwarders map[*forwarder]bool
	running    bool          // whether run is
	wake       chan struct{} // tells run that something has changed during a pause
	resets     chan struct{} // tells run that Reset was called during the session
	tr         transport     // the current one; only run changes it
	attempt    *attempt      // that somebody waits for, or that is under way
	session    *session      // the current one, or nil
	abort      func()        // ends what connect is doing, so that it begins again, or nil
	aborts     aborts        // for Reset without a session
	ready      chan struct{} // closed when there is a session
	waiting    int           // connections of Serve that wait for a session

	// The pause before the next attempt, and what Dial returns until then.
	failed   error
	failedAt time.Time
	delay    time.Duration

	// Only for run.
	tries          int           // attempts to get a session over tr
	transportDelay time.Duration // the pause after the next failure to connect to the resolver
	sessionDelay   time.Duration // the same for a session
	hint           string        // what to check, for the log of ListenAndServe
}

// attempt is one attempt to connect.
type attempt struct {
	done    chan struct{} // closed when session or err is set
	session *session
	err     error

	callers int // that wait for it, protected by link.mu

	// Since the handshake has begun, protected by link.mu.
	path *pathStats
	live *liveness
}

func newAttempt() *attempt { return &attempt{done: make(chan struct{})} }

// linkUse is who needs the link.
type linkUse int

const (
	useSession linkUse = iota // Connect and Dial
	useServe
	useListenAndServe
)

// shareLink returns the link of the tunnel, and makes one if there is none. leaveLink must be
// called at the end of Serve and ListenAndServe.
func (t *Tunnel) shareLink(use linkUse) (*link, error) {
	t.mu.Lock()
	if t.closed && use != useListenAndServe {
		t.mu.Unlock()
		return nil, errClosed
	}
	l := t.link
	afterwards := func() {} // t.mu is unlocked: a log hook of the program may use t
	if l == nil {
		settings := t.copySettings()
		settings.log = settings.slogLogger()
		if use == useListenAndServe {
			settings.log = settings.listenLogger()
		}
		settings.applyDefaults()
		if err := settings.check(); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.memory.set(settings.manyResolvers())
		l = newLink(settings)
		if use == useListenAndServe {
			l.hint = settings.TunnelServer.whatToCheck()
		}
		t.link = l
		warnings := t.newWarnings(settings.warnings(true))
		afterwards = func() {
			for _, w := range warnings {
				settings.log.Warnf("%s", w)
			}
			if settings.log != logrusLogger { // there, ListenAndServe logs it a bit later
				settings.logSettings(settings.log.Debugf)
				settings.log.Debugf("effective MTU %d", l.firstMTU)
			}
		}
	}
	l.mu.Lock()
	if use == useSession {
		l.kept = true
	} else {
		l.serving++
		s, _ := l.live() // OnState may have reported the end of one that is still in l.session
		l.newServe = l.newServe || s == nil
	}
	l.mu.Unlock()
	t.mu.Unlock()
	afterwards()
	return l, nil
}

// newLink returns a link for settings that have been checked.
func newLink(settings *Tunnel) *link {
	tunnel := settings
	if settings.original != nil {
		tunnel = settings.original
	}
	l := &link{
		settings:       settings,
		shortDelay:     max(settings.ReconnectMinDelay, shortReconnectDelay),
		states:         &tunnel.states,
		lastAttempt:    &tunnel.lastAttempt,
		source:         stateSource{onState: settings.OnState, onResolverState: settings.OnResolverState, log: settings.logger()},
		forwarders:     make(map[*forwarder]bool),
		wake:           make(chan struct{}, 1),
		resets:         make(chan struct{}, 1),
		ready:          make(chan struct{}),
		transportDelay: settings.ReconnectMinDelay,
		sessionDelay:   settings.ReconnectMinDelay,
	}
	tunnel.memory.reportTo(l.states, &l.source, settings.TunnelServer.domains())
	longest := settings.TunnelServer.longest()
	l.mtu, _ = settings.mtu(longest, 0)
	l.firstMTU = max(l.mtu, settings.shortIDMTU(longest))
	l.ctx, l.cancel = context.WithCancelCause(context.Background())
	return l
}

// leaveLink is for the end of Serve and ListenAndServe, which return err. If the link ends as
// well, all that it has opened is closed when leaveLink returns.
func (t *Tunnel) leaveLink(l *link, err error) {
	t.mu.Lock()
	l.mu.Lock()
	l.serving--
	unused := l.serving == 0 && !l.kept
	if l.serving == 0 && l.running { // it may be in a pause that nobody needs any more
		l.start()
	}
	l.mu.Unlock()
	if unused {
		if err == nil { // a panic in Accept
			err = context.Canceled
		}
		l.states.end(&l.source, err)
		if t.link == l {
			t.link = nil
		}
	}
	t.mu.Unlock()
	if unused {
		l.cancel(err)
	}
	if l.ctx.Err() != nil {
		l.mu.Lock() // a call of start that has not seen the end is over then
		l.mu.Unlock()
		l.runs.Wait()
	}
}

// close ends the link for Close.
func (l *link) close() {
	l.cancel(errClosed)
	l.mu.Lock()
	forwarders, s := slices.Collect(maps.Keys(l.forwarders)), l.session
	l.mu.Unlock()
	for _, f := range forwarders {
		f.close()
	}
	if s != nil {
		s.close()
	}
}

// add calls listen, if it is not nil, and makes sure that close closes the listener of f.
func (l *link) add(f *forwarder, listen func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil { // close would not see it any more
		return context.Cause(l.ctx)
	}
	if listen != nil {
		if err := listen(); err != nil {
			return err
		}
	}
	l.forwarders[f] = true
	return nil
}

func (l *link) remove(f *forwarder) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.forwarders, f)
}

// live returns the session, or nil if there is none, and a channel that is closed when
// there is one. The caller holds l.mu.
func (l *link) live() (*session, <-chan struct{}) {
	if l.session != nil && l.session.IsClosed() { // run will notice it soon
		l.noSession()
	}
	return l.session, l.ready
}

// noSession is for when the session has ended. The caller holds l.mu.
func (l *link) noSession() {
	l.session, l.ready = nil, make(chan struct{})
}

// get returns the session. If there is none, it waits for an attempt to connect. now means
// not to care about the pause after a failure.
func (l *link) get(ctx context.Context, now bool) (*session, error) {
	l.mu.Lock()
	if s, _ := l.live(); s != nil && l.ctx.Err() == nil {
		l.mu.Unlock()
		return s, nil
	}
	a := l.attempt
	if a == nil {
		if !now && l.failed != nil && time.Now().Before(l.nextAttempt(true)) {
			err := l.failed
			l.mu.Unlock()
			return nil, err
		}
		a = newAttempt()
		l.attempt = a
		l.start()
	}
	a.callers++
	l.mu.Unlock()

	select {
	case <-a.done:
		return a.session, a.err
	case <-l.ctx.Done():
		return nil, context.Cause(l.ctx)
	case <-ctx.Done():
	}
	l.mu.Lock()
	a.callers--
	path, live := a.path, a.live
	l.mu.Unlock()
	if path == nil {
		return nil, &ConnectError{Err: context.Cause(ctx), reason: "connecting to the resolver"}
	}
	return nil, newConnectError(path, live, context.Cause(ctx), &l.settings.TunnelServer)
}

// nextAttempt returns when the pause after a failure is over. The caller holds l.mu.
func (l *link) nextAttempt(waiting bool) time.Time {
	d := l.delay
	if waiting {
		d = min(d, l.shortDelay)
	}
	return l.failedAt.Add(d)
}

// start makes sure that run is running and does not go on with a pause without looking at
// what has changed. The caller holds l.mu.
func (l *link) start() {
	if !l.running && l.ctx.Err() == nil {
		l.running = true
		l.runs.Go(l.run)
		return
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// addWaiting changes the number of connections that wait for a session.
func (l *link) addWaiting(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting += n
	if n > 0 && l.running { // the pause may be over now
		l.start()
	}
}

// run connects, and waits until the session ends, as long as there are calls of Serve or
// somebody waits for an attempt.
func (l *link) run() {
	for {
		a := l.next()
		if a == nil {
			return
		}
		if s := l.connect(a); s != nil {
			after, reason := l.stay(s)
			l.lost(s, after, reason)
		}
	}
}

// next waits until it is time for the next attempt, and returns it, or nil if there is no
// reason to connect any more. Then run has to end.
func (l *link) next() *attempt {
	l.mu.Lock()
	for {
		if l.newServe { // it does not take over a long pause
			minDelay := l.settings.ReconnectMinDelay
			l.newServe, l.delay, l.transportDelay, l.sessionDelay = false, 0, minDelay, minDelay
			if began := l.lastAttempt.Load(); began != nil {
				l.failedAt, l.delay = *began, minDelay
			}
		}
		if l.aborts.pending { // for Reset, which limits how often that happens
			minDelay := l.settings.ReconnectMinDelay
			l.aborts.pending, l.tries = false, 0 // the old connection may be dead
			l.delay, l.transportDelay, l.sessionDelay = 0, minDelay, minDelay
		}
		if l.ctx.Err() != nil || l.serving == 0 && l.attempt == nil {
			tr := l.tr
			l.running, l.tr, l.tries = false, transport{}, 0
			l.mu.Unlock()
			tr.close()
			return nil
		}
		if l.attempt == nil && !time.Now().Before(l.nextAttempt(l.waiting > 0)) {
			l.attempt = newAttempt()
		}
		if a := l.attempt; a != nil {
			l.mu.Unlock()
			return a
		}
		timer := time.NewTimer(time.Until(l.nextAttempt(l.waiting > 0)))
		l.mu.Unlock()
		select {
		case <-timer.C:
		case <-l.wake:
		case <-l.ctx.Done():
		}
		timer.Stop()
		l.mu.Lock()
	}
}

// connect makes the attempt a and tells everybody who waits for it. It returns the session,
// or nil.
func (l *link) connect(a *attempt) *session {
	began := time.Now()
	l.lastAttempt.Store(&began)
	s, what, delay, err := l.tryConnect(a)
	for err != nil && l.aborted() { // the network is another one
		s, what, delay, err = l.tryConnect(a)
	}
	if l.ctx.Err() != nil {
		if s != nil {
			s.close()
		}
		l.finish(a, nil, context.Cause(l.ctx), 0)
		return nil
	}
	if s != nil {
		l.lastAttempt.Store(nil)
		l.hint = ""
		l.states.add(&l.source, StateConnected, nil)
		l.finish(a, s, nil, delay)
		return s
	}
	l.logFailure(a, what, err, delay)
	l.states.add(&l.source, StateDisconnected, err)
	l.finish(a, nil, err, delay)
	return nil
}

// logFailure logs why the attempt a has failed.
func (l *link) logFailure(a *attempt, what string, err *ConnectError, delay time.Duration) {
	log := l.settings.logger()
	l.mu.Lock()
	serving, returned := l.serving > 0, a.callers > 0
	l.mu.Unlock()
	switch {
	case serving:
		log.Warnf("%s failed: %s; retrying in at most %v", what, err.text(), delay)
	case returned && log != logrusLogger: // by Connect or Dial
		log.Debugf("%s failed: %s", what, err.text())
	default:
		log.Warnf("%s failed: %s", what, err.text())
	}
	if l.hint != "" && err.unclear() {
		log.Warnf("if this continues, %s, or try another resolver", l.hint)
		l.hint = ""
	}
}

// finish ends the attempt a, with a session or with an error, after which the next attempt
// has to wait for delay.
func (l *link) finish(a *attempt, s *session, err error, delay time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempt = nil
	l.failed, l.failedAt, l.delay = err, time.Now(), delay
	if s != nil {
		select {
		case <-l.resets: // it was for the last session
		default:
		}
		if l.aborts.pending || l.aborts.later { // too late for the attempt, or too early
			l.resets <- struct{}{}
		}
		l.session, l.abort = s, nil
		l.aborts.connected()
		close(l.ready)
	}
	a.session, a.err = s, err
	close(a.done)
}

// tryConnect connects to the resolver, if necessary, and to the tunnel server. If that fails,
// it returns what has failed and the pause that has to follow.
func (l *link) tryConnect(a *attempt) (s *session, what string, delay time.Duration, failure *ConnectError) {
	t := l.settings
	minDelay, maxDelay := t.ReconnectMinDelay, t.effectiveReconnectMaxDelay()
	connecting, abort := context.WithCancel(l.ctx)
	defer abort()
	if l.setAbort(abort) {
		t.forgetLimits()
	}
	// A transport may be dead without any error, so build a new one after two failed
	// attempts. One attempt is not enough for a slow DoH resolver: the connection to it is
	// opened during the first. But Open may choose another resolver each time.
	if l.tries%2 == 0 || t.Resolver.Open != nil {
		l.setTransport(transport{})
		var tr transport
		ctx, cancel := context.WithCancel(l.ctx) // for Resolver.Open: until tr is closed
		stop := context.AfterFunc(connecting, cancel)
		err := t.resetTransport(ctx, &tr)
		if !stop() && err == nil {
			tr.close()
			err = context.Cause(connecting)
		}
		if err != nil {
			cancel()
			delay = l.transportDelay
			l.transportDelay = min(2*delay, maxDelay)
			return nil, "transport rebuild", delay, resolverFailed(err)
		}
		tr.cancel = cancel
		l.transportDelay = minDelay
		l.setTransport(tr)
		if connecting.Err() != nil { // by changed, which has not seen tr
			tr.dnsPacketConn.leave()
		}
		l.mu.Lock()
		if l.outgrown() && !l.aborts.pending { // by SetDomains, which has not seen tr either
			l.connectNow()
		}
		l.mu.Unlock()
	}
	l.tries++
	mtu, _ := t.mtu(l.tr.dnsPacketConn.domain, 0) // after SetDomains, it is not always l.mtu
	s, err := t.createSession(connecting, &l.tr, mtu, func(path *pathStats, live *liveness) {
		l.mu.Lock()
		defer l.mu.Unlock()
		a.path, a.live = path, live
	})
	if err != nil {
		delay = l.sessionDelay
		l.sessionDelay = min(2*delay, maxDelay)
		if !errors.As(err, &failure) {
			failure = &ConnectError{Err: err, reason: "preparing the session"}
		}
		return nil, "session creation", delay, failure
	}
	l.sessionDelay = minDelay
	return s, "", 0, nil
}

// setTransport closes the transport and replaces it by tr.
func (l *link) setTransport(tr transport) {
	l.mu.Lock()
	old := l.tr
	l.tr = tr
	l.mu.Unlock()
	old.close()
}

// lost is for the end of a session, for which stay has returned after and reason.
func (l *link) lost(s *session, after afterReset, reason error) {
	log := l.settings.logger()
	ended := l.ctx.Err() != nil
	l.mu.Lock()
	serving := l.serving > 0
	l.mu.Unlock()
	switch {
	case ended:
		log.Debugf("session %08x closed", s.conn.GetConv())
	case serving:
		log.Warnf("session %08x closed, reconnecting", s.conn.GetConv())
	default:
		log.Warnf("session %08x closed", s.conn.GetConv())
	}
	if !ended {
		reason = fmt.Errorf("the session is lost: %w", reason)
	}
	s.close()
	// Not after setTransport: the Close of a transport of the program can take long.
	l.states.add(&l.source, StateDisconnected, reason)
	l.tries = 0
	if after == serverAnswers || after == answersAgain {
		l.tries = 1 // the new connection to the resolver works
	} else {
		l.setTransport(transport{})
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.session == s {
		l.noSession()
	}
	// If every session breaks at once, do not reconnect without a pause.
	reason = &ConnectError{Err: reason, reason: "the last session was too short to try again at once"}
	l.failed, l.failedAt, l.delay = reason, s.began, l.settings.ReconnectMinDelay
	if (after == noAnswer || after == serverAnswers) && !ended {
		l.delay = min(l.delay, resetInterval) // since the beginning, so it is over in most cases
		if l.attempt == nil {                 // Dial would only connect when it is called
			l.attempt = newAttempt()
		}
	}
	if a := l.attempt; a != nil && !l.aborts.pending && time.Now().Before(l.nextAttempt(true)) {
		l.attempt = nil
		a.err = reason
		close(a.done)
	}
}
