package xfer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/2minchul/ptcp/internal/auth"
	"github.com/2minchul/ptcp/internal/relay"
)

const (
	MaxStreams  = 32
	maxBenchSec = 30
	directGrace = 400 * time.Millisecond
	maxTries    = 10
)

// Node is one of the two machines, as an agent or as a one-shot command.
type Node struct {
	Name  string
	Peer  string
	Paths []string // relay addresses, best first; "@name:port" is looked up
	Only  string   // when set, outgoing transfers use just this path
	Dir   string   // where relative paths from the peer resolve

	relayKey []byte
	tls      *tls.Config

	dialFrom func(ctx context.Context, local net.Addr, addr string) (net.Conn, error)

	mu       sync.Mutex
	sessions map[string]chan *stream
}

func NewNode(name, peer, dir string, paths []string, key []byte) (*Node, error) {
	cfg, err := auth.TLSConfig(key)
	if err != nil {
		return nil, err
	}
	return &Node{Name: name, Peer: peer, Dir: dir, Paths: paths, relayKey: auth.RelayKey(key),
		tls: cfg, dialFrom: relay.DialFrom, sessions: map[string]chan *stream{}}, nil
}

// Route says how file data may travel. The relay is always used to meet.
type Route int

const (
	RouteAuto   Route = iota // direct if possible, else through the relay
	RouteDirect              // direct or not at all
	RouteRelay
)

type Options struct {
	Streams int
	Chunk   int
	Verify  bool
	Route   Route
	Zstd    bool // compress blocks that get smaller
}

// client resolves a path to a relay client.
func (n *Node) client(ctx context.Context, path string) (*relay.Client, error) {
	name, isName := strings.CutPrefix(path, "@")
	if !isName {
		return &relay.Client{Addr: path, Key: n.relayKey}, nil
	}
	name, port, err := net.SplitHostPort(name)
	if err != nil {
		return nil, fmt.Errorf("path %q: %w", path, err)
	}
	err = errors.New("no fixed relay address to look it up on")
	for _, p := range n.Paths {
		if strings.HasPrefix(p, "@") {
			continue
		}
		var ip string
		c := relay.Client{Addr: p, Key: n.relayKey}
		if ip, err = c.Lookup(ctx, name); err == nil {
			return &relay.Client{Addr: net.JoinHostPort(ip, port), Key: n.relayKey}, nil
		}
	}
	return nil, err
}

// ---- incoming side ----

// Agent keeps this machine reachable until ctx ends. When ln is set, it also
// runs an embedded relay there, which is the direct path for the peer.
func (n *Node) Agent(ctx context.Context, ln net.Listener) error {
	g, ctx := errgroup.WithContext(ctx)
	if ln != nil {
		srv := &relay.Server{Key: n.relayKey, LocalName: n.Name, LocalHandler: func(c net.Conn) { n.Handle(ctx, c, nil) }}
		context.AfterFunc(ctx, func() { ln.Close() })
		g.Go(func() error { return srv.Serve(ln) })
	}
	for _, path := range n.Paths {
		if host, _, err := net.SplitHostPort(path); ln != nil && err == nil && net.ParseIP(host).IsLoopback() {
			continue // our own embedded relay already serves this machine
		}
		g.Go(func() error { return n.register(ctx, path) })
	}
	return g.Wait()
}

func (n *Node) register(ctx context.Context, path string) error {
	wait, last := time.Second, ""
	for {
		var up time.Time
		c, err := n.client(ctx, path)
		if err == nil {
			err = c.Serve(ctx, n.Name, func() {
				up = time.Now()
				log.Printf("connected via %s; %s can send and fetch files until this stops", c.Addr, n.Peer)
			}, func(conn net.Conn) { n.Handle(ctx, conn, c) })
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, relay.ErrReplaced) {
			return fmt.Errorf("%s: %w (%q); is \"ptcp connect\" running twice?", path, err, n.Name)
		}
		if !up.IsZero() {
			wait, last = time.Second, ""
		}
		if err.Error() != last {
			last = err.Error()
			log.Printf("%s: %v; retrying", path, err)
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
		wait = min(wait*2, time.Minute)
	}
}

// Handle serves one incoming connection from the peer. via is the relay it
// came through, or nil if it came straight to this machine.
func (n *Node) Handle(ctx context.Context, c net.Conn, via *relay.Client) {
	s, err := secure(ctx, c, n.tls, false)
	if err != nil {
		log.Printf("incoming: %v", err)
		return
	}
	m, err := readMsg(s)
	if err != nil || m.Hello == nil {
		s.abort()
		return
	}
	if id := m.Hello.Session; id != "" {
		n.mu.Lock()
		defer n.mu.Unlock()
		select {
		case n.sessions[id] <- s: // a nil channel, for an unknown id, falls through
		default:
			s.abort()
		}
		return
	}
	ctl := newControl(s)
	defer ctl.close()
	if err := n.serve(ctx, ctl, via); err != nil {
		log.Printf("transfer failed: %v", err)
		ctl.sendErr(err)
		ctl.drain()
	}
}

// session registers an id under which the peer's data streams arrive.
func (n *Node) session(streams int) (id string, collect func(context.Context) ([]*stream, error), release func()) {
	id = rand.Text()
	ch := make(chan *stream, streams)
	n.mu.Lock()
	n.sessions[id] = ch
	n.mu.Unlock()
	release = func() {
		n.mu.Lock()
		delete(n.sessions, id)
		n.mu.Unlock()
		for {
			select {
			case s := <-ch:
				s.abort()
			default:
				return
			}
		}
	}
	collect = func(ctx context.Context) ([]*stream, error) {
		t := time.After(30 * time.Second)
		var out []*stream
		for len(out) < streams {
			select {
			case s := <-ch:
				out = append(out, s)
				continue
			case <-t:
				abortAll(out)
				return nil, errors.New("data streams did not arrive")
			case <-ctx.Done():
				abortAll(out)
				return nil, context.Cause(ctx)
			}
		}
		return out, nil
	}
	return
}

func abortAll(ss []*stream) {
	for _, s := range ss {
		if s != nil {
			s.abort()
		}
	}
}

func (n *Node) serve(ctx context.Context, ctl *control, via *relay.Client) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	m, err := ctl.recv(ctx)
	if err != nil {
		return err
	}
	var direct map[int]*stream
	if p := m.Punch; p != nil {
		if len(p.Addrs) > MaxStreams {
			return fatal("stream count %d is out of range", len(p.Addrs))
		}
		if via == nil {
			err = ctl.send(&message{Punch: &offer{Here: true}})
		} else {
			h := observe(ctx, via, len(p.Addrs))
			if err = ctl.send(&message{Punch: &h.offer}); err == nil {
				// Slightly longer than the peer, whose count decides.
				direct = n.punch(ctx, h, p.Addrs, false, punchTime+500*time.Millisecond)
			}
			h.close()
			defer func() {
				for _, s := range direct {
					s.abort()
				}
			}()
		}
		if err != nil {
			return err
		}
		if m, err = ctl.recv(ctx); err != nil {
			return err
		}
	}
	q := m.Req
	if q == nil {
		return fatal("expected a request")
	}
	if q.Op == "ping" {
		ctl.send(&message{Resp: &response{Name: n.Name}})
		ctl.drain()
		return nil
	}
	if q.Streams < 1 || q.Streams > MaxStreams {
		return fatal("stream count %d is out of range", q.Streams)
	}
	id, collect, release := n.session(q.Streams)
	defer release()
	if len(q.Direct) > 0 {
		var ss []*stream
		for _, i := range q.Direct {
			if direct[i] == nil {
				return errors.New("a direct connection was lost")
			}
			ss = append(ss, direct[i])
			delete(direct, i) // the transfer closes it now
		}
		defer abortAll(ss)
		collect = func(context.Context) ([]*stream, error) { return ss, nil }
	}

	switch q.Op {
	case "put":
		dir, err := expand(q.Dest, n.Dir)
		if err != nil {
			return FatalError{err}
		}
		r, err := prepare(ctx, cancel, dir, q.Files, q.Chunk, q.Verify, nil)
		if err != nil {
			return err
		}
		defer r.lock()
		log.Printf("receiving %d items into %s", len(q.Files), dir)
		if err := ctl.send(&message{Resp: &response{Session: id, Need: &r.need}}); err != nil {
			return err
		}
		streams, err := collect(ctx)
		if err != nil {
			return err
		}
		defer abortAll(streams)
		if err := r.runOrPeer(ctx, ctl, streams); err != nil {
			return err
		}
		log.Printf("received %d items into %s", len(q.Files), dir)
		ctl.send(&message{Result: &result{}})
		ctl.drain()
		return nil

	case "get":
		if q.Chunk < 64<<10 || q.Chunk > 64<<20 {
			return fatal("chunk size %d is out of range", q.Chunk)
		}
		src, skipped, err := Scan(q.Paths, n.Dir)
		if err != nil {
			return FatalError{err}
		}
		if skipped > 0 {
			log.Printf("skipped %d links or special files", skipped)
		}
		log.Printf("sending %d items", len(src))
		if err := ctl.send(&message{Resp: &response{Session: id, Files: metas(src)}}); err != nil {
			return err
		}
		m, err := ctl.recv(ctx)
		if err != nil {
			return err
		}
		if m.Need == nil {
			return fatal("expected the list of missing chunks")
		}
		streams, err := collect(ctx)
		if err != nil {
			return err
		}
		defer abortAll(streams)
		s := &sender{src: src, need: m.Need, chunk: q.Chunk, verify: q.Verify, pack: q.Zstd}
		return s.run(ctx, ctl, streams)

	case "bench":
		if err := ctl.send(&message{Resp: &response{Session: id}}); err != nil {
			return err
		}
		streams, err := collect(ctx)
		if err != nil {
			return err
		}
		defer abortAll(streams)
		if q.Down {
			if err := benchSend(streams, q.Seconds, nil); err != nil {
				return err
			}
			ctl.drainFor(ctx)
			return nil
		}
		b, secs, err := benchRecv(streams, nil)
		if err != nil {
			return err
		}
		ctl.send(&message{Result: &result{Bytes: b, Secs: secs}})
		ctl.drain()
		return nil
	}
	return fatal("unknown request %q", q.Op)
}

// drainFor waits for the peer to hang up.
func (c *control) drainFor(ctx context.Context) {
	for {
		if _, err := c.recv(ctx); err != nil {
			return
		}
	}
}

func metas(src []Source) []FileMeta {
	out := make([]FileMeta, len(src))
	for i := range src {
		out[i] = src[i].Meta
	}
	return out
}

// preferPeer picks the peer's explanation over the broken pipe it caused.
func preferPeer(err error, verdict <-chan error) error {
	if isFatal(err) {
		return err
	}
	select {
	case v := <-verdict:
		if isFatal(v) {
			return v
		}
	case <-time.After(2 * time.Second):
	}
	return err
}

func (r *receiver) runOrPeer(ctx context.Context, ctl *control, streams []*stream) error {
	err := r.run(ctx, ctl, streams)
	if err == nil || isFatal(err) {
		return err
	}
	verdict := make(chan error, 1)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	go func() {
		for {
			if _, err := ctl.recv(ctx); err != nil {
				verdict <- err
				return
			}
		}
	}()
	return preferPeer(err, verdict)
}

// ---- outgoing side ----

type link struct {
	n    *Node
	c    *relay.Client
	path string
}

func (l *link) open(ctx context.Context, session string) (*stream, error) {
	raw, err := l.c.Dial(ctx, l.n.Peer)
	if err != nil {
		return nil, err
	}
	s, err := secure(ctx, raw, l.n.tls, true)
	if err != nil {
		return nil, err
	}
	if err := writeMsg(s, &message{Hello: &hello{Session: session}}); err != nil {
		s.abort()
		return nil, err
	}
	return s, nil
}

// lane is how the data of one transfer travels.
type lane struct {
	l      *link
	direct []*stream // punched streams, or none
	index  []int     // their indexes
	k      int       // number of streams
	name   string
}

func (a *lane) open(ctx context.Context, session string) ([]*stream, error) {
	if len(a.direct) > 0 {
		return a.direct, nil
	}
	return a.l.openAll(ctx, session, a.k)
}

func (a *lane) close() { abortAll(a.direct) }

// choose settles the lane before the request is sent.
func (l *link) choose(ctx context.Context, ctl *control, r Route, k int) (*lane, error) {
	a := &lane{l: l, k: k, name: "relay " + l.c.Addr}
	if r == RouteRelay {
		return a, nil
	}
	h := observe(ctx, l.c, k)
	defer h.close()
	if err := ctl.send(&message{Punch: &h.offer}); err != nil {
		return nil, err
	}
	m, err := ctl.recv(ctx)
	if err != nil {
		return nil, err
	}
	if m.Punch == nil {
		return nil, fatal("unexpected reply")
	}
	if m.Punch.Here {
		a.name = "direct"
		return a, nil
	}
	got := l.n.punch(ctx, h, m.Punch.Addrs, true, punchTime)
	for i := range k {
		if got[i] != nil {
			a.index, a.direct = append(a.index, i), append(a.direct, got[i])
		}
	}
	if len(a.direct) > 0 {
		a.k, a.name = len(a.direct), "direct"
	} else if r == RouteDirect {
		return nil, errNoDirect
	}
	return a, nil
}

var errNoDirect = errors.New("no direct connection could be made; leave out --direct to go through the relay")

func (l *link) openAll(ctx context.Context, session string, k int) ([]*stream, error) {
	out := make([]*stream, k)
	g, ctx := errgroup.WithContext(ctx)
	for i := range out {
		g.Go(func() (err error) { out[i], err = l.open(ctx, session); return })
	}
	if err := g.Wait(); err != nil {
		abortAll(out)
		return nil, err
	}
	return out, nil
}

type PathStatus struct {
	Path, Addr, Peer string
	RTT              time.Duration
	Err              error
}

func (n *Node) try(ctx context.Context, path string) (*link, *control, error) {
	c, err := n.client(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	l := &link{n, c, path}
	s, err := l.open(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	return l, newControl(s), nil
}

// Status checks every path on its own.
func (n *Node) Status(ctx context.Context) []PathStatus {
	out := make([]PathStatus, len(n.Paths))
	var wg sync.WaitGroup
	for i, p := range n.Paths {
		wg.Go(func() {
			st := &out[i]
			st.Path = p
			ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			l, ctl, err := n.try(ctx, p)
			if err != nil {
				st.Err = err
				return
			}
			defer ctl.close()
			st.Addr = l.c.Addr
			t := time.Now()
			ctl.send(&message{Req: &request{Op: "ping"}})
			m, err := ctl.recv(ctx)
			st.RTT = time.Since(t)
			if err == nil && m.Resp != nil {
				st.Peer = m.Resp.Name
			}
			st.Err = err
		})
	}
	wg.Wait()
	return out
}

// connect tries all paths at once. A worse path that answers first still
// yields to a better one that answers within directGrace.
func (n *Node) connect(ctx context.Context) (*link, *control, error) {
	paths := n.Paths
	if n.Only != "" {
		paths = []string{n.Only}
	}
	if len(paths) == 0 {
		return nil, nil, fatal("no paths are configured")
	}
	type res struct {
		i   int
		l   *link
		ctl *control
		err error
	}
	tctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan res)
	for i, p := range paths {
		go func() { l, c, err := n.try(tctx, p); ch <- res{i, l, c, err} }()
	}
	settled := make([]bool, len(paths))
	errs := make([]error, len(paths))
	var best *res
	var grace <-chan time.Time
	left := len(paths)
wait:
	for left > 0 {
		select {
		case r := <-ch:
			left--
			settled[r.i] = true
			if r.err != nil {
				errs[r.i] = fmt.Errorf("%s: %w", paths[r.i], r.err)
			} else if best == nil || r.i < best.i {
				if best != nil {
					best.ctl.close()
				}
				best = &r
			} else {
				r.ctl.close()
			}
			if best != nil {
				if grace == nil {
					grace = time.After(directGrace)
				}
				better := false
				for i := range best.i {
					better = better || !settled[i]
				}
				if !better {
					break wait
				}
			}
		case <-grace:
			break wait
		}
	}
	go func() { // reap the paths that lost
		for range left {
			if r := <-ch; r.err == nil {
				r.ctl.close()
			}
		}
	}()
	if best == nil {
		return nil, nil, errors.Join(errs...)
	}
	return best.l, best.ctl, nil
}

// retry repeats attempt after network failures. Each attempt resumes, so
// only attempts that move nothing count against the limit.
func (n *Node) retry(ctx context.Context, o Options, prog *Progress, note func(string), attempt func(context.Context, *lane, *control) error) error {
	connected, wasDirect := false, false
	for tries := 0; ; tries++ {
		before := prog.Moved.Load()
		l, ctl, err := n.connect(ctx)
		if err == nil {
			connected = true
			var a *lane
			if a, err = l.choose(ctx, ctl, o.Route, o.Streams); err == nil {
				if len(a.direct) > 0 {
					wasDirect = true
				} else if o.Route == RouteAuto && a.name != "direct" {
					note("no direct connection could be made; sending through the relay")
				}
				prog.Path.Store(fmt.Sprintf("%s, %d streams", a.name, a.k))
				err = attempt(ctx, a, ctl)
				a.close()
			} else if err == errNoDirect && !wasDirect {
				err = FatalError{err}
			}
			if err != nil && ctx.Err() == nil {
				ctl.sendErr(err)
			}
			ctl.close()
		}
		if err == nil || isFatal(err) || ctx.Err() != nil || !connected {
			return err
		}
		if prog.Moved.Load() > before {
			tries = 0
		}
		if tries >= maxTries {
			return fmt.Errorf("giving up after %d attempts: %w", tries, err)
		}
		note(fmt.Sprintf("%v; reconnecting", err))
		select {
		case <-time.After(min(time.Second<<tries, 15*time.Second)):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func ask(ctx context.Context, ctl *control, q *request) (*response, error) {
	if err := ctl.send(&message{Req: q}); err != nil {
		return nil, err
	}
	m, err := ctl.recv(ctx)
	if err != nil {
		return nil, err
	}
	if m.Resp == nil {
		return nil, fatal("unexpected reply")
	}
	return m.Resp, nil
}

// Send copies src into dest on the peer.
func (n *Node) Send(ctx context.Context, src []Source, dest string, o Options, prog *Progress, note func(string)) error {
	files := metas(src)
	return n.retry(ctx, o, prog, note, func(ctx context.Context, a *lane, ctl *control) error {
		prog.begin(files)
		resp, err := ask(ctx, ctl, &request{Op: "put", Dest: dest, Files: files, Chunk: o.Chunk, Streams: a.k, Direct: a.index, Verify: o.Verify})
		if err != nil {
			return err
		}
		if resp.Need == nil {
			return fatal("unexpected reply")
		}
		streams, err := a.open(ctx, resp.Session)
		if err != nil {
			return err
		}
		defer abortAll(streams)
		s := &sender{src: src, need: resp.Need, chunk: o.Chunk, verify: o.Verify, pack: o.Zstd, prog: prog}
		return s.run(ctx, ctl, streams)
	})
}

// Recv copies paths on the peer into the local directory dir.
func (n *Node) Recv(ctx context.Context, paths []string, dir string, o Options, prog *Progress, note func(string)) error {
	return n.retry(ctx, o, prog, note, func(ctx context.Context, a *lane, ctl *control) error {
		ctx, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)
		resp, err := ask(ctx, ctl, &request{Op: "get", Paths: paths, Chunk: o.Chunk, Streams: a.k, Direct: a.index, Verify: o.Verify, Zstd: o.Zstd})
		if err != nil {
			return err
		}
		prog.begin(resp.Files)
		r, err := prepare(ctx, cancel, dir, resp.Files, o.Chunk, o.Verify, prog)
		if err != nil {
			return err
		}
		defer r.lock()
		if err := ctl.send(&message{Need: &r.need}); err != nil {
			return err
		}
		streams, err := a.open(ctx, resp.Session)
		if err != nil {
			return err
		}
		defer abortAll(streams)
		if err := r.runOrPeer(ctx, ctl, streams); err != nil {
			return err
		}
		ctl.send(&message{Result: &result{}})
		ctl.drain()
		return nil
	})
}

// Bench measures memory-to-memory throughput and returns bits per second as
// seen by the receiving side.
func (n *Node) Bench(ctx context.Context, down bool, seconds int, o Options, prog *Progress) (float64, error) {
	l, ctl, err := n.connect(ctx)
	if err != nil {
		return 0, err
	}
	defer ctl.close()
	a, err := l.choose(ctx, ctl, o.Route, o.Streams)
	if err != nil {
		return 0, err
	}
	defer a.close()
	prog.Path.Store(fmt.Sprintf("%s, %d streams", a.name, a.k))
	resp, err := ask(ctx, ctl, &request{Op: "bench", Down: down, Seconds: seconds, Streams: a.k, Direct: a.index})
	if err != nil {
		return 0, err
	}
	ss, err := a.open(ctx, resp.Session)
	if err != nil {
		return 0, err
	}
	defer abortAll(ss)
	defer context.AfterFunc(ctx, func() { abortAll(ss) })()
	var res result
	if down {
		res.Bytes, res.Secs, err = benchRecv(ss, prog)
	} else if err = benchSend(ss, seconds, prog); err == nil {
		var m *message
		if m, err = ctl.recv(ctx); err == nil && m.Result != nil {
			res = *m.Result
		}
	}
	if err != nil {
		return 0, err
	}
	if res.Secs <= 0 {
		return 0, errors.New("nothing was measured")
	}
	return float64(res.Bytes) * 8 / res.Secs, nil
}

const benchBlock = 1 << 20

func benchSend(ss []*stream, seconds int, prog *Progress) error {
	end := time.Now().Add(time.Duration(max(1, min(seconds, maxBenchSec))) * time.Second)
	buf := make([]byte, frameLen+benchBlock)
	putFrame(buf, frameData, 0, 0, benchBlock)
	var g errgroup.Group
	for _, s := range ss {
		g.Go(func() error {
			for time.Now().Before(end) {
				if _, err := s.Write(buf); err != nil {
					return err
				}
				prog.add(benchBlock)
			}
			var h [frameLen]byte
			putFrame(h[:], frameEnd, 0, 0, 0)
			if _, err := s.Write(h[:]); err != nil {
				return err
			}
			return s.flush()
		})
	}
	return g.Wait()
}

func benchRecv(ss []*stream, prog *Progress) (int64, float64, error) {
	start := time.Now()
	var got Progress
	var g errgroup.Group
	for _, s := range ss {
		g.Go(func() error {
			buf := make([]byte, benchBlock)
			for {
				var h [frameLen]byte
				if _, err := io.ReadFull(s, h[:]); err != nil {
					return err
				}
				if h[0] == frameEnd {
					return nil
				}
				if _, _, _, k := parseFrame(h[:]); k != benchBlock {
					return fatal("malformed bench frame")
				}
				if _, err := io.ReadFull(s, buf); err != nil {
					return err
				}
				got.add(benchBlock)
				prog.add(benchBlock)
			}
		})
	}
	err := g.Wait()
	return got.Moved.Load(), time.Since(start).Seconds(), err
}
