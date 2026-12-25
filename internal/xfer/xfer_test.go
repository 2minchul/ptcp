package xfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2minchul/ptcp/internal/auth"
	"github.com/2minchul/ptcp/internal/relay"
)

const testChunk = 64 << 10

func quiet(string) {}

// world is a relay, an agent "far" that receives into dir, and a client.
type world struct {
	dir  string
	near *Node
	far  *Node
	cut  *cutter
}

// cutter is a TCP proxy that can drop every connection after some bytes.
type cutter struct {
	budget atomic.Int64
	mu     sync.Mutex
	conns  []net.Conn
}

func (c *cutter) serve(ln net.Listener, to string) {
	for {
		a, err := ln.Accept()
		if err != nil {
			return
		}
		b, err := net.Dial("tcp", to)
		if err != nil {
			a.Close()
			continue
		}
		c.mu.Lock()
		c.conns = append(c.conns, a, b)
		c.mu.Unlock()
		cp := func(dst, src net.Conn) {
			buf := make([]byte, 16<<10)
			for {
				n, err := src.Read(buf)
				if c.budget.Add(-int64(n)) < 0 {
					c.budget.Store(1 << 60)
					c.mu.Lock()
					for _, x := range c.conns {
						x.Close()
					}
					c.conns = nil
					c.mu.Unlock()
					return
				}
				if _, werr := dst.Write(buf[:n]); err != nil || werr != nil {
					dst.(*net.TCPConn).CloseWrite()
					return
				}
			}
		}
		go cp(a, b)
		go cp(b, a)
	}
}

func listen(t *testing.T) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func newWorld(t *testing.T) *world {
	t.Helper()
	key := auth.NewKey()
	rl, pl := listen(t), listen(t)
	go (&relay.Server{Key: auth.RelayKey(key)}).Serve(rl)
	w := &world{dir: t.TempDir(), cut: &cutter{}}
	w.cut.budget.Store(1 << 60)
	go w.cut.serve(pl, rl.Addr().String())

	far, err := NewNode("far", "near", w.dir, []string{rl.Addr().String()}, key)
	if err != nil {
		t.Fatal(err)
	}
	w.far = far
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { far.Agent(ctx, nil); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	w.near, err = NewNode("near", "far", "", []string{pl.Addr().String()}, key)
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if w.near.Status(ctx)[0].Err == nil {
			return w
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("agent never came up")
	return nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	r := rand.NewChaCha8([32]byte{byte(n)})
	r.Read(b)
	return b
}

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeTree(t *testing.T) (root string, files map[string][]byte) {
	root = filepath.Join(t.TempDir(), "tree")
	files = map[string][]byte{
		"empty":           nil,
		"small.txt":       []byte("hello"),
		"exact.bin":       randomBytes(3 * testChunk),
		"big.bin":         randomBytes(50*testChunk + 123),
		"하위 폴더/한글 이름.txt": []byte("내용"),
	}
	for n, b := range files {
		write(t, filepath.Join(root, filepath.FromSlash(n)), b)
	}
	if err := os.MkdirAll(filepath.Join(root, "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, files
}

func checkTree(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for n, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(n)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes, want %d (err %v)", n, len(got), len(want), err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "emptydir")); err != nil || !fi.IsDir() {
		t.Errorf("emptydir is missing")
	}
	filepath.WalkDir(dir, func(p string, _ os.DirEntry, _ error) error {
		if strings.Contains(p, ".ptcp-") {
			t.Errorf("left behind: %s", p)
		}
		return nil
	})
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestSendAndRecvTree(t *testing.T) {
	for _, verify := range []bool{false, true} {
		w := newWorld(t)
		o := Options{Route: RouteRelay, Streams: 4, Chunk: testChunk, Verify: verify, Zstd: true}
		root, files := makeTree(t)
		sent, got := new(Progress), new(Progress)
		src, _, err := Scan([]string{root}, ".")
		if err != nil {
			t.Fatal(err)
		}
		if err := w.near.Send(ctxT(t), src, "in", o, sent, quiet); err != nil {
			t.Fatal(err)
		}
		checkTree(t, filepath.Join(w.dir, "in", "tree"), files)

		back := t.TempDir()
		if err := w.near.Recv(ctxT(t), []string{"in/tree"}, back, o, got, quiet); err != nil {
			t.Fatal(err)
		}
		checkTree(t, filepath.Join(back, "tree"), files)

		want := int64(0)
		if verify {
			want = int64(len(files) - 1) // all but the empty one
		}
		if a, b := sent.Verified.Load(), got.Verified.Load(); a != want || b != want {
			t.Errorf("verify=%v: %d and %d files verified, want %d", verify, a, b, want)
		}

		if !verify { // a second run has nothing to move
			p := new(Progress)
			if err := w.near.Send(ctxT(t), src, "in", o, p, quiet); err != nil {
				t.Fatal(err)
			}
			if p.Moved.Load() != 0 {
				t.Errorf("moved %d bytes again", p.Moved.Load())
			}
		}
	}
}

func TestResumeAfterCut(t *testing.T) {
	for _, down := range []bool{false, true} {
		w := newWorld(t)
		o := Options{Route: RouteRelay, Streams: 4, Chunk: testChunk}
		data := randomBytes(400 * testChunk)
		srcDir, dst := t.TempDir(), t.TempDir()
		if down {
			srcDir = w.dir
		} else {
			dst = w.dir
		}
		write(t, filepath.Join(srcDir, "f.bin"), data)
		w.cut.budget.Store(int64(len(data)) / 2)
		p, cuts := new(Progress), 0
		note := func(s string) { cuts++; t.Log(s) }
		var err error
		if down {
			err = w.near.Recv(ctxT(t), []string{"f.bin"}, dst, o, p, note)
		} else {
			var src []Source
			if src, _, err = Scan([]string{filepath.Join(srcDir, "f.bin")}, "."); err == nil {
				err = w.near.Send(ctxT(t), src, "", o, p, note)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(filepath.Join(dst, "f.bin"))
		if !bytes.Equal(got, data) {
			t.Fatal("content differs after resume")
		}
		if cuts != 1 {
			t.Errorf("%d reconnects, want 1", cuts)
		}
		if p.Skipped.Load() == 0 {
			t.Error("nothing was resumed")
		}
	}
}

func TestPeerErrorIsReported(t *testing.T) {
	w := newWorld(t)
	err := w.near.Recv(ctxT(t), []string{"nope.bin"}, t.TempDir(), Options{Route: RouteRelay, Streams: 2, Chunk: testChunk}, new(Progress), quiet)
	if !isFatal(err) || !strings.Contains(err.Error(), "nope.bin") {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyCatchesDiskCorruption(t *testing.T) {
	w := newWorld(t)
	o := Options{Route: RouteRelay, Streams: 2, Chunk: testChunk}
	data := randomBytes(20 * testChunk)
	p := filepath.Join(t.TempDir(), "f.bin")
	write(t, p, data)
	src, _, err := Scan([]string{p}, ".")
	if err != nil {
		t.Fatal(err)
	}
	// A resume record that claims a wrong partial file is complete.
	bad := bytes.Clone(data)
	bad[1000] ^= 1
	f := &inFile{meta: src[0].Meta, path: filepath.Join(w.dir, "f.bin"), have: newBitmap(20)}
	for i := range 20 {
		f.have.set(i)
	}
	write(t, f.path+partSuffix, bad)
	if f.f, err = os.OpenFile(f.path+partSuffix, os.O_RDWR, 0); err != nil {
		t.Fatal(err)
	}
	f.dirty.Store(true)
	if err := errors.Join(f.save(testChunk, true), f.close()); err != nil {
		t.Fatal(err)
	}
	o.Verify = true
	if err := w.near.Send(ctxT(t), src, "", o, new(Progress), quiet); err == nil || !strings.Contains(err.Error(), "verification") {
		t.Fatalf("got %v", err)
	}
	if err := w.near.Send(ctxT(t), src, "", o, new(Progress), quiet); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(f.path); !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
}

func TestDirectThroughEmbeddedRelay(t *testing.T) {
	key := auth.NewKey()
	ln := listen(t)
	addr := ln.Addr().String()
	ctx := ctxT(t)
	home, _ := NewNode("home", "away", t.TempDir(), []string{addr}, key)
	away, _ := NewNode("away", "home", t.TempDir(), []string{addr}, key)
	go home.Agent(ctx, ln)
	go away.Agent(ctx, nil)
	time.Sleep(300 * time.Millisecond)
	for _, n := range []*Node{home, away} {
		for _, down := range []bool{false, true} {
			if bps, err := n.Bench(ctx, down, 1, Options{Route: RouteRelay, Streams: 2}, new(Progress)); err != nil || bps <= 0 {
				t.Errorf("%s down=%v: %v %v", n.Name, down, bps, err)
			}
		}
	}
}

func TestWrongKey(t *testing.T) {
	good, bad := auth.NewKey(), auth.NewKey()
	ln := listen(t)
	go (&relay.Server{Key: auth.RelayKey(good)}).Serve(ln)
	n, _ := NewNode("x", "y", "", []string{ln.Addr().String()}, bad)
	if err := n.Status(ctxT(t))[0].Err; !errors.Is(err, relay.ErrAuth) {
		t.Errorf("relay accepted a wrong key: %v", err)
	}

	// Past the relay, the endpoints must reject each other too.
	a, b := net.Pipe()
	ca, _ := auth.TLSConfig(good)
	cb, _ := auth.TLSConfig(bad)
	go func() {
		if s, err := secure(context.Background(), b, cb, false); err == nil {
			io.Copy(io.Discard, s)
		}
	}()
	if _, err := secure(ctxT(t), a, ca, true); err == nil {
		t.Error("client accepted a server with another key")
	}
}

func TestUnsafeNames(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"../x", "a/../../x", "/etc/x", "", ".", ".."} {
		if p, err := localPath(dir, n); err == nil {
			t.Errorf("%q was accepted as %s", n, p)
		}
	}
	for in, want := range map[string]string{
		"a:b/c?.txt": "a_b/c_.txt", "CON/NUL": "_CON/_NUL", "x./y ": "x_/y_", "ok/한글.txt": "ok/한글.txt",
		`..\x`: ".._x",
	} {
		if got := windowsName(in); got != want {
			t.Errorf("windowsName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCompression(t *testing.T) {
	w := newWorld(t)
	text := bytes.Repeat([]byte("the same line again and again\n"), 100000)
	noise := randomBytes(40 * testChunk)
	mixed := append(bytes.Clone(noise), text...)
	dir := filepath.Join(t.TempDir(), "d")
	files := map[string][]byte{"text": text, "noise": noise, "mixed": mixed}
	for n, b := range files {
		write(t, filepath.Join(dir, n), b)
	}
	if err := os.Mkdir(filepath.Join(dir, "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}
	total := int64(len(text) + len(noise) + len(mixed))
	src, _, err := Scan([]string{dir}, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		o := Options{Route: RouteRelay, Streams: 3, Chunk: testChunk, Zstd: on}
		dest := map[bool]string{true: "z", false: "raw"}[on]
		up, down, back := new(Progress), new(Progress), t.TempDir()
		if err := w.near.Send(ctxT(t), src, dest, o, up, quiet); err != nil {
			t.Fatal(err)
		}
		checkTree(t, filepath.Join(w.dir, dest, "d"), files)
		if err := w.near.Recv(ctxT(t), []string{dest + "/d"}, back, o, down, quiet); err != nil {
			t.Fatal(err)
		}
		checkTree(t, filepath.Join(back, "d"), files)
		for _, p := range []*Progress{up, down} {
			if p.Moved.Load() != total {
				t.Errorf("zstd=%v: counted %d bytes, want %d", on, p.Moved.Load(), total)
			}
			if small := p.Wire.Load() < total*9/10; small != on {
				t.Errorf("zstd=%v: %d of %d bytes on the wire", on, p.Wire.Load(), total)
			}
		}
	}
}

func TestUnpackRejectsWrongSize(t *testing.T) {
	z := packer().EncodeAll(make([]byte, 5000), nil)
	for _, n := range []int{4999, 5001} {
		if unpack(z, make([]byte, n)) == nil {
			t.Errorf("5000 bytes were accepted as %d", n)
		}
	}
	if err := unpack(z, make([]byte, 5000)); err != nil {
		t.Error(err)
	}
}

func TestStateFromAnotherBootIsDiscarded(t *testing.T) {
	id := bootID()
	if id == "" || !sameBoot(id, bootID()) {
		t.Fatalf("unstable boot id %q", id)
	}
	f := &inFile{meta: FileMeta{Size: 2 * testChunk, MTime: 5}, path: filepath.Join(t.TempDir(), "f"), have: newBitmap(2)}
	write(t, f.path+partSuffix, make([]byte, 2*testChunk))
	for boot, want := range map[string]bool{"": true, id: true, "1": false} {
		b, _ := json.Marshal(state{f.meta.Size, 5, testChunk, []byte{1}, boot})
		write(t, f.path+stateSuffix, b)
		if got := f.loadState(testChunk) != nil; got != want {
			t.Errorf("boot %q: usable = %v, want %v", boot, got, want)
		}
	}
}

// router stands in for two NATs that allow simultaneous dials: it joins a dial
// from A to B with one from B to A, and refuses a dial nobody answers.
type router struct {
	mu   sync.Mutex
	wait map[string]chan net.Conn
	open int // how many pairs it lets through
}

func (r *router) dial(ctx context.Context, local net.Addr, addr string) (net.Conn, error) {
	r.mu.Lock()
	if ch := r.wait[addr+">"+local.String()]; ch != nil {
		delete(r.wait, addr+">"+local.String())
		r.mu.Unlock()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		b, err := ln.Accept()
		ch <- a
		return b, err
	}
	if r.open == 0 {
		r.mu.Unlock()
		return nil, errors.New("refused")
	}
	r.open--
	ch := make(chan net.Conn, 1)
	r.wait[local.String()+">"+addr] = ch
	r.mu.Unlock()
	select {
	case c := <-ch:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestDirectRoute(t *testing.T) {
	data := randomBytes(60 * testChunk)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "f.bin"), data)
	src, _, err := Scan([]string{filepath.Join(dir, "f.bin")}, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		open  int
		route Route
		via   string // prefix, or empty for an error
	}{{4, RouteAuto, "direct"}, {4, RouteDirect, "direct"}, {2, RouteDirect, "direct"}, {0, RouteAuto, "relay"}, {0, RouteDirect, ""}, {4, RouteRelay, "relay"}} {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			r := &router{wait: map[string]chan net.Conn{}, open: c.open}
			w.near.Paths = w.far.Paths // past the proxy, which would hide the port
			w.near.dialFrom, w.far.dialFrom = r.dial, r.dial
			o, p := Options{Streams: 4, Chunk: testChunk, Route: c.route, Verify: true}, new(Progress)
			err := w.near.Send(ctxT(t), src, "", o, p, quiet)
			if c.via == "" {
				if !isFatal(err) || !strings.Contains(err.Error(), "--direct") {
					t.Fatalf("%+v: got %v", c, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%+v: %v", c, err)
			}
			if via := p.Path.Load().(string); !strings.HasPrefix(via, c.via) {
				t.Errorf("%+v: went via %s", c, via)
			}
			if got, _ := os.ReadFile(filepath.Join(w.dir, "f.bin")); !bytes.Equal(got, data) {
				t.Errorf("%+v: content differs", c)
			}
			r.mu.Lock()
			r.open = c.open
			r.mu.Unlock()
			back := t.TempDir()
			if err := w.near.Recv(ctxT(t), []string{"f.bin"}, back, o, p, quiet); err != nil {
				t.Fatalf("%+v: recv: %v", c, err)
			}
			if got, _ := os.ReadFile(filepath.Join(back, "f.bin")); !bytes.Equal(got, data) {
				t.Errorf("%+v: received content differs", c)
			}
		})
	}
}

func TestObserveReportsReusablePort(t *testing.T) {
	key := auth.NewKey()
	ln, other := listen(t), listen(t)
	go (&relay.Server{Key: auth.RelayKey(key)}).Serve(ln)
	c := &relay.Client{Addr: ln.Addr().String(), Key: auth.RelayKey(key)}
	h := observe(ctxT(t), c, 3)
	defer h.close()
	for i, p := range h.probes {
		if p == nil || p.LocalAddr().String() != h.offer.Addrs[i] {
			t.Fatalf("probe %d: %v, relay saw %q", i, p, h.offer.Addrs[i])
		}
		x, err := relay.DialFrom(ctxT(t), p.LocalAddr(), other.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if x.LocalAddr().String() != h.offer.Addrs[i] {
			t.Errorf("reused port is %s, want %s", x.LocalAddr(), h.offer.Addrs[i])
		}
		x.Close()
	}
}
