package xfer

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"
)

// A data stream is a run of frames: type, file index, offset, length, payload.
const (
	frameData = 1
	frameEnd  = 2
	frameZstd = 3 // like frameData; length is that of the compressed payload
	frameLen  = 1 + 4 + 8 + 4

	diskReaders = 8 // each also compresses what it read
)

func putFrame(h []byte, kind byte, file int, off int64, n int) {
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], uint32(file))
	binary.BigEndian.PutUint64(h[5:], uint64(off))
	binary.BigEndian.PutUint32(h[13:], uint32(n))
}

func parseFrame(h []byte) (kind byte, file int, off int64, n int) {
	return h[0], int(binary.BigEndian.Uint32(h[1:])),
		int64(binary.BigEndian.Uint64(h[5:])), int(binary.BigEndian.Uint32(h[13:]))
}

type bitmap []byte

func newBitmap(n int) bitmap    { return make(bitmap, (n+7)/8) }
func (b bitmap) has(i int) bool { return i/8 < len(b) && b[i/8]&(1<<(i%8)) != 0 }
func (b bitmap) set(i int)      { b[i/8] |= 1 << (i % 8) }

type outFile struct {
	Source
	open sync.Once
	f    *os.File
	err  error
	left atomic.Int64 // chunks still to read

	misses, tries atomic.Int32 // see pack
}

type task struct {
	file *outFile
	idx  int
	off  int64
	n    int
}

type block struct {
	task
	buf  []byte // pooled storage
	data []byte // what goes on the wire
	kind byte
}

type sender struct {
	src    []Source
	need   *need
	chunk  int
	verify bool
	pack   bool
	prog   *Progress
}

// run pushes every missing chunk through the streams, then waits for the
// receiver to confirm on the control stream.
func (s *sender) run(ctx context.Context, ctl *control, streams []*stream) error {
	skip := map[int]bool{}
	for _, i := range s.need.Skip {
		skip[i] = true
	}
	files := make([]*outFile, len(s.src))
	for i, src := range s.src {
		if src.Meta.Dir || src.Meta.Size == 0 {
			continue
		}
		f := &outFile{Source: src}
		have := bitmap(s.need.Have[i])
		for c := range chunks(src.Meta.Size, s.chunk) {
			if !skip[i] && !have.has(c) {
				f.left.Add(1)
			} else {
				s.prog.skip(chunkLen(src.Meta.Size, s.chunk, c))
			}
		}
		files[i] = f
	}

	pool := sync.Pool{New: func() any { return make([]byte, s.chunk) }}
	tasks := make(chan task)
	blocks := make(chan block, len(streams))
	g, gctx, stop := streamGroup(ctx, streams)
	defer stop()

	g.Go(func() error {
		defer close(tasks)
		for i, f := range files {
			if f == nil || skip[i] {
				continue
			}
			have := bitmap(s.need.Have[i])
			for c := range chunks(f.Meta.Size, s.chunk) {
				if have.has(c) {
					continue
				}
				t := task{f, i, int64(c) * int64(s.chunk), int(chunkLen(f.Meta.Size, s.chunk, c))}
				select {
				case tasks <- t:
				case <-gctx.Done():
					return context.Cause(gctx)
				}
			}
		}
		return nil
	})

	var readers sync.WaitGroup
	readers.Add(diskReaders)
	for range diskReaders {
		g.Go(func() error {
			defer readers.Done()
			for t := range tasks {
				buf := pool.Get().([]byte)
				if err := t.file.read(buf[:t.n], t.off); err != nil {
					return err
				}
				b := block{t, buf, buf[:t.n], frameData}
				if s.pack {
					small := pool.Get().([]byte)
					if out := t.file.pack(b.data, small); out != nil {
						b.buf, b.data, b.kind = small, out, frameZstd
						small = buf
					}
					pool.Put(small)
				}
				select {
				case blocks <- b:
				case <-gctx.Done():
					return context.Cause(gctx)
				}
			}
			return nil
		})
	}
	g.Go(func() error { readers.Wait(); close(blocks); return nil })

	var sending atomic.Int32
	sending.Store(int32(len(streams)))
	for _, st := range streams {
		g.Go(func() error {
			var h [frameLen]byte
			for b := range blocks {
				putFrame(h[:], b.kind, b.idx, b.off, len(b.data))
				if _, err := st.Write(h[:]); err != nil {
					return err
				}
				if err := s.payload(st, b.data, int64(b.n)); err != nil {
					return err
				}
				pool.Put(b.buf)
				if len(blocks) == 0 {
					if err := st.flush(); err != nil {
						return err
					}
				}
			}
			if gctx.Err() != nil {
				return context.Cause(gctx)
			}
			putFrame(h[:], frameEnd, 0, 0, 0)
			if _, err := st.Write(h[:]); err != nil {
				return err
			}
			if sending.Add(-1) == 0 && s.verify {
				s.prog.verifying()
			}
			return st.flush()
		})
	}

	var sums map[int]string
	if s.verify {
		g.Go(func() error {
			d, err := digests(gctx, len(s.src), func(i int) string {
				if s.src[i].Meta.Dir || s.src[i].Meta.Size == 0 {
					return ""
				}
				return s.src[i].Path
			})
			if err != nil {
				return err
			}
			sums = d
			return ctl.send(&message{Digest: d})
		})
	}

	// The confirmation arrives after the last byte; a failure can arrive any
	// time and explains the broken streams better than the streams do.
	verdict := make(chan error, 1)
	go func() {
		m, err := ctl.recv(ctx)
		if err == nil && m.Result == nil {
			err = fatal("unexpected message instead of a result")
		}
		if err != nil {
			abortAll(streams)
		}
		verdict <- err
	}()
	err := g.Wait()
	for _, f := range files {
		if f != nil && f.f != nil {
			f.f.Close()
		}
	}
	if err != nil {
		return preferPeer(err, verdict)
	}
	if err := <-verdict; err != nil {
		return err
	}
	if s.verify {
		s.prog.verified(sums) // the receiver compared them before it agreed
	}
	return nil
}

// streamGroup is an errgroup whose failure or cancellation also closes the
// streams, which is the only way to wake a goroutine blocked on one.
func streamGroup(ctx context.Context, streams []*stream) (*errgroup.Group, context.Context, func() bool) {
	g, gctx := errgroup.WithContext(ctx)
	stop := context.AfterFunc(gctx, func() {
		// A successful Wait cancels gctx too, with no cause of its own.
		if ctx.Err() != nil || context.Cause(gctx) != context.Canceled {
			abortAll(streams)
		}
	})
	return g, gctx, stop
}

// payload sends p, which stands for size bytes of the file.
func (s *sender) payload(st *stream, p []byte, size int64) error {
	count := s.prog.block(size, len(p))
	for len(p) > 0 {
		k := min(len(p), sockBuf)
		if _, err := st.Write(p[:k]); err != nil {
			return err
		}
		count(k)
		p = p[k:]
	}
	return nil
}

func (f *outFile) read(buf []byte, off int64) error {
	f.open.Do(func() { f.f, f.err = os.Open(f.Path) })
	if f.err != nil {
		return FatalError{f.err}
	}
	if _, err := f.f.ReadAt(buf, off); err != nil && err != io.EOF {
		return FatalError{err}
	} else if err == io.EOF && off+int64(len(buf)) != f.Meta.Size {
		return fatal("%s changed while it was being sent", f.Path)
	}
	if f.left.Add(-1) == 0 {
		// Checked before the last chunk leaves, so the receiver can never
		// complete a file that mixes two versions.
		fi, err := f.f.Stat()
		if err != nil {
			return FatalError{err}
		}
		if fi.Size() != f.Meta.Size || fi.ModTime().UnixMilli() != f.Meta.MTime {
			return fatal("%s changed while it was being sent", f.Path)
		}
		return f.f.Close()
	}
	return nil
}

func chunkLen(size int64, chunk, i int) int64 {
	return min(int64(chunk), size-int64(i)*int64(chunk))
}

func digests(ctx context.Context, n int, pathOf func(int) string) (map[int]string, error) {
	out := map[int]string{}
	var mu sync.Mutex
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i := range n {
		p := pathOf(i)
		if p == "" {
			continue
		}
		g.Go(func() error {
			d, err := fileDigest(p, func() error { return context.Cause(ctx) })
			if err != nil {
				return err
			}
			mu.Lock()
			out[i] = d
			mu.Unlock()
			return nil
		})
	}
	return out, g.Wait()
}
