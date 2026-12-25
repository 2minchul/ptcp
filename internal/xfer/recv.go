package xfer

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	partSuffix  = ".ptcp-part"
	stateSuffix = ".ptcp-state"

	diskWriters     = 8
	checkpointEvery = 3 * time.Second
)

type inFile struct {
	meta FileMeta
	path string

	mu   sync.Mutex // guards the fields below
	f    *os.File
	have bitmap
	left int

	ckpt  sync.Mutex // held while the state file is being written or removed
	dirty atomic.Bool
}

// state is the resume record stored next to a partial file. Syncing data
// while it streams in would cap the transfer at the disk's sustained speed,
// so periodic records are not synced: they hold as long as the system that
// wrote them is still up, and Boot says which one that was. Boot is empty
// when the data was synced first and the record holds for good.
type state struct {
	Size, MTime int64
	Chunk       int
	Have        []byte
	Boot        string `json:",omitempty"`
}

type receiver struct {
	files  []*inFile // nil: nothing to receive (directory, empty or skipped)
	metas  []FileMeta
	paths  []string
	chunk  int
	verify bool
	prog   *Progress
	need   need
	left   atomic.Int64 // files not finished
	lock   func()       // releases the destination
}

// destLocks keeps two transfers in one process off the same files. A retry
// can arrive before the broken transfer it replaces has noticed; the newcomer
// cancels it and waits for its resume state.
var destLocks = struct {
	sync.Mutex
	m map[string]*destLock
}{m: map[string]*destLock{}}

type destLock struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

func lockDest(ctx context.Context, paths []string, cancel context.CancelCauseFunc) (func(), error) {
	me := &destLock{cancel, make(chan struct{})}
	deadline := time.After(20 * time.Second)
	for {
		destLocks.Lock()
		var other *destLock
		for _, p := range paths {
			if other = destLocks.m[p]; other != nil {
				break
			}
		}
		if other == nil {
			for _, p := range paths {
				destLocks.m[p] = me
			}
			destLocks.Unlock()
			return sync.OnceFunc(func() {
				destLocks.Lock()
				for _, p := range paths {
					delete(destLocks.m, p)
				}
				destLocks.Unlock()
				close(me.done)
			}), nil
		}
		destLocks.Unlock()
		other.cancel(fatal("replaced by a newer transfer of the same files"))
		select {
		case <-other.done:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-deadline:
			return nil, fatal("another transfer is writing the same files")
		}
	}
}

// prepare checks the file list against dir, creates directories and empty
// files, and works out which chunks are already here.
func prepare(ctx context.Context, cancel context.CancelCauseFunc, dir string, metas []FileMeta, chunk int, verify bool, prog *Progress) (_ *receiver, err error) {
	if chunk < 64<<10 || chunk > 64<<20 {
		return nil, fatal("chunk size %d is out of range", chunk)
	}
	r := &receiver{files: make([]*inFile, len(metas)), metas: metas, paths: make([]string, len(metas)),
		chunk: chunk, verify: verify, prog: prog, need: need{Have: map[int][]byte{}}}
	seen := map[string]bool{}
	var keys []string
	for i, m := range metas {
		if m.Size < 0 {
			return nil, fatal("negative size for %q", m.Name)
		}
		p, err := localPath(dir, m.Name)
		if err != nil {
			return nil, err
		}
		r.paths[i] = p
		key := p
		if runtime.GOOS != "linux" {
			key = strings.ToLower(p)
		}
		if seen[key] {
			return nil, fatal("two files would both be saved as %s", p)
		}
		seen[key] = true
		if !m.Dir {
			keys = append(keys, key)
		}
	}
	if r.lock, err = lockDest(ctx, keys, cancel); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			r.lock()
		}
	}()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, FatalError{err}
	}
	made := map[string]bool{}
	for i, m := range metas {
		p := r.paths[i]
		d := filepath.Dir(p)
		if m.Dir {
			d = p
		}
		if !made[d] {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return nil, FatalError{err}
			}
			made[d] = true
		}
		if m.Dir {
			continue
		}
		if fi, err := os.Stat(p); err == nil {
			if fi.IsDir() {
				return nil, fatal("%s is a folder here but a file on the other machine", p)
			}
			if !verify && fi.Size() == m.Size && fi.ModTime().UnixMilli() == m.MTime {
				r.need.Skip = append(r.need.Skip, i)
				prog.skip(m.Size)
				continue
			}
		}
		if m.Size == 0 {
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				return nil, FatalError{err}
			}
			if err := applyMeta(p, m); err != nil {
				return nil, FatalError{err}
			}
			continue
		}
		n := chunks(m.Size, chunk)
		f := &inFile{meta: m, path: p, have: newBitmap(n), left: n}
		if have := f.loadState(chunk); have != nil {
			f.have = have
			for c := range n {
				if have.has(c) {
					f.left--
					prog.skip(chunkLen(m.Size, chunk, c))
				}
			}
			r.need.Have[i] = append([]byte(nil), have...)
		} else {
			// It describes other data than what is about to be written.
			os.Remove(p + stateSuffix)
		}
		r.files[i] = f
		if f.left > 0 {
			r.left.Add(1)
		} else if !verify {
			if err := f.finish(); err != nil {
				return nil, FatalError{err}
			}
		}
	}
	return r, nil
}

func (f *inFile) loadState(chunk int) bitmap {
	b, err := os.ReadFile(f.path + stateSuffix)
	if err != nil {
		return nil
	}
	var st state
	if json.Unmarshal(b, &st) != nil || st.Size != f.meta.Size || st.MTime != f.meta.MTime ||
		st.Chunk != chunk || len(st.Have) != len(f.have) || st.Boot != "" && !sameBoot(st.Boot, bootID()) {
		return nil
	}
	if fi, err := os.Stat(f.path + partSuffix); err != nil || fi.Size() != f.meta.Size {
		return nil
	}
	return st.Have
}

// run receives until every file is complete. The caller reports the outcome
// to the peer.
func (r *receiver) run(ctx context.Context, ctl *control, streams []*stream) (err error) {
	defer r.lock()
	pool := sync.Pool{New: func() any { return make([]byte, r.chunk) }}
	blocks := make(chan inBlock, diskWriters)
	g, gctx, stop := streamGroup(ctx, streams)
	defer stop()

	var readers sync.WaitGroup
	readers.Add(len(streams))
	for _, st := range streams {
		g.Go(func() error {
			defer readers.Done()
			for {
				var h [frameLen]byte
				if _, err := io.ReadFull(st, h[:]); err != nil {
					return err
				}
				kind, i, off, n := parseFrame(h[:])
				if kind == frameEnd {
					return nil
				}
				if kind != frameData && kind != frameZstd || i >= len(r.files) || r.files[i] == nil ||
					off < 0 || off >= r.metas[i].Size || off%int64(r.chunk) != 0 {
					return fatal("malformed data frame")
				}
				size := int(chunkLen(r.metas[i].Size, r.chunk, int(off/int64(r.chunk))))
				if kind == frameData && n != size || n < 1 || n > size {
					return fatal("malformed data frame")
				}
				count := r.prog.block(int64(size), n)
				buf := pool.Get().([]byte)
				for p := buf[:n]; len(p) > 0; {
					m, err := st.Read(p)
					count(m)
					if p = p[m:]; err != nil && len(p) > 0 {
						return err
					}
				}
				select {
				case blocks <- inBlock{r.files[i], off, buf, n, size, kind == frameZstd}:
				case <-gctx.Done():
					return context.Cause(gctx)
				}
			}
		})
	}
	g.Go(func() error { readers.Wait(); close(blocks); return nil })
	for range diskWriters {
		g.Go(func() error {
			for b := range blocks {
				if b.packed {
					buf := pool.Get().([]byte)
					if err := unpack(b.buf[:b.n], buf[:b.size]); err != nil {
						return FatalError{err}
					}
					pool.Put(b.buf)
					b.buf, b.n = buf, b.size
				}
				if err := r.store(b); err != nil {
					return FatalError{err}
				}
				pool.Put(b.buf)
			}
			return nil
		})
	}

	stopCkpt, ckptDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ckptDone)
		t := time.NewTicker(checkpointEvery)
		defer t.Stop()
		for {
			select {
			case <-stopCkpt:
				return
			case <-t.C:
				r.checkpoint()
			}
		}
	}()
	err = g.Wait()
	close(stopCkpt)
	<-ckptDone
	defer r.closeAll()
	if err != nil {
		return err
	}
	if n := r.left.Load(); n > 0 {
		return fatal("the sender stopped with %d files incomplete", n)
	}
	if r.verify {
		if err := r.check(ctx, ctl); err != nil {
			return err
		}
	}
	// Directory times last: writing files into them changes them.
	for i := len(r.metas) - 1; i >= 0; i-- {
		if r.metas[i].Dir {
			applyMeta(r.paths[i], r.metas[i])
		}
	}
	return nil
}

type inBlock struct {
	file *inFile
	off  int64
	buf  []byte
	n    int // bytes in buf

	size   int // bytes in the file
	packed bool
}

func (r *receiver) store(b inBlock) error {
	f := b.file
	f.mu.Lock()
	if f.f == nil {
		h, err := os.OpenFile(f.path+partSuffix, os.O_RDWR|os.O_CREATE, 0o644)
		if err == nil {
			err = h.Truncate(f.meta.Size)
		}
		if err != nil {
			f.mu.Unlock()
			return err
		}
		f.f = h
	}
	h := f.f
	f.mu.Unlock()
	if _, err := h.WriteAt(b.buf[:b.n], b.off); err != nil {
		return err
	}
	c := int(b.off / int64(r.chunk))
	f.mu.Lock()
	last := false
	if !f.have.has(c) {
		f.have.set(c)
		f.left--
		last = f.left == 0
	}
	f.mu.Unlock()
	f.dirty.Store(true)
	if !last {
		return nil
	}
	r.left.Add(-1)
	if r.verify {
		if err := f.save(r.chunk, false); err != nil {
			return err
		}
		return f.close()
	}
	return f.finish()
}

// finish closes the partial file and moves it into place.
func (f *inFile) finish() error {
	f.ckpt.Lock()
	defer f.ckpt.Unlock()
	if err := f.close(); err != nil {
		return err
	}
	part := f.path + partSuffix
	if err := applyMeta(part, f.meta); err != nil {
		return err
	}
	if err := replaceFile(part, f.path); err != nil {
		return err
	}
	if f.meta.Size > 0 {
		os.Remove(f.path + stateSuffix)
	}
	return nil
}

// replaceFile renames over dst. On Windows a virus scanner may hold a file
// that was just closed, so a refusal is retried for a moment.
func replaceFile(src, dst string) error {
	err := os.Rename(src, dst)
	for i := 0; err != nil && runtime.GOOS == "windows" && i < 6; i++ {
		time.Sleep(20 * time.Millisecond << i)
		err = os.Rename(src, dst)
	}
	return err
}

func (f *inFile) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dirty.Store(false)
	if f.f == nil {
		return nil
	}
	err := f.f.Close()
	f.f = nil
	return err
}

// save records which chunks have been written, after syncing them if asked to;
// see state.
func (f *inFile) save(chunk int, sync bool) error {
	f.ckpt.Lock()
	defer f.ckpt.Unlock()
	f.mu.Lock()
	h, have := f.f, append([]byte(nil), f.have...)
	f.mu.Unlock()
	if h == nil || !f.dirty.Swap(false) && !sync {
		return nil
	}
	st := state{f.meta.Size, f.meta.MTime, chunk, have, ""}
	if !sync {
		st.Boot = bootID()
	}
	if st.Boot == "" {
		if err := h.Sync(); err != nil {
			return err
		}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := f.path + stateSuffix + "~"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := replaceFile(tmp, f.path+stateSuffix); err != nil {
		return err
	}
	return nil
}

func (r *receiver) checkpoint() {
	for _, f := range r.files {
		if f != nil && f.dirty.Load() && f.meta.Size > int64(r.chunk) {
			f.save(r.chunk, false) // best effort: costs resume progress, not data
		}
	}
}

// closeAll leaves unfinished files ready to be resumed.

func (r *receiver) closeAll() {
	for _, f := range r.files {
		if f != nil {
			f.save(r.chunk, true)
			f.close()
		}
	}
}

// check compares SHA-256 digests read back from both disks, then moves the
// files into place.
func (r *receiver) check(ctx context.Context, ctl *control) error {
	r.prog.verifying()
	mine, err := digests(ctx, len(r.files), func(i int) string {
		if r.files[i] == nil {
			return ""
		}
		return r.paths[i] + partSuffix
	})
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		return FatalError{err}
	}
	m, err := ctl.recv(ctx)
	if err != nil {
		return err
	}
	for i, d := range mine {
		f := r.files[i]
		if m.Digest[i] != d {
			os.Remove(f.path + stateSuffix)
			os.Remove(f.path + partSuffix)
			return fatal("verification failed: %s differs from the original (SHA-256); the bad copy was removed, run the transfer again", f.path)
		}
		if err := f.finish(); err != nil {
			return FatalError{err}
		}
	}
	r.prog.verified(mine)
	return nil
}
