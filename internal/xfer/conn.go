// Package xfer moves files between two ptcp nodes over parallel TLS streams.
package xfer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sockBuf     = 256 << 10
	stallAfter  = 45 * time.Second // a stream that moves nothing this long is dead
	pingEvery   = 10 * time.Second
	maxCtlFrame = 64 << 20
)

// bufConn sits under TLS. crypto/tls issues one syscall per 16 KiB record in
// each direction; batching them is what lets one stream fill a fast link,
// above all on Windows, where the size of a send limits the data in flight.
type bufConn struct {
	net.Conn
	r   *bufio.Reader
	mu  sync.Mutex
	w   *bufio.Writer
	buf atomic.Bool // off during the handshake, whose writes nobody flushes
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufConn) Write(p []byte) (int, error) {
	if !c.buf.Load() {
		return c.Conn.Write(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.w.Write(p)
}

func (c *bufConn) flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.w.Flush()
}

// stream is one authenticated, encrypted connection to the peer.
type stream struct {
	tls *tls.Conn
	raw *bufConn
}

func secure(ctx context.Context, c net.Conn, cfg *tls.Config, client bool) (*stream, error) {
	b := &bufConn{Conn: c, r: bufio.NewReaderSize(c, sockBuf), w: bufio.NewWriterSize(c, sockBuf)}
	s := &stream{raw: b}
	if client {
		s.tls = tls.Client(b, cfg)
	} else {
		s.tls = tls.Server(b, cfg)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.tls.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("secure connection: %w", err)
	}
	b.buf.Store(true)
	return s, nil
}

func (s *stream) Read(p []byte) (int, error) {
	s.raw.SetReadDeadline(time.Now().Add(stallAfter))
	return s.tls.Read(p)
}

func (s *stream) Write(p []byte) (int, error) {
	// In pieces, so the deadline measures a stall and not a slow link.
	n := 0
	for len(p) > 0 {
		k := min(len(p), sockBuf)
		s.raw.SetWriteDeadline(time.Now().Add(stallAfter))
		m, err := s.tls.Write(p[:k])
		n += m
		if err != nil {
			return n, err
		}
		p = p[k:]
	}
	return n, nil
}

func (s *stream) flush() error {
	s.raw.SetWriteDeadline(time.Now().Add(stallAfter))
	return s.raw.flush()
}

// abort closes the socket at once. It never blocks on a stuck writer.
func (s *stream) abort() { s.raw.Conn.Close() }

// message is everything that travels on a control stream, and the first thing
// on every stream. Exactly one field group is set.
type message struct {
	Hello  *hello         `json:",omitempty"`
	Req    *request       `json:",omitempty"`
	Resp   *response      `json:",omitempty"`
	Need   *need          `json:",omitempty"`
	Digest map[int]string `json:",omitempty"`
	Result *result        `json:",omitempty"`
	Punch  *offer         `json:",omitempty"` // from both sides, before the request
	Ping   bool           `json:",omitempty"`
}

type hello struct {
	Session string // empty: control stream; set: data stream of that session
}

type request struct {
	Op      string     // "put", "get", "bench", "ping"
	Dest    string     `json:",omitempty"` // put: directory on the responder
	Paths   []string   `json:",omitempty"` // get: paths on the responder
	Files   []FileMeta `json:",omitempty"` // put
	Chunk   int        `json:",omitempty"`
	Streams int        `json:",omitempty"`
	Direct  []int      `json:",omitempty"` // use these punched streams, open no others
	Verify  bool       `json:",omitempty"`
	Zstd    bool       `json:",omitempty"` // get: compress what you send
	Down    bool       `json:",omitempty"` // bench: responder sends
	Seconds int        `json:",omitempty"`
}

type response struct {
	Session string     `json:",omitempty"`
	Files   []FileMeta `json:",omitempty"` // get
	Need    *need      `json:",omitempty"` // put
	Name    string     `json:",omitempty"` // ping
}

// need tells the sender what the receiver already has. Files not mentioned
// are wanted in full.
type need struct {
	Skip []int          `json:",omitempty"`
	Have map[int][]byte `json:",omitempty"` // chunk bitmaps
}

type result struct {
	Err   string  `json:",omitempty"`
	Fatal bool    `json:",omitempty"` // retrying cannot help
	Bytes int64   `json:",omitempty"` // bench
	Secs  float64 `json:",omitempty"`
}

// FatalError marks a failure that a retry would only repeat.
type FatalError struct{ Err error }

func (e FatalError) Error() string { return e.Err.Error() }
func (e FatalError) Unwrap() error { return e.Err }

func fatal(format string, a ...any) error { return FatalError{fmt.Errorf(format, a...)} }

func isFatal(err error) bool { var f FatalError; return errors.As(err, &f) }

func (r *result) err() error {
	if r.Err == "" {
		return nil
	}
	err := errors.New("other machine: " + r.Err)
	if r.Fatal {
		return FatalError{err}
	}
	return err
}

func writeMsg(s *stream, m *message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > maxCtlFrame {
		return fatal("too many files for one transfer (file list is %d MB)", len(b)>>20)
	}
	if _, err := s.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))); err != nil {
		return err
	}
	if _, err := s.Write(b); err != nil {
		return err
	}
	return s.flush()
}

func readMsg(s *stream) (*message, error) {
	var h [4]byte
	if _, err := io.ReadFull(s, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > maxCtlFrame {
		return nil, fatal("control message of %d bytes is too large", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(s, b); err != nil {
		return nil, err
	}
	m := new(message)
	return m, json.Unmarshal(b, m)
}

// control wraps a control stream with keepalives and a reader goroutine.
type control struct {
	s    *stream
	mu   sync.Mutex
	in   chan *message
	err  error // valid once in is closed
	stop chan struct{}
	once sync.Once
}

func newControl(s *stream) *control {
	c := &control{s: s, in: make(chan *message, 4), stop: make(chan struct{})}
	go func() {
		defer close(c.in)
		for {
			m, err := readMsg(s)
			if err != nil {
				c.err = err
				return
			}
			if m.Ping {
				continue
			}
			select {
			case c.in <- m:
			case <-c.stop:
				c.err = net.ErrClosed
				return
			}
		}
	}()
	go func() {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-c.stop:
				return
			case <-t.C:
				c.send(&message{Ping: true})
			}
		}
	}()
	return c
}

func (c *control) send(m *message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeMsg(c.s, m)
}

// recv returns the next message, turning a reported failure into an error.
func (c *control) recv(ctx context.Context) (*message, error) {
	select {
	case m, ok := <-c.in:
		if !ok {
			return nil, fmt.Errorf("control stream lost: %w", c.err)
		}
		if m.Result != nil && m.Result.Err != "" {
			return nil, m.Result.err()
		}
		return m, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (c *control) sendErr(err error) {
	c.send(&message{Result: &result{Err: err.Error(), Fatal: isFatal(err)}})
}

func (c *control) close() {
	c.once.Do(func() { close(c.stop) })
	c.s.abort()
}

// drain waits briefly for the peer to hang up first, so that closing does not
// reset the connection under a message still on its way.
func (c *control) drain() {
	t := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-c.in:
			if !ok {
				return
			}
		case <-t:
			return
		}
	}
}
