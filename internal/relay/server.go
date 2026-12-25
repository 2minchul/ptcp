package relay

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const (
	maxConns    = 512
	observeHold = 30 * time.Second
)

type agent struct {
	conn *net.TCPConn
	ip   string
	mu   sync.Mutex
}

func (a *agent) event(kind byte, id connID) error {
	var b [eventLen]byte
	b[0] = kind
	copy(b[1:], id[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	a.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := a.conn.Write(b[:])
	return err
}

type Server struct {
	Key []byte

	// LocalName and LocalHandler, when set, serve dials to this machine in
	// process instead of through a registered agent.
	LocalName    string
	LocalHandler func(net.Conn)

	mu      sync.Mutex
	agents  map[string]*agent
	pending map[connID]chan *net.TCPConn
	slots   chan struct{}
}

func (s *Server) Serve(ln net.Listener) error {
	s.agents = map[string]*agent{}
	s.pending = map[connID]chan *net.TCPConn{}
	s.slots = make(chan struct{}, maxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handle(c.(*net.TCPConn))
			}()
		default:
			c.Close()
		}
	}
}

// handle owns c. Every path either closes it or hands it to someone who will.
func (s *Server) handle(c *net.TCPConn) {
	tune(c)
	h, st, err := s.handshake(c)
	if err != nil {
		c.Close()
		return
	}
	if st != stOK {
		refuse(c, st)
		return
	}
	switch h.kind {
	case kindRegister:
		s.register(c, h.name)
	case kindDial:
		s.dial(c, h.name)
	case kindAccept:
		s.mu.Lock()
		ch := s.pending[h.id]
		delete(s.pending, h.id)
		s.mu.Unlock()
		if ch == nil {
			refuse(c, stTimeout)
			return
		}
		ch <- c // buffered; the dialing side takes ownership
	case kindLookup:
		s.mu.Lock()
		a := s.agents[h.name]
		s.mu.Unlock()
		if a == nil {
			refuse(c, stNoAgent)
			return
		}
		c.Write(append([]byte{stOK, byte(len(a.ip))}, a.ip...))
		c.Close()
	case kindObserve:
		addr := c.RemoteAddr().String()
		c.Write(append([]byte{stOK, byte(len(addr))}, addr...))
		// Held open for a moment: routers drop the port mapping with it.
		c.SetReadDeadline(time.Now().Add(observeHold))
		readByte(c)
		c.Close()
	default:
		refuse(c, stBad)
	}
}

func refuse(c *net.TCPConn, st byte) {
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{st})
	c.Close()
}

func (s *Server) handshake(c *net.TCPConn) (h hello, st byte, err error) {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	defer c.SetDeadline(time.Time{})
	ch := make([]byte, challengeLen)
	copy(ch, magic)
	ch[len(magic)] = version
	rand.Read(ch[len(magic)+1:])
	if _, err = c.Write(ch); err != nil {
		return
	}
	var b [helloLen]byte
	if _, err = io.ReadFull(c, b[:]); err != nil {
		return
	}
	if !hmac.Equal(b[helloBody:], helloMAC(s.Key, ch, b[:helloBody])) {
		log.Printf("relay: %s: bad key", c.RemoteAddr())
		return h, stAuth, nil
	}
	h.kind = b[0]
	copy(h.id[:], b[1:])
	h.name = string(bytes.TrimRight(b[17:helloBody], "\x00"))
	return h, stOK, nil
}

func (s *Server) register(c *net.TCPConn, name string) {
	defer c.Close()
	a := &agent{conn: c, ip: c.RemoteAddr().(*net.TCPAddr).IP.String()}
	a.mu.Lock() // no event may precede the status byte
	s.mu.Lock()
	old := s.agents[name]
	s.agents[name] = a
	s.mu.Unlock()
	_, err := c.Write([]byte{stOK})
	a.mu.Unlock()
	if old != nil {
		old.event(evReplaced, connID{})
		old.conn.Close()
	}
	log.Printf("relay: agent %q connected from %s", name, a.ip)

	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if a.event(evPing, connID{}) != nil {
					c.Close()
					return
				}
			}
		}
	}()
	for err == nil {
		c.SetReadDeadline(time.Now().Add(deadAfter))
		_, err = readByte(c)
	}
	close(stop)
	s.mu.Lock()
	if s.agents[name] == a {
		delete(s.agents, name)
	}
	s.mu.Unlock()
	log.Printf("relay: agent %q disconnected", name)
}

func (s *Server) dial(c *net.TCPConn, name string) {
	if s.LocalHandler != nil && name == s.LocalName {
		if _, err := c.Write([]byte{stOK}); err != nil {
			c.Close()
			return
		}
		s.LocalHandler(c)
		return
	}
	id, ch := newID(), make(chan *net.TCPConn, 1)
	s.mu.Lock()
	a := s.agents[name]
	if a != nil {
		s.pending[id] = ch
	}
	s.mu.Unlock()
	if a == nil {
		refuse(c, stNoAgent)
		return
	}
	if a.event(evOpen, id) != nil {
		a.conn.Close()
	}
	var peer *net.TCPConn
	select {
	case peer = <-ch:
	case <-time.After(pairTimeout):
		s.mu.Lock()
		_, still := s.pending[id]
		delete(s.pending, id)
		s.mu.Unlock()
		if still {
			refuse(c, stTimeout)
			return
		}
		peer = <-ch // the accept won the race
	}
	_, e1 := peer.Write([]byte{stOK})
	_, e2 := c.Write([]byte{stOK})
	if e1 != nil || e2 != nil {
		peer.Close()
		c.Close()
		return
	}
	join(c, peer)
}

// join copies both ways until both directions end. Both ends must stay plain
// *net.TCPConn: that is what makes io.Copy use splice(2) on Linux.
func join(a, b *net.TCPConn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src *net.TCPConn) {
		if _, err := io.Copy(dst, src); err != nil {
			dst.Close()
			src.Close()
		} else {
			dst.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	cp(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}
