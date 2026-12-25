// Package relay pairs TCP connections by name and copies bytes between them.
//
// It runs on a public server and, embedded in an agent that has a listening
// port, on an endpoint itself; the direct path is just a relay with no detour.
//
// Handshake: the server sends magic, version and a random challenge; the
// client answers with a fixed-size hello authenticated by HMAC over both; the
// server replies with one status byte. Nothing is read past those exact bytes,
// so the raw *net.TCPConn can be handed to splice afterwards.
package relay

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	magic        = "PTCP"
	version      = 1
	challengeLen = len(magic) + 1 + 32
	nameLen      = 32
	helloBody    = 1 + 16 + nameLen
	helloLen     = helloBody + sha256.Size

	handshakeTimeout = 10 * time.Second
	pairTimeout      = 10 * time.Second
	pingEvery        = 15 * time.Second
	deadAfter        = 45 * time.Second
)

const (
	kindRegister = 1 // name: own name. Stays open and receives events.
	kindDial     = 2 // name: agent to reach
	kindAccept   = 3 // id: from an open event
	kindLookup   = 4 // name: agent whose public address is wanted
	kindObserve  = 5 // tells the caller its own public address and port
)

const (
	evPing     = 0
	evOpen     = 1
	evReplaced = 2
	eventLen   = 17
)

const (
	stOK = iota
	stAuth
	stNoAgent
	stTimeout
	stBusy
	stBad
)

var (
	ErrAuth     = errors.New("relay rejected the key")
	ErrNoAgent  = errors.New("the other machine is not connected; run \"ptcp connect\" on it")
	ErrReplaced = errors.New("another machine connected under the same name")
)

func statusErr(b byte) error {
	switch b {
	case stOK:
		return nil
	case stAuth:
		return ErrAuth
	case stNoAgent:
		return ErrNoAgent
	case stTimeout:
		return errors.New("the other machine did not answer the relay")
	case stBusy:
		return errors.New("relay is at its connection limit")
	}
	return fmt.Errorf("relay refused the request (status %d)", b)
}

type connID [16]byte

func newID() (id connID) { rand.Read(id[:]); return }

type hello struct {
	kind byte
	id   connID
	name string
}

func helloMAC(key, challenge, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(challenge)
	m.Write(body)
	return m.Sum(nil)
}

func (h hello) marshal(key, challenge []byte) ([]byte, error) {
	if h.kind != kindAccept && h.kind != kindObserve && h.name == "" || len(h.name) > nameLen {
		return nil, fmt.Errorf("machine name %q must be 1 to %d bytes", h.name, nameLen)
	}
	b := make([]byte, helloBody, helloLen)
	b[0] = h.kind
	copy(b[1:], h.id[:])
	copy(b[17:], h.name)
	return append(b, helloMAC(key, challenge, b)...), nil
}

func tune(c *net.TCPConn) {
	c.SetNoDelay(true)
	c.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 6})
}

func readByte(r io.Reader) (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return b[0], err
}
