package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
)

type Client struct {
	Addr string // host:port
	Key  []byte
}

func (c *Client) open(ctx context.Context, h hello, wait time.Duration) (*net.TCPConn, error) {
	return c.openFrom(ctx, &net.Dialer{Timeout: 5 * time.Second}, "tcp", h, wait)
}

func (c *Client) openFrom(ctx context.Context, d *net.Dialer, network string, h hello, wait time.Duration) (*net.TCPConn, error) {
	nc, err := d.DialContext(ctx, network, c.Addr)
	if err != nil {
		return nil, err
	}
	conn := nc.(*net.TCPConn)
	tune(conn)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err = c.greet(conn, h, wait)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) greet(conn *net.TCPConn, h hello, wait time.Duration) error {
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	defer conn.SetDeadline(time.Time{})
	ch := make([]byte, challengeLen)
	if _, err := io.ReadFull(conn, ch); err != nil {
		return fmt.Errorf("no ptcp greeting from %s: %w", c.Addr, err)
	}
	if string(ch[:len(magic)]) != magic {
		return fmt.Errorf("%s is not a ptcp relay", c.Addr)
	}
	if v := ch[len(magic)]; v != version {
		return fmt.Errorf("%s speaks protocol version %d, this is %d", c.Addr, v, version)
	}
	b, err := h.marshal(c.Key, ch)
	if err != nil {
		return err
	}
	if _, err := conn.Write(b); err != nil {
		return err
	}
	conn.SetReadDeadline(time.Now().Add(wait))
	st, err := readByte(conn)
	if err != nil {
		return fmt.Errorf("no status from %s: %w", c.Addr, err)
	}
	return statusErr(st)
}

// Dial returns a raw byte pipe to the named agent.
func (c *Client) Dial(ctx context.Context, name string) (net.Conn, error) {
	return c.open(ctx, hello{kind: kindDial, name: name}, pairTimeout+5*time.Second)
}

// Lookup returns the public IP the named agent is connected from.
func (c *Client) Lookup(ctx context.Context, name string) (string, error) {
	conn, err := c.open(ctx, hello{kind: kindLookup, name: name}, handshakeTimeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	ip, err := readString(conn)
	if err == nil && net.ParseIP(ip) == nil {
		err = errors.New("relay returned an invalid address")
	}
	return ip, err
}

func readString(conn net.Conn) (string, error) {
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	defer conn.SetDeadline(time.Time{})
	n, err := readByte(conn)
	if err != nil {
		return "", err
	}
	b := make([]byte, n)
	_, err = io.ReadFull(conn, b)
	return string(b), err
}

// Observe connects from a fresh local port and returns the public address the
// relay sees. The port can be used again with DialFrom while conn is open.
func (c *Client) Observe(ctx context.Context) (conn net.Conn, public string, err error) {
	tc, err := c.openFrom(ctx, reuseDialer(&net.TCPAddr{}), "tcp4", hello{kind: kindObserve}, handshakeTimeout)
	if err != nil {
		return nil, "", err
	}
	if public, err = readString(tc); err != nil {
		tc.Close()
		return nil, "", err
	}
	return tc, public, nil
}

// DialFrom connects to addr from a local address that may already be in use by
// a connection to somewhere else.
func DialFrom(ctx context.Context, local net.Addr, addr string) (net.Conn, error) {
	c, err := reuseDialer(local).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	tune(c.(*net.TCPConn))
	return c, nil
}

func reuseDialer(local net.Addr) *net.Dialer {
	return &net.Dialer{LocalAddr: local, Control: func(_, _ string, rc syscall.RawConn) (err error) {
		if e := rc.Control(func(fd uintptr) { err = setReuse(fd) }); e != nil {
			return e
		}
		return err
	}}
}

// Serve registers name and calls handler, in its own goroutine, for each
// incoming connection. It returns when the registration is lost.
func (c *Client) Serve(ctx context.Context, name string, up func(), handler func(net.Conn)) error {
	conn, err := c.open(ctx, hello{kind: kindRegister, name: name}, handshakeTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	up()
	for {
		var ev [eventLen]byte
		conn.SetReadDeadline(time.Now().Add(deadAfter))
		if _, err := io.ReadFull(conn, ev[:]); err != nil {
			return err
		}
		switch ev[0] {
		case evPing:
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write([]byte{0}); err != nil {
				return err
			}
		case evReplaced:
			return ErrReplaced
		case evOpen:
			h := hello{kind: kindAccept, id: connID(ev[1:])}
			go func() {
				if in, err := c.open(ctx, h, handshakeTimeout); err == nil {
					handler(in)
				}
			}()
		}
	}
}
