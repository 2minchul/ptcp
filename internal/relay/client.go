package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

type Client struct {
	Addr string // host:port
	Key  []byte
}

func (c *Client) open(ctx context.Context, h hello, wait time.Duration) (*net.TCPConn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", c.Addr)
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
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	n, err := readByte(conn)
	if err != nil {
		return "", err
	}
	ip := make([]byte, n)
	if _, err := io.ReadFull(conn, ip); err != nil {
		return "", err
	}
	if net.ParseIP(string(ip)) == nil {
		return "", errors.New("relay returned an invalid address")
	}
	return string(ip), nil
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
