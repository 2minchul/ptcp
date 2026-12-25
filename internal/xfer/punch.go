package xfer

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/2minchul/ptcp/internal/relay"
)

// Two machines behind NAT can still connect directly if both dial at the same
// moment: each router takes the other side's packets for replies to its own.
// That needs the address each router shows for a given local port. The relay
// reports it for a connection made from that port, and the port is then used
// a second time to dial the peer.

const punchTime = 3 * time.Second

// offer lists the public address of each local port, by stream index; an
// unusable port is empty. Here means the control stream already ends at the
// sender of the offer without a relay in between.
type offer struct {
	Addrs []string
	Here  bool `json:",omitempty"`
}

type holes struct {
	probes []net.Conn // kept open so the routers keep their port mappings
	offer  offer
}

func observe(ctx context.Context, c *relay.Client, k int) *holes {
	h := &holes{probes: make([]net.Conn, k), offer: offer{Addrs: make([]string, k)}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range k {
		wg.Go(func() {
			if conn, addr, err := c.Observe(ctx); err == nil {
				h.probes[i], h.offer.Addrs[i] = conn, addr
			}
		})
	}
	wg.Wait()
	return h
}

func (h *holes) close() {
	for _, p := range h.probes {
		if p != nil {
			p.Close()
		}
	}
}

// punch dials every pair of ports until limit and returns the streams that
// came up, by index. The peer must be doing the same right now.
func (n *Node) punch(ctx context.Context, h *holes, peer []string, client bool, limit time.Duration) map[int]*stream {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out := map[int]*stream{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, p := range h.probes {
		if p == nil || i >= len(peer) || peer[i] == "" {
			continue
		}
		wg.Go(func() {
			for ctx.Err() == nil {
				if s := n.punchOne(ctx, p.LocalAddr(), peer[i], client); s != nil {
					mu.Lock()
					out[i] = s
					mu.Unlock()
					return
				}
				select { // refused: the peer had not dialed yet
				case <-time.After(50 * time.Millisecond):
				case <-ctx.Done():
				}
			}
		})
	}
	wg.Wait()
	return out
}

func (n *Node) punchOne(ctx context.Context, local net.Addr, peer string, client bool) *stream {
	c, err := n.dialFrom(ctx, local, peer)
	if err != nil {
		return nil
	}
	s, err := secure(ctx, c, n.tls, client)
	if err != nil {
		return nil
	}
	defer context.AfterFunc(ctx, s.abort)()
	// One round trip, so that neither side counts a stream the other lacks.
	hi := &message{Hello: &hello{}}
	if client {
		if err = writeMsg(s, hi); err == nil {
			_, err = readMsg(s)
		}
	} else if _, err = readMsg(s); err == nil {
		err = writeMsg(s, hi)
	}
	if err != nil {
		s.abort()
		return nil
	}
	return s
}
