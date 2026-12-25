package xfer

import "sync/atomic"

// Progress is updated by a transfer and read by the display. A nil Progress
// is valid and records nothing.
type Progress struct {
	Total   atomic.Int64
	Skipped atomic.Int64 // bytes the receiver already had
	Moved   atomic.Int64 // bytes sent or received, over all attempts
	Wire    atomic.Int64 // the same bytes as they crossed the network
	base    atomic.Int64 // Moved when the current attempt began
	Path    atomic.Value // string: the route in use
	Phase   atomic.Value // string
}

func (p *Progress) add(n int64) {
	if p != nil {
		p.Moved.Add(n)
	}
}

// block returns a counter for one block of size bytes that crosses the network
// as wire bytes. It spreads size evenly, so the display moves smoothly.
func (p *Progress) block(size int64, wire int) func(n int) {
	if p == nil {
		return func(int) {}
	}
	done := int64(0)
	return func(n int) {
		before := size * done / int64(wire)
		done += int64(n)
		p.Moved.Add(size*done/int64(wire) - before)
		p.Wire.Add(int64(n))
	}
}

func (p *Progress) skip(n int64) {
	if p != nil {
		p.Skipped.Add(n)
	}
}

func (p *Progress) phase(s string) {
	if p != nil {
		p.Phase.Store(s)
	}
}

// Have is how many of the Total bytes are at the destination.
func (p *Progress) Have() int64 {
	return min(p.Skipped.Load()+p.Moved.Load()-p.base.Load(), p.Total.Load())
}

func (p *Progress) begin(files []FileMeta) {
	var n int64
	for _, f := range files {
		n += f.Size
	}
	p.Total.Store(n)
	p.Skipped.Store(0)
	p.base.Store(p.Moved.Load())
	p.phase("")
}
