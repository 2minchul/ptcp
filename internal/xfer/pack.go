package xfer

import (
	"errors"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	packMin    = 512 // smaller blocks are not worth a try
	packGiveUp = 3   // misses in a row after which a file is only sampled
	packSample = 16  // one block in this many
)

// Chunks are compressed one by one, so they stay independent: parallel
// streams and resuming work the same with and without compression.
var (
	packer = sync.OnceValue(func() *zstd.Encoder {
		e, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithEncoderConcurrency(runtime.GOMAXPROCS(0)), zstd.WithEncoderCRC(false))
		if err != nil {
			panic(err) // only for invalid options
		}
		return e
	})
	unpacker = sync.OnceValue(func() *zstd.Decoder {
		d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(0), zstd.WithDecodeAllCapLimit(true))
		if err != nil {
			panic(err)
		}
		return d
	})
)

// pack compresses src into dst's storage. It returns nil when the block
// should be sent as it is.
func (f *outFile) pack(src, dst []byte) []byte {
	if len(src) < packMin {
		return nil
	}
	if f.misses.Load() >= packGiveUp && f.tries.Add(1)%packSample != 0 {
		return nil
	}
	out := packer().EncodeAll(src, dst[:0])
	if len(out) > len(src)-len(src)/16 {
		f.misses.Add(1)
		return nil
	}
	f.misses.Store(0)
	return out
}

// unpack fills dst, whose length is the exact size expected, from src.
func unpack(src, dst []byte) error {
	out, err := unpacker().DecodeAll(src, dst[:0:len(dst)])
	if err != nil {
		return err
	}
	if len(out) != len(dst) {
		return errors.New("compressed block has the wrong size")
	}
	return nil
}
