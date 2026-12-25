package xfer

import (
	"strconv"
	"syscall"
	"time"
)

var getTickCount64 = syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")

// bootID identifies the running system: the time it started, in Unix seconds.
func bootID() string {
	lo, hi, _ := getTickCount64.Call()
	ms := uint64(lo)
	if strconv.IntSize == 32 {
		ms |= uint64(hi) << 32
	}
	return strconv.FormatInt(time.Now().Add(-time.Duration(ms)*time.Millisecond).Unix(), 10)
}

// sameBoot tolerates small clock corrections. A larger one only costs resume
// progress.
func sameBoot(a, b string) bool {
	x, e1 := strconv.ParseInt(a, 10, 64)
	y, e2 := strconv.ParseInt(b, 10, 64)
	return e1 == nil && e2 == nil && x-y <= 5 && y-x <= 5
}
