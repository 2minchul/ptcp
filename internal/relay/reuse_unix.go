//go:build !windows

package relay

import (
	"errors"
	"syscall"
)

func setReuse(fd uintptr) error {
	return errors.Join(syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1),
		syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1))
}
