package xfer

import "syscall"

// bootID identifies the running system, or is empty if that is unknown.
func bootID() string {
	id, err := syscall.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return id
}

func sameBoot(a, b string) bool { return a == b }
