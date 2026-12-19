//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// runRemote replaces the shim with the remote shell, so the caller talks to
// it directly over the shim's own standard streams (as with a real ssh).
func runRemote(r *loopbackRemote, argv []string, _ string) int {
	if err := os.Chdir(r.home); err != nil {
		fmt.Fprintf(os.Stderr, "openguard-observer: loopback remote %s: %v\n", r.label, err)
		return 255
	}
	err := syscall.Exec(argv[0], argv, r.env())
	fmt.Fprintf(os.Stderr, "openguard-observer: loopback remote %s: %v\n", r.label, err)
	return 255
}
