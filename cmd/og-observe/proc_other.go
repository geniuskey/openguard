//go:build !linux && !windows

package main

// ancestry is not implemented on this platform (development builds only).
func ancestry(pid, depth int) []Proc {
	if pid <= 0 || depth <= 0 {
		return nil
	}
	return []Proc{{PID: pid}}
}
