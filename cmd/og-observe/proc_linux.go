package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ancestry walks /proc from pid upwards.
func ancestry(pid, depth int) []Proc {
	var out []Proc
	for pid > 1 && depth > 0 {
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			break
		}
		var argv []string
		for _, a := range strings.Split(string(cmdline), "\x00") {
			if a != "" && len(argv) < 6 {
				argv = append(argv, a)
			}
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			break
		}
		out = append(out, Proc{PID: pid, Exe: exe, Argv: argv})
		s := string(stat)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			break
		}
		f := strings.Fields(s[i+1:])
		if len(f) < 2 {
			break
		}
		pid, _ = strconv.Atoi(f[1])
		depth--
	}
	return out
}
