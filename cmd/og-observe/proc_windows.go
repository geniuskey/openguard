package main

import (
	"syscall"
	"unsafe"
)

// ancestry walks the process snapshot from pid upwards. Windows reports only
// the image name (e.g. herdr.exe) here, which is what the engine matches.
func ancestry(pid, depth int) []Proc {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(snap)
	type entry struct {
		ppid int
		exe  string
	}
	procs := map[int]entry{}
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		procs[int(pe.ProcessID)] = entry{ppid: int(pe.ParentProcessID), exe: syscall.UTF16ToString(pe.ExeFile[:])}
	}
	var out []Proc
	seen := map[int]bool{}
	for pid > 0 && depth > 0 && !seen[pid] {
		seen[pid] = true
		e, ok := procs[pid]
		if !ok {
			break
		}
		out = append(out, Proc{PID: pid, Exe: e.exe})
		pid = e.ppid
		depth--
	}
	return out
}
