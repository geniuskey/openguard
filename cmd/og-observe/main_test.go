package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsShim(t *testing.T) {
	d := t.TempDir()
	self := filepath.Join(d, "og-observe")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(self, []byte("shim-bytes"), 0o755))
	cp := filepath.Join(d, "copy", "git.exe")
	must(os.MkdirAll(filepath.Dir(cp), 0o755))
	must(os.WriteFile(cp, []byte("shim-bytes"), 0o755))
	real := filepath.Join(d, "real", "git.exe")
	must(os.MkdirAll(filepath.Dir(real), 0o755))
	must(os.WriteFile(real, []byte("real-git!!"), 0o755)) // same size, other bytes
	link := filepath.Join(d, "git")
	must(os.Symlink(self, link))

	if !isShim(cp, self) {
		t.Error("a byte copy of the shim was not recognised")
	}
	if !isShim(link, self) {
		t.Error("a link to the shim was not recognised")
	}
	if isShim(real, self) {
		t.Error("a different program with the same name and size was taken for the shim")
	}
}
