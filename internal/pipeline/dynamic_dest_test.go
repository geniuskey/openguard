package pipeline

import "testing"

func TestSSHDestination(t *testing.T) {
	cases := []struct {
		tool string
		argv []string
		want string
	}{
		{"ssh", []string{"-C", "-F", "/tmp/cfg", "-S", "/tmp/ctl-%C", "-o", "ControlMaster=auto", "-T", "same.og-loopback", "/bin/sh -s"}, "same.og-loopback"},
		{"ssh", []string{"-p22", "-oX=1", "user@host", "cmd"}, "user@host"},
		{"scp", []string{"-P", "22", "-F", "/c", "C:\\tmp\\herdr.exe", "h.og-loopback:C:/Users/x/herdr.exe"}, "h.og-loopback"},
		{"ssh", []string{"-o", "A=b"}, ""},
	}
	for _, c := range cases {
		if got := sshDestination(c.tool, c.argv); got != c.want {
			t.Errorf("sshDestination(%s %q) = %q; want %q", c.tool, c.argv, got, c.want)
		}
	}
}
