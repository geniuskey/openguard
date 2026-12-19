package pipeline

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// VMImageInfo is written by sandbox/vm/prepare-rocky.sh next to the image.
type VMImageInfo struct {
	Source       string   `json:"source"`
	SourceSHA256 string   `json:"source_sha256"`
	Prepared     string   `json:"prepared"`
	Packages     []string `json:"packages"`
	Kernel       string   `json:"kernel"`
}

// vmImagePath is the prepared disk image of a vm environment:
// $OPENGUARD_VM_IMAGE_<ID> (ID upper-cased, "-" and "." as "_") or
// work/cache/vm/<id>.qcow2.
func (c *Ctx) vmImagePath(env Environment) string {
	key := "OPENGUARD_VM_IMAGE_" + strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToUpper(env.ID))
	if p := os.Getenv(key); p != "" {
		return p
	}
	return filepath.Join(c.CacheDir, "vm", env.ID+".qcow2")
}

// observeVM boots a throwaway copy-on-write overlay of the prepared VM image
// with no network device at all. The program, the scenario and the observer
// go in on a read-only raw disk (a tar archive); results come back as a tar
// archive the guest writes to a second raw disk. No directory is shared.
func (c *Ctx) observeVM(env Environment, subject, payload, out string, idle int, obs *Observation) error {
	t := c.Recipe.Target
	if runtime.GOOS != "linux" {
		return fmt.Errorf("not run: VM environments need a Linux host with KVM (this is %s)", runtime.GOOS)
	}
	if goArch(t.Arch()) != runtime.GOARCH {
		return fmt.Errorf("not run: VM for %s needs a %s host", t.Arch(), t.Arch())
	}
	if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err != nil {
		return fmt.Errorf("not run: /dev/kvm is not usable: %v", err)
	} else {
		f.Close()
	}
	qemu, err := lookPath("qemu-system-" + t.Arch())
	if err != nil {
		return fmt.Errorf("not run: qemu-system-%s not installed", t.Arch())
	}
	qimg, err := lookPath("qemu-img")
	if err != nil {
		return fmt.Errorf("not run: qemu-img not installed")
	}
	base := c.vmImagePath(env)
	if !fsutil.Exists(base) {
		return fmt.Errorf("not run: prepared image %s missing (run sandbox/vm/prepare-rocky.sh)", base)
	}
	var info VMImageInfo
	_ = fsutil.ReadJSON(base+".json", &info)
	baseSum, _, err := fsutil.SHA256File(base)
	if err != nil {
		return err
	}
	c.Run.Manifest.Images["vm."+env.ID] = filepath.Base(base) + "@sha256:" + baseSum
	obs.Image = c.Run.Manifest.Images["vm."+env.ID]
	shim, err := observeShimPath()
	if err != nil {
		return err
	}
	work := filepath.Join(filepath.Dir(payload), subject+"-vm")
	_ = os.RemoveAll(work)
	if err := os.MkdirAll(work, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(work)

	// payload disk
	envFile := fmt.Sprintf("OG_IDLE_SECONDS=%d\nOG_BIN=/og/bin/%s\nOG_STRACE=1\n", idle, filepath.Base(t.Artifact))
	files := map[string]string{"scenario.sh": filepath.Join(c.Recipe.Dir, t.Dynamic), "og-observe": shim}
	if err := writePayloadTar(filepath.Join(work, "payload.tar"), payload, files, envFile); err != nil {
		return err
	}
	// result disk and overlay
	if err := os.WriteFile(filepath.Join(work, "out.img"), nil, 0o644); err != nil {
		return err
	}
	if err := os.Truncate(filepath.Join(work, "out.img"), 1<<30); err != nil {
		return err
	}
	overlay := filepath.Join(work, "overlay.qcow2")
	if _, err := sandbox.RunHost(c.Context, sandbox.HostSpec{Name: "og-vm-overlay", Command: []string{qimg, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, overlay},
		Timeout: time.Minute}); err != nil {
		return fmt.Errorf("creating overlay: %w", err)
	}
	obs.Conditions = map[string]string{
		"environment": env.Description,
		"network":     "none: the VM has no network device (QEMU -nic none)",
		"egress":      "curl/wget/ssh/scp/sftp/nc/telnet replaced by the og-observe recording shim; git network subcommands refused, local ones forwarded",
		"tracing":     "strace -f inside the guest (execve, connect, bind, listen, sendto, sendmsg)",
		"user":        "unprivileged guest user; the guest is a copy-on-write overlay discarded after the run",
		"limits":      "2 GiB memory, 2 vCPUs (KVM)",
		"idle":        strconv.Itoa(idle) + "s with no input after startup",
		"test_data":   "fresh guest user with an empty HOME; no real accounts, credentials, user files or networks attached",
		"image":       fmt.Sprintf("%s (from %s sha256 %s, prepared %s)", filepath.Base(base), info.Source, info.SourceSHA256, info.Prepared),
	}
	if info.Kernel != "" {
		obs.Conditions["kernel"] = info.Kernel + " (guest kernel)"
	}
	console := c.Run.Path("stages", "observe", "logs", env.ID+"-"+subject+".console.log")
	lf, _ := sandbox.OpenLog(c.Run.Path("stages", "observe", "logs", env.ID+"-"+subject+".log"))
	defer lf.Close()
	machine := "q35,accel=kvm"
	if t.Arch() == "aarch64" {
		machine = "virt,accel=kvm"
	}
	rec, err := sandbox.RunHost(c.Context, sandbox.HostSpec{Name: "og-vm-" + env.ID + "-" + subject,
		Command: []string{qemu, "-machine", machine, "-cpu", "host", "-m", "2048", "-smp", "2",
			"-nic", "none", "-display", "none", "-no-reboot", "-serial", "file:" + console,
			"-drive", "file=" + overlay + ",if=virtio,format=qcow2",
			"-drive", "file=" + filepath.Join(work, "payload.tar") + ",if=virtio,format=raw,readonly=on",
			"-drive", "file=" + filepath.Join(work, "out.img") + ",if=virtio,format=raw"},
		Timeout: time.Duration(idle+900) * time.Second, Stdout: lf, Stderr: lf, Isolation: "QEMU/KVM guest without a network device"})
	c.Run.AddContainer("observe", rec)
	if err != nil {
		return fmt.Errorf("VM run: %w", err)
	}
	n, err := extractTarData(filepath.Join(work, "out.img"), out, 512<<20)
	if err != nil {
		return fmt.Errorf("reading the guest's results: %w", err)
	}
	if n == 0 {
		return errors.New("the guest wrote no results (see the console log)")
	}
	return nil
}

func goArch(a string) string {
	switch a {
	case "x86_64":
		return "amd64"
	case "aarch64":
		return "arm64"
	}
	return a
}

// writePayloadTar packs bin/ (the program files), extra files and an env
// file into a tar archive for the guest.
func writePayloadTar(dst, binDir string, files map[string]string, env string) error {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	add := func(name, src string, mode int64) error {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	}
	var names []string
	err = filepath.Walk(binDir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			names = append(names, p)
		}
		return err
	})
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, p := range names {
		rel, _ := filepath.Rel(binDir, p)
		if err := add("bin/"+filepath.ToSlash(rel), p, 0o755); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := add(k, files[k], 0o755); err != nil {
			return err
		}
	}
	b := []byte(env)
	if err := tw.WriteHeader(&tar.Header{Name: "env", Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := tw.Write(b); err != nil {
		return err
	}
	return tw.Close()
}

// extractTarData extracts regular files and directories from an archive
// produced by an untrusted guest: no links, devices, absolute paths or
// "..", limited in total size. It returns the number of files.
func extractTarData(src, dst string, limit int64) (int, error) {
	f, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	var total int64
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		name := strings.TrimPrefix(filepath.ToSlash(h.Name), "./")
		if name == "" || name == "." {
			continue
		}
		if strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
			return n, fmt.Errorf("unsafe path %q", h.Name)
		}
		p := filepath.Join(dst, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return n, err
			}
		case tar.TypeReg:
			total += h.Size
			if total > limit {
				return n, fmt.Errorf("results exceed %d bytes", limit)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return n, err
			}
			w, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return n, err
			}
			_, err = io.Copy(w, io.LimitReader(tr, h.Size))
			w.Close()
			if err != nil {
				return n, err
			}
			n++
		default:
			// sockets, links and devices are skipped: they carry no data
		}
	}
}
