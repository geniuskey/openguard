#!/bin/bash
# Prepare the Rocky Linux 8.10 VM image for OpenGuard's rocky-8.10-vm
# environment. Run on a Linux x86_64 host with KVM (the GitHub ubuntu
# runner). Trusted step: it boots the official cloud image once, WITH
# network, to install pinned distribution packages and the og-runner unit,
# then powers off. No program under test is involved. Observation runs boot
# copy-on-write overlays of the result with no network device at all.
#
#   prepare-rocky.sh OUTPUT.qcow2
#
# Needs: qemu-system-x86_64, qemu-img, cloud-localds (cloud-image-utils), curl.
set -euo pipefail
out=${1:?usage: prepare-rocky.sh OUTPUT.qcow2}
here=$(cd "$(dirname "$0")" && pwd)
url=https://dl.rockylinux.org/pub/rocky/8.10/images/x86_64/Rocky-8-GenericCloud-Base-8.10-20240528.0.x86_64.qcow2
sha=e56066c58606191e96184de9a9183a3af33c59bcbd8740d8b10ca054a7a89c14
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$(dirname "$out")"
src="$(dirname "$out")/$(basename "$url")"
if [ ! -f "$src" ] || [ "$(sha256sum "$src" | cut -d' ' -f1)" != "$sha" ]; then
  curl -fL --retry 3 -o "$src.part" "$url"
  got=$(sha256sum "$src.part" | cut -d' ' -f1)
  [ "$got" = "$sha" ] || { echo "Rocky image sha256 $got, expected $sha" >&2; exit 1; }
  mv "$src.part" "$src"
fi
cp "$src" "$out.part"
qemu-img resize -q "$out.part" 12G
runner_b64=$(base64 -w0 "$here/og-runner.sh")
cat > "$work/user-data" <<UD
#cloud-config
users:
  - name: og
    lock_passwd: true
    shell: /bin/bash
ssh_pwauth: false
package_update: false
packages: [strace, git-core, procps-ng, findutils, tar]
write_files:
  - path: /usr/local/sbin/og-runner.sh
    permissions: "0755"
    encoding: b64
    content: $runner_b64
  - path: /etc/systemd/system/og-runner.service
    content: |
      [Unit]
      Description=OpenGuard observation run
      After=local-fs.target systemd-udev-settle.service
      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/og-runner.sh
      [Install]
      WantedBy=multi-user.target
runcmd:
  - [systemctl, enable, og-runner.service]
  - [systemctl, disable, --now, sshd.service, chronyd.service, kdump.service]
  - [sh, -c, "rpm -q kernel strace git-core procps-ng > /var/log/og-packages.txt; uname -r > /var/log/og-kernel.txt"]
  - [sh, -c, "echo OG_PACKAGES_BEGIN > /dev/ttyS0; cat /var/log/og-packages.txt /var/log/og-kernel.txt > /dev/ttyS0; echo OG_PACKAGES_END > /dev/ttyS0"]
  - [touch, /etc/cloud/cloud-init.disabled]
  - [cloud-init, clean, --logs]
  - [systemctl, poweroff]
UD
printf 'instance-id: og-prepare\nlocal-hostname: og\n' > "$work/meta-data"
cloud-localds "$work/seed.img" "$work/user-data" "$work/meta-data"
timeout 1800 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 2048 -smp 2 \
  -display none -no-reboot -serial "file:$work/console.log" \
  -nic user,model=virtio-net-pci \
  -drive "file=$out.part,if=virtio,format=qcow2" \
  -drive "file=$work/seed.img,if=virtio,format=raw,readonly=on"
sed -n '/OG_PACKAGES_BEGIN/,/OG_PACKAGES_END/p' "$work/console.log" | tr -d '\r' | grep -v OG_PACKAGES_ > "$work/packages.txt" || true
grep -q '^strace-' "$work/packages.txt" || { echo "preparation failed; console log:" >&2; tail -50 "$work/console.log" >&2; exit 1; }
kernel=$(tail -1 "$work/packages.txt")
mv "$out.part" "$out"
python3 - "$out.json" "$url" "$sha" "$kernel" "$work/packages.txt" <<'PY'
import json, sys, datetime
out, url, sha, kernel, pk = sys.argv[1:]
pkgs = [l.strip() for l in open(pk) if l.strip() and l.strip() != kernel]
json.dump({"source": url, "source_sha256": sha, "prepared": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
           "packages": pkgs, "kernel": kernel}, open(out, "w"), indent=2)
PY
cat "$out.json"
