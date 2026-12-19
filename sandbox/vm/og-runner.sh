#!/bin/bash
# Runs once at boot inside the OpenGuard observation VM (installed by
# prepare-rocky.sh as og-runner.service).
#   /dev/vdb  read-only tar: bin/ (program), scenario.sh, og-observe, env
#   /dev/vdc  raw disk the results are written to, as a tar archive
# The VM has no network device. When the scenario ends (or times out) the
# results are written and the VM powers off.
set -u
exec > /dev/ttyS0 2>&1
echo "og-runner: start $(date -u +%FT%TZ)"
if [ ! -b /dev/vdb ] || [ ! -b /dev/vdc ]; then echo "og-runner: no payload disk; nothing to do"; exit 0; fi
rm -rf /og && mkdir -p /og/out
tar -xf /dev/vdb -C /og
chmod 0755 /og /og/bin /og/og-observe /og/scenario.sh
chmod -R a+rX /og/bin
mkdir -p /og/shims
for t in curl wget ssh scp sftp nc ncat telnet git; do ln -sf /og/og-observe "/og/shims/$t"; done
chown -R og:og /og/out
rm -rf /tmp/* /tmp/.[!.]* 2>/dev/null
set -a; . /og/env; set +a
timeout $(( ${OG_IDLE_SECONDS:-45} + 600 )) runuser -u og -- env -i \
  PATH=/usr/local/bin:/usr/bin:/bin OG_OUT=/og/out OG_BIN="$OG_BIN" OG_OBSERVE=/og/og-observe OG_SHIMS=/og/shims \
  OG_IDLE_SECONDS="${OG_IDLE_SECONDS:-45}" OG_STRACE="${OG_STRACE:-1}" \
  /bin/bash /og/scenario.sh > /og/out/scenario.log 2>&1
echo "scenario exit $?" >> /og/out/scenario.log
rpm -q strace git-core procps-ng findutils bash coreutils > /og/out/guest-packages.txt 2>&1
tar -cf /dev/vdc -C /og/out .
sync
echo "og-runner: done $(date -u +%FT%TZ)"
systemctl poweroff --force
