#!/bin/sh
# Installs what the scenario scripts need, on Debian/Ubuntu or RHEL-family
# bases, and records the installed package versions.
set -eu
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends strace procps git ca-certificates bash coreutils findutils
  rm -rf /var/lib/apt/lists/*
  mkdir -p /opt/og
  dpkg-query -W -f='${Package} ${Version}\n' > /opt/og/packages.txt
elif command -v dnf >/dev/null 2>&1; then
  dnf -y install strace procps-ng git-core findutils
  dnf clean all
  mkdir -p /opt/og
  rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' | sort > /opt/og/packages.txt
else
  echo "unsupported base image: no apt-get or dnf" >&2
  exit 1
fi
cp /etc/os-release /opt/og/os-release
