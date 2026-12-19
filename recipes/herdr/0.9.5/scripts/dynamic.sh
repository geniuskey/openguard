#!/bin/bash
# OpenGuard dynamic scenario for herdr 0.9.5 on Linux.
#
# Runs in an observer container (--network none) or in a VM with no network
# device. Needs bash, coreutils, procps and findutils only; the helpers come
# from og-observe ($OG_OBSERVE), so the same script works on Debian, Ubuntu
# and RHEL 8 user spaces. The binary under test is $OG_BIN; results go to
# $OG_OUT. Every phase name is written to $OG_OUT/phase and picked up by the
# egress shims, so each recorded attempt carries the phase it happened in.
# The script never exits early: a failing step is recorded and the scenario
# continues, so one failure cannot hide later observations.
set -u
OUT=${OG_OUT:-/og/out}
BIN=${OG_BIN:-/og/bin/herdr}
OBS=${OG_OBSERVE:-/opt/og/og-observe}
SHIMS=${OG_SHIMS:-/opt/og/shims}
IDLE=${OG_IDLE_SECONDS:-45}
mkdir -p "$OUT/steps" "$OUT/strace" "$OUT/snapshots"
export HOME=/tmp/home XDG_RUNTIME_DIR=/tmp/run XDG_CONFIG_HOME=/tmp/home/.config
export XDG_STATE_HOME=/tmp/home/.local/state XDG_DATA_HOME=/tmp/home/.local/share
export PATH=$SHIMS:/usr/local/bin:/usr/bin:/bin SHELL=/bin/bash TERM=xterm-256color
export OG_OUT="$OUT"
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" /tmp/work
chmod 0700 "$XDG_RUNTIME_DIR"
touch /tmp/og-start-marker
cp /etc/os-release "$OUT/os-release" 2>/dev/null
uname -r > "$OUT/kernel.txt"

phase() { "$OBS" phase "$1"; }
check() { "$OBS" check "$1" "$2" "$3"; }
# step NAME ARGS... : run a herdr CLI command (under strace when OG_STRACE=1)
step() { local name=$1; shift; "$OBS" step "$name" -t 60 -- "$BIN" "$@"; }
snapshot() { # sockets and processes while the server is up
  local tag=$1
  for f in tcp tcp6 udp udp6 raw raw6 unix; do cat /proc/net/$f > "$OUT/snapshots/$tag.net.$f" 2>/dev/null; done
  ps -eo pid,ppid,user,etimes,rss,comm,args > "$OUT/snapshots/$tag.ps.txt"
}

# --- startup: headless server under strace ------------------------------
phase startup
if [ "${OG_STRACE:-0}" = 1 ]; then
  strace -f -tt -qq -s 256 -e trace=execve,connect,bind,listen,sendto,sendmsg \
    -o "$OUT/strace/server.log" "$BIN" server > "$OUT/steps/server.out" 2> "$OUT/steps/server.err" &
else
  "$BIN" server > "$OUT/steps/server.out" 2> "$OUT/steps/server.err" &
fi
SERVER_WRAPPER=$!
up=fail
for i in $(seq 1 60); do
  if "$BIN" status server --json > "$OUT/steps/status-poll.out" 2>&1 && grep -q '"running"' "$OUT/steps/status-poll.out"; then up=pass; break; fi
  sleep 0.5
done
check server_starts "$up" "headless server reachable over its local socket"
sleep 5   # stay in "startup" for the first seconds: start-time checks land here

# --- idle: background behaviour with no user input -----------------------
phase idle
sleep "$IDLE"
snapshot idle
SERVER_PID=$(pgrep -f "^$BIN server" | head -1)
[ -n "$SERVER_PID" ] && grep -E '^(VmHWM|VmRSS|Threads)' /proc/$SERVER_PID/status > "$OUT/snapshots/idle.server-status.txt"

# --- functional: core terminal-management features ------------------------
phase functional
step status status server --json && check status_json pass "herdr status server --json" || check status_json fail "status command failed"
if step ws_create workspace create --cwd /tmp/work --label og-functional; then check workspace_create pass "workspace created"; else check workspace_create fail "workspace create failed"; fi
step ws_list workspace list && grep -q og-functional "$OUT/steps/ws_list.out" && check workspace_list pass "label visible in list" || check workspace_list fail "label missing"
step pane_list pane list
PANE=$("$OBS" find-key "$OUT/steps/pane_list.out" pane_id 2>/dev/null)
echo "$PANE" > "$OUT/steps/pane_id.txt"
if [ -n "$PANE" ]; then
  step pane_run pane run "$PANE" 'echo OG_FUNCTIONAL_$((6*7))'
  if "$OBS" step pane_wait -t 70 -- "$BIN" pane wait-output "$PANE" --match OG_FUNCTIONAL_42 --timeout 60000; then check pane_command_output pass "shell in pane ran a command and its output was read back"; else check pane_command_output fail "marker not seen in pane output"; fi
  step pane_read pane read "$PANE" --lines 20
  if step pane_split pane split "$PANE" --direction right; then check pane_split pass "pane split"; else check pane_split fail "pane split failed"; fi
  if step tab_create tab create --label og-tab; then check tab_create pass "tab created"; else check tab_create fail "tab create failed"; fi
else
  check pane_command_output fail "no pane id found in pane list output"
fi
step config_check config check && check config_check pass "config check" || check config_check fail "config check failed"

# --- workload: traffic from a program run *inside* a pane -----------------
# Herdr hosts shells and coding agents. Their connections are the workload's,
# not Herdr's; this probe exists so the report can show the two apart.
phase workload
if [ -n "$PANE" ]; then
  # The marker is quoted in the command, so the echoed command line itself
  # never matches: only the output after curl has run does.
  step workload_probe pane run "$PANE" 'curl -s https://workload-probe.openguard.invalid/ ; echo OG_WORKLOAD_"DONE"'
  # generous: in a slow VM the pane shell can take a while to get to it
  "$OBS" step workload_wait -t 100 -- "$BIN" pane wait-output "$PANE" --match OG_WORKLOAD_DONE --timeout 90000
fi

# --- explicit network commands (user-initiated) ---------------------------
phase cmd-update
step cmd_update update
phase cmd-manifests
step cmd_manifests server update-agent-manifests
phase cmd-plugin
step cmd_plugin plugin install --yes ogulcancelik/herdr-plugin-examples
phase cmd-version
step cmd_version --version

# --- shutdown ---------------------------------------------------------------
phase shutdown
snapshot final
step server_stop server stop
for i in $(seq 1 20); do kill -0 $SERVER_WRAPPER 2>/dev/null || break; sleep 0.5; done
kill $SERVER_WRAPPER 2>/dev/null; wait $SERVER_WRAPPER 2>/dev/null
printf '%s\n' "$?" > "$OUT/steps/server.rc"
phase done

# --- file-system changes made during the run --------------------------------
find /tmp -xdev -newer /tmp/og-start-marker \( -type f -o -type s \) -printf '%y %s %p\n' 2>/dev/null \
  | grep -v "^. [0-9]* $OUT" | sort -k3 > "$OUT/files-changed.txt"
# Readable by the host user, whatever its uid.
find "$OUT" -mindepth 1 -user "$(id -u)" -exec chmod a+rX {} + 2>/dev/null
exit 0
