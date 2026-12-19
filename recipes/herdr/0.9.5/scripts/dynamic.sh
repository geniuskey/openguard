#!/bin/bash
# OpenGuard dynamic scenario for herdr 0.9.5.
#
# Runs inside the observer container (see sandbox/observer) with
# --network none. The binary under test is mounted read-only at /og/bin/herdr;
# results go to /og/out. Every phase name written to /og/out/phase is picked
# up by the egress shims, so each recorded attempt carries the phase it
# happened in. The script never exits early: a failing step is recorded and
# the scenario continues, so one failure cannot hide later observations.
set -u
OUT=${OG_OUT:-/og/out}
BIN=/og/bin/herdr
IDLE=${OG_IDLE_SECONDS:-45}
mkdir -p "$OUT/steps" "$OUT/strace" "$OUT/snapshots"
export HOME=/tmp/home XDG_RUNTIME_DIR=/tmp/run XDG_CONFIG_HOME=/tmp/home/.config
export XDG_STATE_HOME=/tmp/home/.local/state XDG_DATA_HOME=/tmp/home/.local/share
export PATH=/opt/og/shims:/usr/local/bin:/usr/bin:/bin SHELL=/bin/bash TERM=xterm-256color
export OG_OUT="$OUT"
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" /tmp/work
chmod 0700 "$XDG_RUNTIME_DIR"
touch /tmp/og-start-marker

now() { date -u +%Y-%m-%dT%H:%M:%S.%NZ; }
phase() { echo "$1" > "$OUT/phase"; printf '{"phase":"%s","time":"%s"}\n' "$1" "$(now)" >> "$OUT/phases.jsonl"; }
# step NAME CMD... : run a herdr CLI command under strace, record exit code.
step() {
  local name=$1; shift
  local start; start=$(now)
  timeout 60 strace -f -tt -qq -s 256 -e trace=execve,connect,bind,listen,sendto,sendmsg \
    -o "$OUT/strace/$name.log" "$BIN" "$@" > "$OUT/steps/$name.out" 2> "$OUT/steps/$name.err"
  local rc=$?
  printf '{"step":"%s","phase":"%s","rc":%d,"start":"%s","end":"%s","argv":%s}\n' \
    "$name" "$(cat "$OUT/phase")" "$rc" "$start" "$(now)" "$(python3 -I -c 'import json,sys;print(json.dumps(sys.argv[1:]))' "$@")" >> "$OUT/steps.jsonl"
  return $rc
}
check() { # check NAME RESULT(pass|fail) DETAIL
  printf '{"check":"%s","result":"%s","detail":%s}\n' "$1" "$2" "$(python3 -I -c 'import json,sys;print(json.dumps(sys.argv[1]))' "$3")" >> "$OUT/functional.jsonl"
}
snapshot() { # sockets and processes while the server is up
  local tag=$1
  for f in tcp tcp6 udp udp6 raw raw6 unix; do cat /proc/net/$f > "$OUT/snapshots/$tag.net.$f" 2>/dev/null; done
  ps -eo pid,ppid,user,etimes,rss,comm,args > "$OUT/snapshots/$tag.ps.txt"
}

# --- startup: headless server under strace ------------------------------
phase startup
strace -f -tt -qq -s 256 -e trace=execve,connect,bind,listen,sendto,sendmsg \
  -o "$OUT/strace/server.log" "$BIN" server > "$OUT/steps/server.out" 2> "$OUT/steps/server.err" &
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
PANE=$(python3 -I -c '
import json,sys
d=json.load(open(sys.argv[1]))
def walk(o):
    if isinstance(o,dict):
        for k,v in o.items():
            if k=="pane_id" and isinstance(v,str): yield v
            yield from walk(v)
    elif isinstance(o,list):
        for v in o: yield from walk(v)
ids=list(walk(d)); print(ids[-1] if ids else "")' "$OUT/steps/pane_list.out" 2>/dev/null)
echo "$PANE" > "$OUT/steps/pane_id.txt"
if [ -n "$PANE" ]; then
  step pane_run pane run "$PANE" 'echo OG_FUNCTIONAL_$((6*7))'
  if step pane_wait pane wait-output "$PANE" --match OG_FUNCTIONAL_42 --timeout 15000; then check pane_command_output pass "shell in pane ran a command and its output was read back"; else check pane_command_output fail "marker not seen in pane output"; fi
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
  step workload_probe pane run "$PANE" 'curl -s https://workload-probe.openguard.invalid/ ; echo OG_WORKLOAD_DONE'
  step workload_wait pane wait-output "$PANE" --match OG_WORKLOAD_DONE --timeout 15000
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
exit 0
