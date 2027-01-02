# SPDX-License-Identifier: Apache-2.0
set -u
# breakersheld probe 5: a held service behind its listening socket, the
# service accepting each connection so that none is left waiting.
P=$HOME/.config/systemd/user; R=$XDG_RUNTIME_DIR/systemd/user; mkdir -p "$P" "$R"
u() { systemctl --user "$@"; }
st() { printf '%s=%s ' "$1" "$(u show -P ActiveState "$1")"; }
printf '[Socket]\nListenStream=%%t/bhs.sock\n' > "$P/bhs.socket"
cat > "$P/bhs.service" <<'UNIT'
[Service]
ExecStart=/usr/bin/python3 -c "import socket\ns = socket.socket(fileno=3)\nwhile True:\n    c, _ = s.accept()\n    c.close()"
UNIT
u daemon-reload; u start bhs.socket
connect() { python3 -c 'import socket,os; s=socket.socket(socket.AF_UNIX); s.connect(os.environ["XDG_RUNTIME_DIR"]+"/bhs.sock"); s.close()' 2>&1; }
echo "== unheld: a connection starts the stopped service again"
connect; sleep 0.5; st bhs.socket; st bhs.service; echo
u stop bhs.service 2>/dev/null; sleep 0.3; st bhs.service; connect; sleep 0.5; st bhs.socket; st bhs.service; echo
echo "== held: the connection's start skipped"
u stop bhs.service 2>/dev/null; sleep 0.3
D=$R/bhs.service.d/zz-held.conf; mkdir -p "$R/bhs.service.d"; printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"; u daemon-reload
st bhs.service; connect; sleep 0.5; st bhs.socket; st bhs.service; echo
for i in $(seq 1 30); do connect >/dev/null; done; sleep 2; st bhs.socket; st bhs.service; echo
printf 'socket result: %s\n' "$(u show -P Result bhs.socket)"
echo "== released, the service started"
rm "$D"; rmdir "$R/bhs.service.d"; u daemon-reload; u reset-failed; u start bhs.service; st bhs.socket; st bhs.service; echo
journalctl --user -n 60 --no-pager -o cat 2>&1 | grep -i "bhs" | tail -12
u stop bhs.service bhs.socket 2>/dev/null; rm -f "$P/bhs.socket" "$P/bhs.service"; u daemon-reload; u reset-failed
echo done
