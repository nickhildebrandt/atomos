# SPDX-License-Identifier: Apache-2.0
set -u
# breakersheld probe 4: a held service behind its listening socket; and a
# later drop-in that empties the condition.
P=$HOME/.config/systemd/user; R=$XDG_RUNTIME_DIR/systemd/user; mkdir -p "$P" "$R"
u() { systemctl --user "$@"; }
st() { printf '%s=%s ' "$1" "$(u show -P ActiveState "$1")"; }
printf '[Socket]\nListenStream=%%t/bhs.sock\n' > "$P/bhs.socket"
printf '[Service]\nExecStart=/bin/sleep 600\n' > "$P/bhs.service"
u daemon-reload; u start bhs.socket
connect() { python3 -c 'import socket,os; s=socket.socket(socket.AF_UNIX); s.connect(os.environ["XDG_RUNTIME_DIR"]+"/bhs.sock"); s.close()' 2>&1; }
echo "== unheld: the socket starts the stopped service again"
connect; sleep 0.3; st bhs.socket; st bhs.service; echo
u stop bhs.service; connect; sleep 0.3; st bhs.socket; st bhs.service; echo
echo "== held: each connection's start skipped"
u stop bhs.service
D=$R/bhs.service.d/zz-held.conf; mkdir -p "$R/bhs.service.d"; printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"; u daemon-reload
connect; sleep 0.5; st bhs.socket; st bhs.service; echo
for i in $(seq 1 30); do connect >/dev/null; done; sleep 1; st bhs.socket; st bhs.service; echo
u show -P Result bhs.socket
echo "== released and the service started: the socket"
rm "$D"; rmdir "$R/bhs.service.d"; u daemon-reload; u reset-failed; u start bhs.service; st bhs.socket; st bhs.service; echo
u show -P TriggeredBy bhs.service
journalctl --user -n 30 --no-pager -o cat 2>&1 | grep -i "bhs" | tail -8
echo "== a later drop-in that empties the condition"
u stop bhs.service bhs.socket
printf '[Service]\nExecStart=/bin/sleep 600\n' > "$P/bhe.service"; u daemon-reload
D=$R/bhe.service.d/atomos-held.conf; mkdir -p "$R/bhe.service.d"; printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"
printf '[Unit]\nConditionPathExists=\n' > "$R/bhe.service.d/zz-reset.conf"; u daemon-reload
u start bhe.service; printf 'with a later reset: '; st bhe.service; echo
u stop bhe.service; rm "$R/bhe.service.d/zz-reset.conf"; printf '[Unit]\nConditionPathExists=\n' > "$R/bhe.service.d/50-reset.conf"; u daemon-reload
u start bhe.service; printf 'with an earlier reset: '; st bhe.service; echo
rm -rf "$R/bhe.service.d" "$P/bhe.service" "$P/bhs.socket" "$P/bhs.service"; u stop bhe.service 2>/dev/null; u daemon-reload; u reset-failed
echo done
