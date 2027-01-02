# SPDX-License-Identifier: Apache-2.0
set -u
# A measurement in this slot's user manager: does a daemon-reload start
# again what a target wants, where a path unit (PathExists=, the file
# there) reached the target before? Ten reloads, the oneshot's runs counted.
run=${XDG_RUNTIME_DIR:?}/systemd/user
mkdir -p "$run/rlx-synchronised.target.wants"
work=$(mktemp -d /tmp/reloadprobe.XXXXXX)
log=$work/log
: > "$log"
cat > "$run/rlx-raise.service" <<EOF
[Unit]
Description=stand-in of the raise
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo "ran \$(date +%%s.%%N)" >> $log'
EOF
cat > "$run/rlx-synchronised.target" <<EOF
[Unit]
Description=stand-in of the clock synchronised
EOF
ln -sf ../rlx-raise.service "$run/rlx-synchronised.target.wants/rlx-raise.service"
cat > "$run/rlx-synchronised.path" <<EOF
[Unit]
Description=stand-in of the mark's path
[Path]
PathExists=$work/marker
Unit=rlx-synchronised.target
EOF
touch "$work/marker"
systemctl --user daemon-reload
systemctl --user start rlx-synchronised.path
sleep 2
echo "== after the path's start: $(grep -c ran "$log") run(s); target $(systemctl --user show -P ActiveState rlx-synchronised.target), path $(systemctl --user show -P SubState rlx-synchronised.path)"
for i in 1 2 3 4 5 6 7 8 9 10; do
    systemctl --user daemon-reload
    sleep 1
done
echo "== after ten reloads: $(grep -c ran "$log") run(s); target $(systemctl --user show -P ActiveState rlx-synchronised.target), path $(systemctl --user show -P SubState rlx-synchronised.path)"
cat "$log"
systemctl --user stop rlx-synchronised.path rlx-synchronised.target
rm -f "$run/rlx-raise.service" "$run/rlx-synchronised.target" "$run/rlx-synchronised.path" "$run/rlx-synchronised.target.wants/rlx-raise.service"
rmdir "$run/rlx-synchronised.target.wants"
systemctl --user daemon-reload
rm -f "$log" "$work/marker"; rmdir "$work"
systemctl --version | head -1
