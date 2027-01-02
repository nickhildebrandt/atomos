# SPDX-License-Identifier: Apache-2.0
set -u
# A measurement in this slot's user manager: does a daemon-reload start
# again what a target wants, where a path unit (PathExists=, the file
# there) reached the target before? With RemainAfterExit=yes on the
# oneshot: a skip leaves it inactive, the mark starts it, ten reloads.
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
RemainAfterExit=yes
ExecCondition=/bin/sh -c '[ -e $work/clock ] || exit 3'
ExecStart=/bin/sh -c 'echo "ran \$(date +%%s.%%N)" >> $log'
ExecStopPost=/bin/sh -c 'echo "stoppost \$SERVICE_RESULT" >> $log'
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
systemctl --user daemon-reload
echo "== B1: started without a clock: skipped"
systemctl --user start rlx-raise.service
echo "state $(systemctl --user show -P ActiveState rlx-raise.service) result $(systemctl --user show -P Result rlx-raise.service)"
cat "$log"
echo "== B2: the clock and the mark come: the path's target starts it"
systemctl --user start rlx-synchronised.path
touch "$work/clock" "$work/marker"
sleep 2
echo "state $(systemctl --user show -P ActiveState rlx-raise.service)"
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
echo "== B3: restarted by hand: runs again, its stop's ExecStopPost first"
: > "$log"; systemctl --user restart rlx-raise.service; sleep 1; cat "$log"
systemctl --user stop rlx-raise.service
rm -f "$log" "$work/marker" "$work/clock"; rmdir "$work"
systemctl --version | head -1
