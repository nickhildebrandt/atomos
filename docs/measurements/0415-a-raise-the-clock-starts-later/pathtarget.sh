# SPDX-License-Identifier: Apache-2.0
set -u
# A measurement of systemd's own semantics, in this slot's user manager:
# a path unit on a marker starts a target that wants a oneshot whose
# ExecCondition skipped it earlier; ExecStopPost after a skip; the target
# started again by the marker made anew; a start while the oneshot waits.
run=${XDG_RUNTIME_DIR:?}/systemd/user
mkdir -p "$run"
work=$(mktemp -d /tmp/pathtarget.XXXXXX)
log=$work/log
cat > "$run/rsx-raise.service" <<EOF
[Unit]
Description=stand-in of the raise
[Service]
Type=oneshot
ExecCondition=/bin/sh -c 'i=0; while [ ! -e $work/clock ] && [ \$i -lt \${WAIT:-3} ]; do sleep 1; i=\$((i+1)); done; [ -e $work/clock ] || exit 3'
ExecStart=/bin/sh -c 'echo "raised \$(date +%%s.%%N)" >> $log'
ExecStopPost=/bin/sh -c 'echo "stoppost result=\$SERVICE_RESULT code=\$EXIT_CODE status=\$EXIT_STATUS" >> $log'
EOF
cat > "$run/rsx-synchronised.target" <<EOF
[Unit]
Description=stand-in of the clock synchronised
EOF
mkdir -p "$run/rsx-synchronised.target.wants"
ln -sf ../rsx-raise.service "$run/rsx-synchronised.target.wants/rsx-raise.service"
cat > "$run/rsx-synchronised.path" <<EOF
[Unit]
Description=stand-in of the marker's path
[Path]
PathExists=$work/marker
Unit=rsx-synchronised.target
EOF
systemctl --user daemon-reload
echo "== 1: the raise without a clock: skipped, and its ExecStopPost runs"
systemctl --user start rsx-raise.service; echo "start exit $?"
systemctl --user show -P Result rsx-raise.service
systemctl --user show -P ConditionResult rsx-raise.service
systemctl --user show -P ExecMainStartTimestampMonotonic rsx-raise.service
cat "$log"
echo "== 2: the path watched, no marker: nothing"
systemctl --user start rsx-synchronised.path
sleep 2; systemctl --user show -P ActiveState rsx-synchronised.target; cat "$log"
echo "== 3: the clock and the marker come: the target starts the raise once"
touch "$work/clock" "$work/marker"
sleep 3
systemctl --user show -P ActiveState rsx-synchronised.target
systemctl --user show -P ActiveState rsx-synchronised.path
systemctl --user show -P SubState rsx-synchronised.path
cat "$log"
echo "== 4: the marker taken away and made again: nothing more"
rm "$work/marker"; sleep 2; touch "$work/marker"; sleep 3
systemctl --user show -P SubState rsx-synchronised.path
grep -c raised "$log"
echo "== 5: a fresh round: the raise waiting in its condition as the target starts: one run"
systemctl --user stop rsx-synchronised.path rsx-synchronised.target
rm -f "$work/marker" "$work/clock"; : > "$log"
systemctl --user set-environment WAIT=20
systemctl --user start --no-block rsx-raise.service
sleep 2
systemctl --user start rsx-synchronised.path
touch "$work/marker"; sleep 1; touch "$work/clock"
sleep 5
systemctl --user show -P ActiveState rsx-raise.service rsx-synchronised.target
cat "$log"
echo "== 6: the target already started, the raise inactive after success, then marker again: nothing"
rm "$work/marker"; sleep 1; touch "$work/marker"; sleep 3
grep -c raised "$log"
echo "== 7: the path started with the marker already there: at once"
systemctl --user stop rsx-synchronised.path rsx-synchronised.target; : > "$log"
systemctl --user start rsx-synchronised.path; sleep 3
systemctl --user show -P ActiveState rsx-synchronised.target; cat "$log"
systemctl --user unset-environment WAIT
systemctl --user stop rsx-synchronised.path rsx-synchronised.target rsx-raise.service
rm -f "$run/rsx-raise.service" "$run/rsx-synchronised.target" "$run/rsx-synchronised.path" "$run/rsx-synchronised.target.wants/rsx-raise.service"
rmdir "$run/rsx-synchronised.target.wants"
systemctl --user daemon-reload
rm -f "$work/log" "$work/marker" "$work/clock"; rmdir "$work"
systemctl --version | head -1
