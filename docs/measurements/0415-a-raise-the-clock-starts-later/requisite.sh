# SPDX-License-Identifier: Apache-2.0
set -u
# A measurement of systemd's own semantics, in this slot's user manager:
# a raise ordered after and Requisite= on a floor that RemainAfterExit=yes;
# (A) both started in one transaction: the floor runs first, the raise after;
# (B) the floor fails in that transaction: the raise fails by dependency;
# (C) a later start of the raise, the floor failed: the floor is not run again;
# (D) a later start of the raise, the floor active: the raise runs, the floor not again;
# (E) as (C) with Requires=: the floor run again (the review's finding).
run=${XDG_RUNTIME_DIR:?}/systemd/user
mkdir -p "$run"
work=$(mktemp -d /tmp/requisite.XXXXXX)
log=$work/log
: > "$log"
write() {
    # $1: Requisite or Requires
    cat > "$run/rqx-floor.service" <<EOF
[Unit]
Description=stand-in of the floor
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo "floor \$(date +%%s.%%N)" >> $log; sleep 1; [ ! -e $work/fail ]'
EOF
    cat > "$run/rqx-raise.service" <<EOF
[Unit]
Description=stand-in of the raise
$1=rqx-floor.service
After=rqx-floor.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo "raise \$(date +%%s.%%N)" >> $log'
ExecStopPost=/bin/sh -c 'echo "stoppost \$SERVICE_RESULT" >> $log'
EOF
    cat > "$run/rqx-boot.target" <<EOF
[Unit]
Description=stand-in of multi-user.target
Wants=rqx-floor.service rqx-raise.service
EOF
    systemctl --user daemon-reload
}
fresh() {
    systemctl --user stop rqx-raise.service rqx-floor.service rqx-boot.target 2>/dev/null
    systemctl --user reset-failed rqx-raise.service rqx-floor.service 2>/dev/null
    : > "$log"
}
state() {
    echo "floor $(systemctl --user show -P ActiveState rqx-floor.service) raise $(systemctl --user show -P ActiveState rqx-raise.service) result $(systemctl --user show -P Result rqx-raise.service)"
    cat "$log"
}
write Requisite
echo "== A: one transaction, floor good"
fresh; systemctl --user start rqx-boot.target; sleep 2; state
echo "== D: raise started later, floor active"
: > "$log"; systemctl --user start rqx-raise.service; echo "start exit $?"; sleep 1; state
echo "== B: one transaction, floor fails"
fresh; touch "$work/fail"; systemctl --user start rqx-boot.target; sleep 3; state
echo "== C: raise started later, floor failed"
: > "$log"; systemctl --user start rqx-raise.service; echo "start exit $?"; sleep 2; state
echo "== C2: raise started later, floor failed, now it would succeed"
rm -f "$work/fail"; : > "$log"; systemctl --user start rqx-raise.service; echo "start exit $?"; sleep 2; state
echo "== E: as C with Requires="
write Requires
fresh; touch "$work/fail"; systemctl --user start rqx-boot.target; sleep 3; state
: > "$log"; systemctl --user start rqx-raise.service; echo "start exit $?"; sleep 3; state
fresh
rm -f "$run/rqx-floor.service" "$run/rqx-raise.service" "$run/rqx-boot.target"
systemctl --user daemon-reload
rm -f "$log" "$work/fail"; rmdir "$work"
systemctl --version | head -1
