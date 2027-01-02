# SPDX-License-Identifier: Apache-2.0
set -u
R=$XDG_RUNTIME_DIR/systemd/user; P=$HOME/.config/systemd/user; mkdir -p $P $R
u() { systemctl --user "$@"; }
printf '[Service]\nExecStart=/bin/sleep 600\n' > $P/bhi@.service
u daemon-reload
echo "== an instance, and a transient unit, held by a drop-in of their own name"
u start bhi@one.service bhi@two.service
systemd-run --user --unit=bht-transient --quiet /bin/sleep 600
for unit in bhi@one.service bht-transient.service; do
  D=$R/$unit.d/zz-held.conf; mkdir -p $R/$unit.d
  printf '# held\n[Unit]\nConditionPathExists=!%s\n' $D > $D
done
u daemon-reload
u show -p Conditions -p DropInPaths bhi@one.service bhi@two.service bht-transient.service
u stop bhi@one.service bhi@two.service
u start bhi@one.service bhi@two.service; echo "one=$(u is-active bhi@one.service) two=$(u is-active bhi@two.service)"
u show -P Conditions bhi@one.service
echo "== empty reset in a later drop-in"
D2=$R/bhi@one.service.d/zzz-reset.conf; printf '[Unit]\nConditionPathExists=\n' > $D2; u daemon-reload
printf 'after reset: [%s]\n' "$(u show -P Conditions bhi@one.service)"
u stop bht-transient.service
rm -rf $R/bhi@one.service.d $R/bht-transient.service.d $P/bhi@.service
u stop 'bhi@*' ; u daemon-reload; u reset-failed
echo done
