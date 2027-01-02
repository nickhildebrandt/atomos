# SPDX-License-Identifier: Apache-2.0
set -u
# Measurement for breakersheld: how a stopped unit is held stopped, on the
# VM's own systemd (user manager: $HOME/.config/systemd/user stands for /etc,
# $XDG_RUNTIME_DIR/systemd/user for /run/systemd/system, $HOME/.local/share for /usr/lib).
systemctl --version | head -1
P=$HOME/.config/systemd/user; R=$XDG_RUNTIME_DIR/systemd/user; L=$HOME/.local/share/systemd/user
mkdir -p "$P" "$R" "$L"
u() { systemctl --user "$@"; }
st() { printf '%s=%s/%s ' "$1" "$(u show -P LoadState "$1")" "$(u is-active "$1")"; }
# t.target wants a (as sysinit.target wants swap.target wants the swap);
# b requires t (as every service requires sysinit.target); c requires a.
for where in "$P" "$L"; do
  printf '[Service]\nExecStart=/bin/sleep 600\n' > "$where/bha.service"
done
rm -f "$L/bha.service"
printf '[Unit]\nWants=bha.service\n' > "$P/bht.target"
printf '[Unit]\nRequires=bht.target\nAfter=bht.target\n[Service]\nType=oneshot\nRemainAfterExit=no\nExecStart=/bin/true\n' > "$P/bhb.service"
printf '[Unit]\nRequires=bha.service\nAfter=bha.service\n[Service]\nExecStart=/bin/sleep 600\n' > "$P/bhc.service"
u daemon-reload
echo "== 0 control: the class, unheld"
u start bht.target; st bha.service; echo
u stop bha.service; st bha.service; echo
u start bhb.service; sleep 0.3; printf 'after b: '; st bha.service; echo
u stop bha.service
echo "== 1 runtime mask over a unit of the persistent directory (as /etc)"
u mask --runtime bha.service; echo "mask rc=$?"; ls -l "$R/bha.service" 2>&1
st bha.service; echo
u stop bha.service; u start bhb.service; sleep 0.3; printf 'after b: '; st bha.service; echo
u unmask --runtime bha.service; u stop bha.service
echo "== 2 runtime drop-in whose condition names itself, over the same unit"
D=$R/bha.service.d/zz-held.conf; mkdir -p "$R/bha.service.d"
printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"; u daemon-reload
u start bha.service; echo "direct start rc=$?"; st bha.service; echo
u start bhb.service; echo "b rc=$?"; sleep 0.3; printf 'after b: '; st bha.service; echo
u start bhc.service; echo "c (requires a) rc=$?"; st bhc.service; st bha.service; echo
u stop bhc.service
u show -P DropInPaths bha.service
rm "$D"; rmdir "$R/bha.service.d"; u daemon-reload; u start bha.service; echo "released start rc=$?"; st bha.service; echo
u show -P DropInPaths bha.service; u stop bha.service
echo "== 3 runtime mask over a unit of the vendor directory (as /usr/lib)"
mv "$P/bha.service" "$L/bha.service"; u daemon-reload
u start bha.service; st bha.service; echo
u mask --runtime bha.service; echo "mask rc=$?"; st bha.service; echo
u stop bha.service; u start bhb.service; echo "b rc=$?"; sleep 0.3; printf 'after b: '; st bha.service; echo
u start bhc.service; echo "c (requires a) rc=$?"; st bhc.service; echo
u unmask --runtime bha.service; u start bha.service; st bha.service; echo
echo "== 4 runtime drop-in over a unit of the runtime directory itself"
u stop bha.service; mv "$L/bha.service" "$R/bha.service"; u daemon-reload; u start bha.service
u mask --runtime bha.service; echo "mask rc=$?"; st bha.service; echo
mkdir -p "$R/bha.service.d"; printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"; u daemon-reload
u stop bha.service; u start bhb.service; sleep 0.3; printf 'after b: '; st bha.service; echo
echo "== journal of the skips"
journalctl --user -u bha.service -n 12 --no-pager -o short-monotonic 2>&1 | tail -12
rm -f "$D"; rmdir "$R/bha.service.d"
u stop bha.service bhc.service bht.target 2>/dev/null
rm -f "$R/bha.service" "$P/bht.target" "$P/bhb.service" "$P/bhc.service" "$P/bha.service" "$L/bha.service"
u daemon-reload; u reset-failed
echo done
