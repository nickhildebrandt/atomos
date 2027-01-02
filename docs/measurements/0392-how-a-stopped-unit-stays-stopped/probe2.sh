# SPDX-License-Identifier: Apache-2.0
set -u
# breakersheld probe 2: each way a stopped unit comes back, unheld and held by
# a runtime drop-in whose condition names itself. $HOME/.config/systemd/user
# stands for /etc/systemd/system, $XDG_RUNTIME_DIR/systemd/user for /run.
P=$HOME/.config/systemd/user; R=$XDG_RUNTIME_DIR/systemd/user
mkdir -p "$P" "$R"
u() { systemctl --user "$@"; }
st() { printf '%s=%s ' "$1" "$(u is-active "$1")"; }
D=$R/bha.service.d/zz-held.conf
hold() { mkdir -p "$R/bha.service.d"; printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"; u daemon-reload; }
release() { rm -f "$D"; rmdir "$R/bha.service.d" 2>/dev/null; u daemon-reload; }
printf '[Service]\nExecStart=/bin/sleep 600\n' > "$P/bha.service"
# direct Wants= from a unit that starts after the stop
printf '[Unit]\nWants=bha.service\n[Service]\nType=oneshot\nExecStart=/bin/true\n' > "$P/bhw.service"
# Requires= from a unit that starts after the stop
printf '[Unit]\nRequires=bha.service\nAfter=bha.service\n[Service]\nExecStart=/bin/sleep 600\n' > "$P/bhr.service"
# Upholds= from a unit that runs
printf '[Unit]\nUpholds=bha.service\n[Service]\nExecStart=/bin/sleep 600\n' > "$P/bhu.service"
# a timer that fires 1 s after it starts
printf '[Timer]\nOnActiveSec=1\nUnit=bha.service\nAccuracySec=1ms\n' > "$P/bha.timer"
u daemon-reload
for held in no yes; do
  echo "=== held: $held"
  for way in wants requires upholds timer restart-on-failure; do
    u start bha.service; u stop bha.service
    [ $held = yes ] && hold
    case $way in
      wants) u start bhw.service; echo "puller rc=$?" ;;
      requires) u start bhr.service; echo "puller rc=$?"; st bhr.service ;;
      upholds) u start bhu.service; echo "puller rc=$?"; sleep 1 ;;
      timer) u start bha.timer; sleep 2 ;;
      restart-on-failure) : ;;
    esac
    sleep 0.3; printf '%s: ' $way; st bha.service; echo
    u stop bhw.service bhr.service bhu.service bha.timer bha.service 2>/dev/null
    [ $held = yes ] && release
  done
done
echo "=== held, then released and started: no hold left"
u start bha.service; u stop bha.service; hold; u start bha.service; st bha.service; echo
u show -P DropInPaths bha.service; u show -P ConditionResult bha.service
release; u start bha.service; st bha.service; echo; printf 'drop-ins left: [%s]\n' "$(u show -P DropInPaths bha.service)"
echo "=== the manager's own words for a skipped start"
hold; u start bha.service; journalctl --user -n 40 --no-pager -o short-monotonic 2>&1 | grep -i "bha\|condition" | tail -6
release
u stop bha.service
rm -f "$P/bha.service" "$P/bhw.service" "$P/bhr.service" "$P/bhu.service" "$P/bha.timer"
u daemon-reload; u reset-failed
echo done
