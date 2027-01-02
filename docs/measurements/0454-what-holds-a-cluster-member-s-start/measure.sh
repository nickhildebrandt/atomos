# SPDX-License-Identifier: Apache-2.0
set -u
export XDG_RUNTIME_DIR=/run/user/$(id -u)
d=$XDG_RUNTIME_DIR/systemd/user
mkdir -p "$d"
sc() { systemctl --user "$@"; }
echo "== systemd: $(systemctl --version | head -1); user $(id -un)"
clean() { sc stop k3o-boot.target k3o-fake.service k3o-auth.service k3o-k.service k3o-cred.service >/dev/null 2>&1; rm -rf "$d"/k3o-*; sc daemon-reload; sc reset-failed >/dev/null 2>&1; }
clean
ts() { sc show -P "$2" "$1"; }

# 1. A target that wants a notify service that never says READY: default deps vs none.
for deps in yes no; do
  printf '[Unit]\nDefaultDependencies=%s\n[Service]\nType=notify\nExecStart=/usr/bin/sleep 3600\n' "$deps" > "$d/k3o-fake.service"
  printf '[Unit]\nWants=k3o-fake.service\n' > "$d/k3o-boot.target"
  sc daemon-reload
  echo "-- 1 DefaultDependencies=$deps: target After=[$(ts k3o-boot.target After)]"
  start=$(date +%s%N); timeout 8 systemctl --user start k3o-boot.target; rc=$?; end=$(date +%s%N)
  echo "   start target exit=$rc after $(( (end-start)/1000000 )) ms; target=$(ts k3o-boot.target ActiveState) fake=$(ts k3o-fake.service ActiveState)"
  clean
done

# 2. The same with a start that fails and is restarted (Restart=on-failure): does the start job stay?
for deps in yes no; do
  printf '[Unit]\nDefaultDependencies=%s\nStartLimitIntervalSec=0\n[Service]\nType=notify\nExecStartPre=/usr/bin/false\nExecStart=/usr/bin/sleep 3600\nRestart=on-failure\nRestartSec=1\n' "$deps" > "$d/k3o-fake.service"
  printf '[Unit]\nWants=k3o-fake.service\n' > "$d/k3o-boot.target"
  sc daemon-reload
  start=$(date +%s%N); timeout 8 systemctl --user start k3o-boot.target; rc=$?; end=$(date +%s%N)
  echo "-- 2 restarting, DefaultDependencies=$deps: start target exit=$rc after $(( (end-start)/1000000 )) ms; target=$(ts k3o-boot.target ActiveState) fake=$(ts k3o-fake.service ActiveState)/$(ts k3o-fake.service SubState) NRestarts=$(ts k3o-fake.service NRestarts); jobs:"; sc list-jobs --no-legend | grep k3o
  clean
done

# 3. A notify service ready after 3 s, DefaultDependencies=no: the target reached first, by timestamps.
printf '[Unit]\nDefaultDependencies=no\n[Service]\nType=notify\nNotifyAccess=all\nExecStart=/usr/bin/bash -c "sleep 3; systemd-notify --ready; exec sleep 3600"\n' > "$d/k3o-fake.service"
printf '[Unit]\nWants=k3o-fake.service\n' > "$d/k3o-boot.target"
sc daemon-reload
timeout 20 systemctl --user start k3o-boot.target; echo "-- 3 start target exit=$?"
sc start k3o-fake.service; echo "   waited for the service: exit=$?"
echo "   target entered=$(ts k3o-boot.target ActiveEnterTimestampMonotonic) service entered=$(ts k3o-fake.service ActiveEnterTimestampMonotonic)"
# and the same with a drop-in that puts the default dependencies back
mkdir -p "$d/k3o-fake.service.d"; printf '[Unit]\nDefaultDependencies=yes\n' > "$d/k3o-fake.service.d/50-back.conf"
sc stop k3o-boot.target k3o-fake.service; sc daemon-reload
timeout 20 systemctl --user start k3o-boot.target; echo "   drop-in yes: start target exit=$?"
echo "   target entered=$(ts k3o-boot.target ActiveEnterTimestampMonotonic) service entered=$(ts k3o-fake.service ActiveEnterTimestampMonotonic)"
clean

# 4. Requires= on a oneshot that fails: the start fails at once, the unit stays inactive.
printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/false\n' > "$d/k3o-auth.service"
printf '[Unit]\nRequires=k3o-auth.service\nAfter=k3o-auth.service\nStartLimitIntervalSec=0\n[Service]\nType=notify\nExecStart=/usr/bin/sleep 3600\nRestart=on-failure\nRestartSec=1\n' > "$d/k3o-k.service"
sc daemon-reload
start=$(date +%s%N); timeout 8 systemctl --user start k3o-k.service; rc=$?; end=$(date +%s%N)
echo "-- 4 Requires: start exit=$rc after $(( (end-start)/1000000 )) ms; k=$(ts k3o-k.service ActiveState)/$(ts k3o-k.service Result) NRestarts=$(ts k3o-k.service NRestarts) auth=$(ts k3o-auth.service ActiveState)/$(ts k3o-auth.service Result)"
sleep 3; echo "   3 s later: k=$(ts k3o-k.service ActiveState) NRestarts=$(ts k3o-k.service NRestarts)"
clean
# and develop's form: Wants=, the start failing on what was not laid down, restarted
printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/false\n' > "$d/k3o-auth.service"
printf '[Unit]\nWants=k3o-auth.service\nAfter=k3o-auth.service\nStartLimitIntervalSec=0\n[Service]\nType=notify\nExecStartPre=/usr/bin/false\nExecStart=/usr/bin/sleep 3600\nRestart=on-failure\nRestartSec=1\n' > "$d/k3o-k.service"
sc daemon-reload
start=$(date +%s%N); timeout 8 systemctl --user start k3o-k.service; rc=$?; end=$(date +%s%N)
echo "   Wants (develop's form): start exit=$rc after $(( (end-start)/1000000 )) ms; k=$(ts k3o-k.service ActiveState)/$(ts k3o-k.service SubState) NRestarts=$(ts k3o-k.service NRestarts)"
clean

# 5. A drop-in resets LoadCredential= by an empty assignment.
printf '[Service]\nType=oneshot\nLoadCredential=cluster:/etc/hostname\nExecStart=/usr/bin/ls ${CREDENTIALS_DIRECTORY}\n' > "$d/k3o-cred.service"
mkdir -p "$d/k3o-cred.service.d"; printf '[Service]\nLoadCredential=\nLoadCredential=ungiven:/etc/hostname\n' > "$d/k3o-cred.service.d/50-ungiven.conf"
sc daemon-reload
echo "-- 5 LoadCredential after the drop-in: [$(ts k3o-cred.service LoadCredential)]"
clean
rmdir "$d" 2>/dev/null
echo "== done"
