# SPDX-License-Identifier: Apache-2.0
set -u
export XDG_RUNTIME_DIR=/run/user/$(id -u)
d=$XDG_RUNTIME_DIR/systemd/user
mkdir -p "$d/k3o-cred.service.d"
printf '[Service]\nType=oneshot\nLoadCredential=cluster:/etc/hostname\nExecStart=/usr/bin/bash -c "ls $${CREDENTIALS_DIRECTORY} > %s/k3o-listed"\n' "$XDG_RUNTIME_DIR" > "$d/k3o-cred.service"
systemctl --user daemon-reload
systemctl --user start k3o-cred.service; echo "-- without the drop-in: exit=$? [$(cat $XDG_RUNTIME_DIR/k3o-listed)]"
printf '[Service]\nLoadCredential=\nLoadCredential=ungiven:/etc/hostname\n' > "$d/k3o-cred.service.d/50-ungiven.conf"
systemctl --user daemon-reload
systemctl --user start k3o-cred.service; echo "-- with the drop-in: exit=$? [$(cat $XDG_RUNTIME_DIR/k3o-listed)]"
rm -f "$d/k3o-cred.service.d/50-ungiven.conf" "$d/k3o-cred.service" "$XDG_RUNTIME_DIR/k3o-listed"
rmdir "$d/k3o-cred.service.d"
systemctl --user daemon-reload
echo "== done"
