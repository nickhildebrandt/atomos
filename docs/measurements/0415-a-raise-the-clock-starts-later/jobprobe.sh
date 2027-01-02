# SPDX-License-Identifier: Apache-2.0
set -u
run=${XDG_RUNTIME_DIR:?}/systemd/user
mkdir -p "$run"
cat > "$run/jpx-slow.service" <<EOF
[Unit]
Description=stand-in of a unit that waits
[Service]
Type=oneshot
ExecStart=/bin/sleep 3
EOF
cat > "$run/jpx-after.service" <<EOF
[Unit]
Description=stand-in ordered after it
After=jpx-slow.service
[Service]
Type=oneshot
ExecStart=/bin/true
EOF
systemctl --user daemon-reload
echo "== none queued"
echo "list-jobs: [$(systemctl --user list-jobs --no-legend jpx-after.service)]"
echo "Job: [$(systemctl --user show -P Job jpx-after.service)]"
systemctl --user start --no-block jpx-slow.service jpx-after.service
sleep 0.5
echo "== queued behind the slow one"
echo "state: $(systemctl --user show -P ActiveState jpx-after.service)"
echo "list-jobs: [$(systemctl --user list-jobs --no-legend jpx-after.service)]"
echo "Job: [$(systemctl --user show -P Job jpx-after.service)]"
sleep 4
echo "== done"
echo "state: $(systemctl --user show -P ActiveState jpx-after.service)"
echo "list-jobs: [$(systemctl --user list-jobs --no-legend jpx-after.service)]"
echo "Job: [$(systemctl --user show -P Job jpx-after.service)]"
rm -f "$run/jpx-slow.service" "$run/jpx-after.service"
systemctl --user daemon-reload
