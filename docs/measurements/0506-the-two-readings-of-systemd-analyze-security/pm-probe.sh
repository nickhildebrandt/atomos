# SPDX-License-Identifier: Apache-2.0
set -u
sudo -n true || { echo NOSUDO; exit 3; }
d=$(mktemp -d)
mkdir -p $d/etc/systemd/system
row() { python3 -c 'import json,sys
for t in sys.stdin:
  t=t.strip()
  if not t.startswith("["): continue
  for r in json.loads(t):
    if r["json_field"] in ("PrivateMounts",): print(r["json_field"], r["badness"])'; }
i=0
for props in "" "PrivateTmp=yes" "PrivateMounts=no PrivateTmp=yes" "PrivateMounts=no" "PrivateMounts=yes" "ProtectSystem=full"; do
  i=$((i+1)); u=atomos-pmprobe-$i
  args=(); text="[Service]\nExecStart=/usr/bin/sleep 60\n"
  for p in $props; do args+=(-p "$p"); text="$text$p\n"; done
  printf "$text" > $d/etc/systemd/system/$u.service
  sudo -n timeout 30 systemd-run --quiet --unit=$u "${args[@]}" /usr/bin/sleep 60
  sleep 1
  on=$(SYSTEMD_ANALYZE_DEBUG=1 timeout 30 systemd-analyze security --no-pager --json=short $u.service | row)
  off=$(SYSTEMD_ANALYZE_DEBUG=1 timeout 30 systemd-analyze security --offline=true --root=$d --no-pager --json=short $u.service | row)
  echo "[$props] running: $on offline: $off"
  sudo -n systemctl stop $u.service
done
rm -r "$d"
systemd-analyze --version | head -1
