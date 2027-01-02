# SPDX-License-Identifier: Apache-2.0
set -u
U=$XDG_RUNTIME_DIR/systemd/user
mkdir -p "$U"
root=$(mktemp -d /tmp/measuredshare-root.XXXXXX)
mkdir -p "$root/bin" "$root/proc" && cp "$(command -v busybox)" "$root/bin/busybox"
echo "systemd: $(systemctl --version | head -1)"
echo "manager: $(readlink /proc/$(systemctl --user show -p MainPID --value 2>/dev/null || echo self)/ns/mnt 2>/dev/null)"
base=""
probe() {  # name, then lines of the unit's own [Service] and a drop-in's
    local name=$1 own=$2 dropin=$3 exe=/usr/bin/sleep
    case "$own" in *RootDirectory*) exe=/bin/busybox ;; esac
    local args="300"; [ "$exe" = /bin/busybox ] && args="sleep 300"
    printf '[Service]\nType=simple\nExecStart=%s %s\n%b' "$exe" "$args" "$own" > "$U/measuredshare-$name.service"
    rm -rf "$U/measuredshare-$name.service.d"
    if [ -n "$dropin" ]; then mkdir -p "$U/measuredshare-$name.service.d"; printf '[Service]\n%b' "$dropin" > "$U/measuredshare-$name.service.d/50-reset.conf"; fi
    systemctl --user daemon-reload
    systemctl --user start "measuredshare-$name.service" 2>&1
    sleep 1
    local pid; pid=$(systemctl --user show -p MainPID --value "measuredshare-$name.service")
    local ns; ns=$(readlink /proc/$pid/ns/mnt 2>&1)
    local warn; warn=$(journalctl --user -u "measuredshare-$name.service" -n 20 --no-pager -o cat 2>/dev/null | grep -i -E "invalid|ignor|fail" | head -2 | tr '\n' ' ')
    systemctl --user stop "measuredshare-$name.service" 2>/dev/null
    [ -z "$base" ] && base=$ns
    if [ "$ns" = "$base" ]; then v=shared; elif [[ "$ns" == mnt:* ]]; then v=OWN; else v="ERR($ns)"; fi
    printf '%-7s %-28s own: %-45s drop-in: %-24s %s\n' "$v" "$name" "$(printf '%b' "$own" | tr '\n' ' ')" "$(printf '%b' "$dropin" | tr '\n' ' ')" "$warn"
    rm -rf "$U/measuredshare-$name.service" "$U/measuredshare-$name.service.d"
}
probe none "" ""
probe network "PrivateNetwork=yes\n" ""
probe network-mounts-no "PrivateNetwork=yes\nPrivateMounts=no\n" ""
probe network-mounts-reset "PrivateNetwork=yes\nPrivateMounts=no\n" "PrivateMounts=\n"
probe root "RootDirectory=$root\n" ""
probe root-apivfs-no "RootDirectory=$root\nMountAPIVFS=no\n" ""
probe root-apivfs-reset "RootDirectory=$root\nMountAPIVFS=no\n" "MountAPIVFS=\n"
probe system-strict "ProtectSystem=strict\n" ""
probe system-reset "ProtectSystem=strict\n" "ProtectSystem=\n"
probe rwpaths-reset "ReadWritePaths=/tmp\n" "ReadWritePaths=\n"
systemctl --user daemon-reload
rm -rf "$root"
