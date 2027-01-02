# SPDX-License-Identifier: Apache-2.0
set -u
run() { systemd-run --user --wait --pipe --quiet --collect "$@" 2>&1 | tr '\n' ' '; }
base=$(run readlink /proc/self/ns/mnt)
root=$(mktemp -d "${TMPDIR:-/tmp}/measuredshare-root.XXXXXX")
mkdir -p "$root/bin" "$root/proc" && cp "$(command -v busybox)" "$root/bin/busybox"
file "$root/bin/busybox" | cut -c1-120
echo "base $base"
echo "RootDirectory=<own root>: $(run -p RootDirectory=$root /bin/busybox readlink /proc/self/ns/mnt)"
for line in "ProtectSystem=yes PrivateMounts=no" "ReadWritePaths=-/run/atomos-measurement" "PrivateTmp=no" "PrivateNetwork=no" "MountAPIVFS=no" "ProtectKernelTunables=no" "ProtectControlGroups=no" "PrivateDevices=no" "PrivatePIDs=no" "PrivateIPC=no" "ProtectSystem=true" "ProtectHome=no" "BindPaths=-/nonexistent:/mnt"; do
  args=(); for p in $line; do args+=(-p "$p"); done
  got=$(run "${args[@]}" readlink /proc/self/ns/mnt)
  if [ "$got" = "$base" ]; then v=shared; elif [[ "$got" == mnt:* ]]; then v=OWN; else v="ERR($got)"; fi
  printf '%-8s %s\n' "$v" "$line"
done
rm -rf "$root"
