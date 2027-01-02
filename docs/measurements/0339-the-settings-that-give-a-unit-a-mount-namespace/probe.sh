# SPDX-License-Identifier: Apache-2.0
set -u
run() { systemd-run --user --wait --pipe --quiet --collect "$@" readlink /proc/self/ns/mnt 2>&1 | tr '\n' ' '; }
base=$(run)
echo "systemd: $(systemctl --version | head -1)"
echo "manager-less baseline: $base  own: $(readlink /proc/self/ns/mnt)"
while IFS= read -r line; do
  [ -z "$line" ] && continue
  args=()
  for p in $line; do args+=(-p "$p"); done
  got=$(run "${args[@]}")
  if [ "$got" = "$base" ]; then v=shared; elif [[ "$got" == mnt:* ]]; then v=OWN; else v="ERR($got)"; fi
  printf '%-8s %s\n' "$v" "$line"
done <<'LIST'
ProtectSystem=yes
ProtectSystem=full
ProtectSystem=strict
ProtectSystem=no
ProtectSystem=strict ProtectSystem=
ProtectHome=yes
ProtectHome=read-only
ProtectHome=tmpfs
PrivateTmp=yes
PrivateTmp=disconnected
PrivateDevices=yes
PrivateMounts=yes
PrivateMounts=no
PrivateNetwork=yes
PrivateNetwork=yes PrivateMounts=no
PrivateIPC=yes
PrivatePIDs=yes
PrivateUsers=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectControlGroups=private
ProtectControlGroups=strict
ProtectProc=invisible
ProtectProc=default
ProcSubset=pid
ProcSubset=all
ProtectHostname=yes
ProtectClock=yes
ReadWritePaths=/tmp
ReadWritePaths=-/nonexistent
ReadWritePaths=/tmp ReadWritePaths=
ReadOnlyPaths=/tmp
InaccessiblePaths=-/nonexistent
ExecPaths=/usr
NoExecPaths=/tmp
BindPaths=/tmp:/mnt
BindReadOnlyPaths=/tmp:/mnt
TemporaryFileSystem=/mnt
MountFlags=shared
MountFlags=slave
MountFlags=private
RootDirectory=/
RootDirectory=/ MountAPIVFS=no
MountAPIVFS=yes
RuntimeDirectory=atomos-probe
StateDirectory=atomos-probe
DynamicUser=yes
LogNamespace=probe
NoNewPrivileges=yes
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
LockPersonality=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
KeyringMode=private
SetCredential=a:b
LoadCredential=h:/etc/hostname
ProtectSystem=yes ReadWritePaths=-/nonexistent
LIST
