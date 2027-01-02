# 0339 -- The settings that give a unit a mount namespace of its own

**Date:** 2026-12-24
**Question:** Which `[Service]` settings make systemd 257 start a unit in
a mount namespace of its own? A measured image (roadmap M0.101) opens its
share to a unit's sandbox with `ReadWritePaths=`, which is itself such a
setting. Laid over every `atomos-*` unit, it gave the test daemon, which
has no sandbox, a namespace in which systemd hides every other unit's
credentials. So the claim `ssh:host_key_kept` failed in every measured
machine whose vault is on a pool (block zfsjoin, 2026-12-24). Roadmap
M0.307 opens the share only to a unit that has a namespace already, read
from its settings (`Loaded::in_a_mount_namespace` in
`crates/atomos-engine/src/units.rs`). That reading is held to this
measurement.
**Answer:** **The settings of the "own" rows below each gave the unit a
namespace of its own, and every other setting measured left it in the
manager's. `PrivateUsers=`, `ProtectHostname=`, `ProtectClock=`, and
directories without a root of their own give none. `ProtectProc=`,
`ProcSubset=` and `MountFlags=` gave none under a user's manager, which
cannot apply them; a system manager may, and was not measured. An empty
assignment takes a list back, `RootDirectory=` too, and `PrivateMounts=`
and `MountAPIVFS=` back to their defaults; a switch ignores it, as any
value it cannot parse, and keeps what was said before (section 1b).
`PrivateMounts=no` takes back the namespace `PrivateNetwork=` implies.
The start order of a measured machine's early units is not a shipped
machine's, so its boot times are its own (section 3). And the share is to be bound into a
unit's namespace (`BindPaths=`), not merely kept writable
(`ReadWritePaths=`): only a bind reaches it through a `/run` of the
unit's own (section 2).**

The probes' logs (`probe.log` to `probe5.log`) are not in the repository:
the build machines' own lines in them name the measuring account's home
folder. The scripts that made them lie beside the record.

## Method

systemd's manager of a user was asked to start a unit with each setting
(`systemd-run --user`). The unit printed its mount namespace, which was
compared with the namespace of a unit started with no setting. A manager
of a user adds a user namespace wherever it makes a mount namespace, and
a setting it does not apply to a user's unit reads as "shared" here
though a system manager may apply it (the conclusion names them). The
machine's own systemd cannot be asked by a test
(CONTRIBUTING §7, "A test never reaches the services of the machine it
runs on"), so this was measured once, on a build VM from a checkout of the
tree, and the reading is a table that the unit test
`a_unit_is_in_a_mount_namespace_exactly_where_systemd_puts_it_in_one`
holds row by row.

- **Machines:** atomos-build15 (first table) and atomos-build13 (second),
  Azure Standard_D64ads_v7, AMD EPYC 9V45, 64 vCPU, Debian 13, kernel
  6.12.122+deb13-cloud-amd64, systemd 257 (257.13-1~deb13u1), the version
  the images run.
- **Command, for each row** (`-p` once for each setting of the row):

  ```sh
  systemd-run --user --wait --pipe --quiet --collect -p <setting> readlink /proc/self/ns/mnt
  ```

  A row whose namespace matched the no-setting unit's is "shared". One
  that printed another `mnt:[...]` is "own". `RootDirectory=` was given a
  directory holding only a static busybox: `-p RootDirectory=<dir>
  /bin/busybox readlink /proc/self/ns/mnt`.
- **Logs:** `probe.log`, `probe2.log`, `probe3.log`, `probe4.log` and
  `probe5.log`, made by the scripts
  [probe.sh](0339-the-settings-that-give-a-unit-a-mount-namespace/probe.sh),
  [probe2.sh](0339-the-settings-that-give-a-unit-a-mount-namespace/probe2.sh),
  [probe3.sh](0339-the-settings-that-give-a-unit-a-mount-namespace/probe3.sh),
  [probe4.sh](0339-the-settings-that-give-a-unit-a-mount-namespace/probe4.sh)
  and
  [probe5.sh](0339-the-settings-that-give-a-unit-a-mount-namespace/probe5.sh),
  the lab's as they ran, with a licence line added and probe2.sh's
  busybox root moved from `/srv/work` to `${TMPDIR:-/tmp}`
  (`bash docs/measurements/0339-the-settings-that-give-a-unit-a-mount-namespace/probe.sh`).

## 1. Results

| Setting | Namespace |
| --- | --- |
| (none) | shared, `mnt:[4026531841]` |
| `ProtectSystem=yes`, `=true`, `=full`, `=strict` | own |
| `ProtectSystem=no` | shared |
| `ProtectHome=yes`, `=read-only`, `=tmpfs` | own |
| `ProtectHome=no` | shared |
| `PrivateTmp=yes` | own |
| `PrivateTmp=no` | shared |
| `PrivateDevices=yes` | own |
| `PrivateDevices=no` | shared |
| `PrivateMounts=yes` | own |
| `PrivateMounts=no` | shared |
| `PrivateNetwork=yes` | own |
| `PrivateNetwork=yes` with `PrivateMounts=no` | shared |
| `PrivateNetwork=no` | shared |
| `PrivateIPC=yes` | own |
| `PrivatePIDs=yes` | own |
| `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes` | own |
| `ProtectControlGroups=yes` | own |
| `ProtectKernelTunables=no`, `ProtectControlGroups=no`, `PrivatePIDs=no`, `PrivateIPC=no` | shared |
| `MountAPIVFS=yes` | own |
| `MountAPIVFS=no` | shared |
| `ReadWritePaths=/tmp`, `ReadWritePaths=-/nonexistent`, `ReadWritePaths=-/run/atomos-measurement` | own |
| `ReadWritePaths=/tmp`, then `ReadWritePaths=` | shared |
| `ReadOnlyPaths=/tmp`, `InaccessiblePaths=-/nonexistent`, `ExecPaths=/usr`, `NoExecPaths=/tmp` | own |
| `BindPaths=/tmp:/mnt`, `BindPaths=-/nonexistent:/mnt`, `BindReadOnlyPaths=/tmp:/mnt`, `TemporaryFileSystem=/mnt` | own |
| `RootDirectory=<a directory of its own>` | own |
| `RootDirectory=/`, alone and with `MountAPIVFS=no` | shared |
| `ProtectSystem=yes` with `PrivateMounts=no` | own |
| `ProtectSystem=yes` with `ReadWritePaths=-/nonexistent` | own |
| `PrivateUsers=yes` | shared |
| `ProtectProc=invisible`, `ProtectProc=default`, `ProcSubset=pid`, `ProcSubset=all` | shared |
| `ProtectHostname=yes`, `ProtectClock=yes` | shared |
| `MountFlags=shared`, `=slave`, `=private` | shared |
| `RuntimeDirectory=`, `StateDirectory=` (no root of its own) | shared |
| `NoNewPrivileges=yes`, `RestrictNamespaces=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, `LockPersonality=yes`, `RestrictSUIDSGID=yes`, `RemoveIPC=yes`, `KeyringMode=private`, `SetCredential=`, `LoadCredential=` | shared |
| `DynamicUser=yes` | refused by a user's manager |
| `LogNamespace=` | refused by a user's manager |
| `ProtectSystem=strict`, then `ProtectSystem=` | refused by `systemd-run` ("Invalid ProtectSystem setting"); measured in a unit file, section 1b |
| `PrivateTmp=disconnected`, `ProtectControlGroups=private`, `=strict` | unknown to 257 (they are 258's) |

## 1b. Empty and unparseable values, in unit files

`systemd-run -p` refuses an empty value, so the assignments that take
something back were measured as a module writes them: a unit file under
the user's manager's runtime directory (`$XDG_RUNTIME_DIR/systemd/user`)
with the first setting, and a drop-in beside it (`50-reset.conf`) with
the second. The unit ran `sleep 300`, or the static busybox's in a root
of its own; its main process's namespace (`/proc/<MainPID>/ns/mnt`) was
compared with a unit's with no setting. On atomos-build18 and
atomos-build13, systemd 257.13 (`probe4.log`, `probe5.log`).

| The unit's own setting | The drop-in's | Namespace | systemd said |
| --- | --- | --- | --- |
| `PrivateNetwork=yes` | -- | own | |
| `PrivateNetwork=yes`, `PrivateMounts=no` | -- | shared | |
| `PrivateNetwork=yes`, `PrivateMounts=no` | `PrivateMounts=` | own | |
| `RootDirectory=<root>` | -- | own | |
| `RootDirectory=<root>`, `MountAPIVFS=no` | -- | shared | |
| `RootDirectory=<root>`, `MountAPIVFS=no` | `MountAPIVFS=` | own | |
| `RootDirectory=<root>` | `RootDirectory=` | shared | |
| `PrivateMounts=yes` | `PrivateMounts=` | shared | |
| `MountAPIVFS=yes` | `MountAPIVFS=` | shared | |
| `ProtectSystem=strict` | `ProtectSystem=` | own | "Failed to parse ProtectSystem=, ignoring" |
| `ProtectSystem=strict` | `ProtectSystem=no` | shared | |
| `ProtectHome=yes` | `ProtectHome=` | own | "Failed to parse ..., ignoring" |
| `PrivateTmp=yes`, `PrivateDevices=yes`, `PrivateIPC=yes`, `PrivatePIDs=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `PrivateNetwork=yes`, each alone | the same setting, empty | own | "Failed to parse ..., ignoring" |
| `PrivateTmp=yes` | `PrivateTmp=maybe` | own | "Failed to parse PrivateTmp=maybe, ignoring" |
| `ReadWritePaths=/tmp`, `BindPaths=/tmp:/mnt`, `TemporaryFileSystem=/mnt`, each alone | the same setting, empty | shared | |

So systemd 257 reads three kinds of assignment. A switch takes a yes or
a no and ignores any other value -- the empty one too -- leaving the
assignment before it in force. `PrivateMounts=` and `MountAPIVFS=`,
which have a default of their own, go back to it on an empty value. A
list, and `RootDirectory=`, are emptied by an empty value. The reading
(`Loaded::switched`) follows the three, and the unit test holds each row.

## 2. Opening the share: `ReadWritePaths=` against `BindPaths=`

A unit whose namespace mounts a file system of its own on `/run`
(`TemporaryFileSystem=/run`, as atomos's units of updates do) no longer
sees the machine's share at its path. `ReadWritePaths=-<path>` then finds
nothing to keep writable, and the unit's counters are lost.
`BindPaths=-<path>` binds the machine's directory in whatever the
namespace made of `/run`. A directory under the user's runtime directory,
mode 1777, stood for the share; each unit wrote one file into it
(`sh -c 'echo x > <share>/f'`), on atomos-build3, the same systemd:

| The unit's own settings | `ReadWritePaths=-<share>` | `BindPaths=-<share>` |
| --- | --- | --- |
| none | wrote | wrote |
| `ProtectSystem=strict` | wrote | wrote |
| `TemporaryFileSystem=/run` | refused: directory nonexistent | wrote |
| `ProtectSystem=strict`, `TemporaryFileSystem=/run` | refused: directory nonexistent | wrote |
| `InaccessiblePaths=<runtime directory>` | refused: permission denied | refused: permission denied |
| `ReadOnlyPaths=/run` | wrote | wrote |

A share that is not there (a machine started without one) is passed over
by the `-` of either: the unit starts (`BindPaths=-<missing>` with
`ProtectSystem=strict`, exit 0). A unit that makes the share's place
inaccessible keeps it so. Log: `probe3.log`.

## 3. The other settings a measured image lays

- **`Environment=LLVM_PROFILE_FILE=`**, in every atomos unit, system and
  user, names the record. It adds one variable to the unit's environment
  and to what its programs start, and changes no sandbox.
- **`After=run-atomos\x2dmeasurement.mount`**, in every atomos unit, is
  the one that changes an order. A unit with the default dependencies
  starts after `local-fs.target`, which the share's mount comes before:
  for it nothing moves. A unit without them (`DefaultDependencies=no`,
  as the early key's and the mounts' units of `atomos-modules`) waits for
  the share's device and its mount. The mount names its device
  (`What=/dev/pmem0`), so systemd orders it after `dev-pmem0.device` and
  binds it to that unit. In a measured machine the device is there from
  the first moment: the initramfs mounted it. In a measured image
  started without a share, which the coverage stage never boots, every
  such unit would wait for the device's start job until it times out
  (90 s by default).
- **So a measured machine does not start in a shipped machine's order,**
  and these figures of a measured image are its own, never quoted as a
  shipped machine's:
  - **boot times above all:** the time to `local-fs.target`, to
    `sysinit.target`, to the first claim answered and to a login, and
    every interval `systemd-analyze` or the journal gives between early
    units -- on top of the counters' own cost in every measured program;
  - the order the early units start in and what they find when they do:
    the vault's opening, the pools' import and the early key, and any
    claim or timeout that reads a moment of that order (a unit's
    `ActiveEnterTimestamp`, a wait bounded in time from the boot);
  - the processor time and memory of the boot's first seconds.

  The code a measured machine runs is counted all the same: the order
  changes when a unit starts, not what it runs.
- **The remedy is roadmap M0.311:** the share mounted for the system
  before systemd starts, by the first program or by `atomos-init`. Then
  no mount unit, no `After=` and no wait for a device remain, and a
  measured machine starts in a shipped machine's order.

## Conclusion

- `in_a_mount_namespace` reads a unit as in a namespace of its own where
  a setting of the "own" rows says so. It also does so for three settings
  that a user's manager could not measure, because each one mounts in
  the unit's namespace or implies a setting that does: `DynamicUser=yes`
  (systemd.exec(5): it implies `ProtectSystem=strict`), `RootImage=`, and
  the images and directories a unit mounts (`MountImages=`,
  `ExtensionImages=`, `ExtensionDirectories=`).
- **Where the reading may say "none" though systemd makes one:**
  `ProtectProc=`, `ProcSubset=` and `MountFlags=slave` or `=private`
  under a system manager, which this measurement could not reach, and
  settings no atomos unit uses (`NetworkNamespacePath=`,
  `IPCNamespacePath=`, `LogNamespace=`). This error is safe. Such a unit
  is told nothing of the share. Its namespace leaves `/run` writable and
  receives the machine's mounts, the share among them, since the unit
  starts after the share is mounted. An error the other way would
  recreate the defect, so no setting is in the reading that was not
  measured, or documented, to make a namespace. The unit test's rows for
  these three settings hold this safe reading, not a measured answer.
- The share is bound into each such unit's namespace (`BindPaths=-`,
  section 2), so that a unit with a `/run` of its own keeps its counters
  too.
- The relation over every example's every machine
  (`a_measured_image_of_every_example_machine_keeps_each_unit_s_mount_namespace_as_it_is`,
  `atomos-modules`) holds that laying a measured image's files over the
  image puts the same units in a namespace as before.
