# systemd-unit

## Summary

The one place a systemd unit is written. Every service atomos runs goes through
it, so the [§12](../../CONTRIBUTING.md#12-the-hardening-maxim) hardening baseline
is applied to all of them without anybody remembering it: a module that wrote
its own unit could forget `NoNewPrivileges`, and a module that calls this one
cannot, because there is no argument for it.

It is a base module with two faces of very different sizes
([§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)). The
configuration does not reach it at all: no field writes a unit of its own.
The modules that run something reach it through Rust, where it can express what a service *is* — how it starts, what it may reach, what it needs to
write, which capabilities and devices it was granted — but never how much of the
baseline it may skip.

It also owns the other two things a unit can have done to it: **enabling** a
unit a package shipped, and **disabling** one a package enabled. Both are a
symbolic link in a `.wants` directory, which is exactly what `systemctl enable`
and `systemctl disable` write. It contributes no build step of its own.

What a package's maintainer script enabled, [`apt`](apt.md#a-plain-package-brings-programs)
takes back after every install (Q-398), but for systemd's own units, which no
module installs and every image keeps as systemd's script enables them:
`getty@tty1.service`, `remote-fs.target` and `systemd-pstore.service`. This
module declares them its own (`package_units`), and they are the list the
package facility keeps (`systemd::OWN`).

## Parameters

None. No field of the configuration writes a unit: a service runs because a
module that needs it -- [dyndns](dyndns.md), [services](services.md), the
[kiosk](kiosk.md) -- describes it, and a port is opened by
[the firewall](firewall.md), never by the unit.

### The interface other modules call

| Function | What it does |
| --- | --- |
| `install(rootfs, &Service)` | Writes the unit through [system-file](system-file.md), in a fixed order so the same description is the same bytes ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)), and links it into each target in `wanted_by` |
| `enable(rootfs, unit, target)` | Links a unit a package shipped, under `/usr/lib/systemd/system`, into `<target>.wants` |
| `boot_critical(rootfs, unit)` | Links a unit -- one of this project's, where `install` wrote it, or else one a package shipped -- into `boot-complete.target.requires`, as `systemctl add-requires` does, and orders it before the target by a drop-in of its own, `10-atomos-boot-check.conf` -- which a unit of `DefaultDependencies=no`, `nftables.service`, needs: a check of the boot's assessment (Q-383, [decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)) -- a version on trial whose such unit does not start is never marked good, and falls back. The same drop-in sets `RestartMode=direct`: a unit that restarts goes straight into its next start, so a failure a restart mends fails neither it nor the target, and it fails -- the fallback started at once where the machine takes updates -- only once it restarts no more. Where the package's unit does not restart by itself, the drop-in gives it `Restart=on-failure`, `RestartSec=5s` and three starts a minute (`CHECK_RESTARTS`); one that does keeps its own. Called by the module that runs a unit its machine's role cannot do without, where it enables it: [updates](updates.md#the-boot-assessment-by-role) lists them |
| `upheld(rootfs, by, unit, because)` | A drop-in of `by`'s own, `10-atomos-upholds.conf`, saying `Upholds=unit`: while `by` is active, systemd starts `unit` whenever it finds it inactive or failed. For a device's unit, the unit started at every appearance of the device -- and again once a stop its going queued has run, though it came back before: a start the device wants (`SYSTEMD_WANTS`) is dropped against that stop, and a `systemctl restart` run from a udev rule runs before systemd has the device. A name no unit has, or a reason of more than one line, is refused. Called by [ingress](ingress.md) for each network's device |
| `alias(rootfs, unit, alias)` | Links a unit a package shipped under another name beside the units, as its `Alias=` asks `systemctl enable` for: the name the bus starts it by. [networkmanager](networkmanager.md) for the dispatcher, [drivers](drivers.md) for the supplicant |
| `disable(rootfs, unit, target)` | Removes that link, and says whether there was one — a unit nothing enabled is not an error |
| `condition(rootfs, &Conditions)` | Replaces the conditions of a unit a package shipped, in a drop-in `<unit>.d/10-atomos.conf`: an empty condition first, which resets every condition the unit had, then each one it is to ask. A caller lists the whole set — there is no way to drop one condition and keep the others by accident |
| `change(rootfs, &Changed)` | Changes what else of a unit a package shipped this image decides, in a drop-in `<unit>.d/<name>.conf`: its description, what it requires (`Requires=`), what it starts after, the command it runs — the package's reset first with an empty `ExecStart=`, since a drop-in's command is otherwise run after it — what runs once that has (`ExecStartPost=`), the credentials systemd reads into its credential directory (`LoadCredential=`), what its processes find in their environment (`Environment=`), and what runs once it reloaded, after the package's own reload (`ExecReload=`) -- nftables' reload filling the firewall's sets again ([threats](threats.md)) -- and the account it runs as in place of the package's (`DynamicUser=no`, `User=`, `Group=`), a package's account by name and never root's -- `chrony-wait` as `_chrony`, who alone beside root opens chrony's socket ([time](time.md)). Every word escaped as a service's are; nothing here can take anything from the unit's confinement |
| `held(rootfs, &Held)` | A ZFS dataset or snapshot mounted for as long as a service needs it (M19.6): `What=` the dataset or `<pool>/<name>@<snapshot>`, `Type=zfs`, `nodev,nosuid` and the options given; bound to the unit that makes what is mounted (`BindsTo=`, `After=`), `StopWhenUnneeded=yes`, none of a mount's default dependencies and stopped at `umount.target`, its directories made root's alone (`DirectoryMode=0700`), `TimeoutSec=10s`, enabled by nothing; says the unit's name, which the service that needs it requires. Mounted by systemd, in the machine's namespace, so that the service needs no power to mount. The [backup](backup.md)'s snapshots and its check's dataset |
| `in_memory(rootfs, path, share, because)` | A file system in memory of its own at `path`, of `share` percent of the machine's memory at most: a tmpfs mount unit, root's until systemd makes a service's directory of it, enabled for the local file systems, its `%` doubled since a unit reads `%` as a specifier (Q-229). The [kiosk](kiosk.md)'s state |
| `bpf(rootfs, path, (uid, gid), because)` | A BPF file system of its own at `path` (decision 0086): a mount unit, `Type=bpf`, `nodev,nosuid,noexec`, mode 0750 and owned by the account and group given, enabled for the local file systems -- what is pinned there is reached by its path, under each pin's mode |
| `dataset(rootfs, &Dataset)` | A ZFS dataset's mount unit (decision 0054): `What=<pool>/<name>`, `Type=zfs`, `nodev,nosuid` and the options given, `Requires=` and `After=` the units it needs — the pool's import, and its key's — and `TimeoutSec=10s` from when it starts, the import before it having waited for the disks; enabled for the local file systems. One that waits for a key is not among them (`DefaultDependencies=no`, stopped at `umount.target`): the keyring that gives the key waits for them. The [storage](storage.md) module's |
| `bound(rootfs, &Bounded)` | Bounds what everything in a slice or a scope may hold together, in a drop-in `<unit>.d/<name>.conf` — `session-.scope.d` for every scope whose name starts so: `MemoryMax=` as a whole share of the machine's memory, which systemd works out on the machine — a build does not know how much it will have — and, for one that may not swap, `MemorySwapMax=0` (Q-229) |

`Service::new(name, description)` starts at the closed end of everything: it
runs as a dynamic user, reaches no network, writes nowhere, is granted nothing
and is pulled in by nothing. A caller then says what the service needs:

| Field | What a caller can say |
| --- | --- |
| `start`, `start_before`, `start_after`, `stop_after` | The program, what runs to completion before it (`ExecStartPre=`), what runs to completion once it is up, before anything ordered after it starts (`ExecStartPost=`) -- the [ssh](ssh.md) host key agent's key added to it, and its public half written -- and what runs after it has ended, however it ended (`ExecStopPost=`): what a run leaves behind let go even where it failed or was stopped -- the [backup](backup.md)'s snapshots |
| `kind` | `Simple`, `Exec`, `Oneshot`, `Standing` (a oneshot that stays active once it has exited, `RemainAfterExit=yes`), `Held` (a standing one that systemd stops once nothing that needs it runs, `StopWhenUnneeded=yes`: what a service holds for another -- the backup's snapshots -- let go as soon as that one has ended, however it ended), `Notify`, or `Forking` (up once the program systemd started has handed itself to a child and exited: the readiness of a daemon with no other way to say it -- `ssh-agent`, which binds its socket before it forks) |
| `user` | `Dynamic`, `Fixed(name)` for an account another module created -- never `root` or `0`, refused -- or `Root(case)`, one of the closed list of cases that cannot run as anybody else (below) |
| `writable` | Paths it may write beside its own directories (`ReadWritePaths=`), each a visible exception to `ProtectSystem=strict` -- for a user of the moment only with `leaves_nothing` (below) |
| `leaves_nothing` | Why a user of the moment that reaches ZFS, or may write a path beside its own directories, makes nothing that outlasts it: one line, written as `X-AtomosLeavesNothing=`, a key systemd reads past -- every key that starts `X-` is the unit's author's own (systemd.unit(5)) -- and the build's audit of the finished image reads. Refused from anybody else |
| `restart` | `Never`, `Always`, `OnFailure`, `Backing(Backoff)` (started again only on the status that asks for it, after waits that double), or `Recovering(Recovery)`: after every failure, after waits that grow from `first` to `last` in `steps` (`RestartSec=`, `RestartSteps=`, `RestartMaxDelaySec=`), and with no start limit (`StartLimitIntervalSec=0`) -- for a daemon a passing fault must not leave stopped for good, a network's Kea and the ingress program's clients' teller. A span that is not one is refused |
| `watchdog` | `WatchdogSec=`: how long a `Notify` service may go without saying it is alive before systemd takes it for hung and restarts it as `restart` says. Refused for any other kind, which says nothing to systemd |
| `stopped` | How it is told to stop, a closed list: `AsAnything` (`SIGTERM`) or `AsAnSshAgent` (`SIGTERM`, which `ssh-agent` answers with status 2 once its socket is gone: `SuccessExitStatus=2`, so a stop asked for is never a failure) |
| `working_directory`, `environment` | `WorkingDirectory=`, one `Environment=` per variable |
| `network` | `None` (a namespace of its own, and no socket at all), `Unix` (a namespace of its own, and the sockets bound to paths, which are reached across it), `Internet`, `Interfaces` (the machine's own namespace, whose interfaces a packet filter is attached to, and no socket at all: decision 0086), `Kernel` (the machine's namespace and netlink alone), or `Link` (the machine's namespace, local sockets, IPv4's and packet sockets: a DHCP server, which answers a client with no address yet on the interface it asked on) |
| `netlink` | Whether it asks the kernel over netlink — an interface's addresses, and each change of them — which adds `AF_NETLINK` to whatever the network allows |
| `credentials` | One `LoadCredential=` each: a name, and the file or socket systemd reads it from into the unit's own credential directory as it starts it — the keyring's socket for a secret the vault holds ([decision 0033](../decisions/0033-the-runtime-vault.md)) |
| `environment` | One `Environment=` each: a variable's name, and a value of one word with no quote, backslash, `$` or `%` in it — never a secret, which a credential is for |
| `capabilities` | A closed list: `BindPrivilegedPort`, `ManageNetwork`, `RawSocket`, `ChangeOwner`, `SwitchUser`, `SetClock`, `OverridePermissions`, `SignalOthers`, `WriteAudit`, `Administer`, `ReachHardware`, `ReadEverything`, `LoadPrograms` — `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_CHOWN`, `CAP_SETUID` with `CAP_SETGID`, `CAP_SYS_TIME`, `CAP_DAC_OVERRIDE`, `CAP_KILL`, `CAP_AUDIT_WRITE`, `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_DAC_READ_SEARCH`, `CAP_BPF` |
| `devices` | A closed list: `Tunnel` (`/dev/net/tun`), `Virtualisation` (`/dev/kvm`), `Tpm` (`/dev/tpmrm0`), `GraphicsCompute` (`/dev/dri/renderD128`), `Zfs` (`/dev/zfs`), `Disks` (`block-sd`, `block-virtblk` and `block-blkext`, read and written: what a ZFS import opens) |
| `refused_calls` | A closed list of the groups of system calls a service is refused by name, beside the baseline's `@system-service`, which allows none of them: `Mount` (`@mount`), for what reaches the network and reads what a remote sends -- the [backup](backup.md)'s endpoint, pull and fetch. Sorted and deduplicated, a `SystemCallFilter=~` line each right after the baseline's, and none unless asked for |
| `directories` | `state`, `cache`, `logs`, `runtime`, `configuration` — systemd makes them with the right owner; and `group_access`, what the members of its group may do, one of a closed list: `None` (the baseline), `Read` -- what the service writes is its group's to read as well, its state and runtime directories 0750, its files under `UMask=0027` in place of the baseline's `0077`, for a service another reads as a member of its group: Kea's leases -- or `RuntimeRequests` -- its runtime directory 0770, where services of other accounts in its group take away the requests it leaves: the threat feeds' fetcher; refused for a user of the moment, whose group is its own |
| `hidden` | Paths it may not reach at all (`InaccessiblePaths=`, each prefixed `-`: one not there yet, as another service's runtime directory before its start, is nothing to hide, where systemd would refuse to start the unit), though the baseline would let it read them: another service's configuration and runtime it has no business with |
| `writable` | Further paths it may write: the escape from `ProtectSystem=strict`, as a list of exceptions visible in the unit |
| `limits` | `MemoryMax=`, `TasksMax=`, `CPUQuota=`, and `TimeoutStartSec=` — a number not nought and `s`, `min`, `h` or `d`, for a oneshot, which systemd otherwise waits for without end; `files`, `LimitNOFILE=` soft and hard alike, refused at or below systemd's own 1024, which it would raise nothing above -- the [ssh](ssh.md) host key agent's, a connection for each of `sshd`'s; and `unswapped`, `MemorySwapMax=0` and `MemoryZSwapMax=0`, for a service whose memory holds a secret a swapped page would leave on a device root reads -- the same agent's key |
| `after`, `wants`, `requires`, `wanted_by` | Ordering and what pulls it in; nothing in `wanted_by` means nothing starts it, which is right for a unit a timer or socket activates |
| `early` | `DefaultDependencies=no`: a unit that runs before the local file systems are mounted, as what they are mounted from has to — a pool's import — ordered by `after` and `before` alone |
| `conditions` | What systemd asks before it starts it, each a condition's directive and what it checks (`Checked`): `Literal(value)`, said as it is, a `%` doubled so that no specifier is read; or `AroundMachineId(before, after)`, a path with the machine's ID between the two, said with systemd's `%m` -- the [journal](journal.md)'s sealing unit asks for no escrow in `/var/log/journal/%m/`. A directive that is no condition, or a value systemd would read otherwise, is refused |
| `standard_error` | `Journal`, or `JournalAndConsole`: what it says on standard error goes to the console as well (`StandardError=journal+console`): a word that has to leave the machine as it is said -- the SHA-256 of the [journal](journal.md)'s escrow. A unit that halts the machine says its reason there in any case |
| `exception` | The one named case that cannot run under the baseline — see below |

Every value a caller gives is written so that systemd reads it back as it was
given, and each directive reads its value its own way: a command's words and an
`Environment=` assignment are unquoted with C escapes resolved, though `$` means
something only in the first; `WorkingDirectory=` takes the rest of its line and
only `%` means anything there; `ReadWritePaths=` and the directories are
unquoted with no C escapes, and a directory's name is split again at a colon.
What a unit file cannot say at all is refused by `install`, naming the service:
a NUL byte in a word or a value, an environment variable that is not a name, a
working directory with a control character or a space at either end, a path
with a control character, a directory's name with a double quote, a
credential's name with a slash or a colon or read from a path that is not
absolute.

The [kiosk](kiosk.md), [dyndns](dyndns.md) and [services](services.md) are
among the callers of `install`. `enable` is called
by [firewall](firewall.md), [ssh](ssh.md), [time](time.md),
[networkmanager](networkmanager.md), [unbound](unbound.md), [kea](kea.md) and
[health](health.md) for the units their packages ship; `harden` by [time](time.md),
[networkmanager](networkmanager.md), [unbound](unbound.md), [kea](kea.md), [ssh](ssh.md),
[drivers](drivers.md) and [health](health.md) for the daemons Debian ships; `timer` by
[storage](storage.md), for each pool's scrub and its error counters' check --
a `.timer` beside a service of atomos's own, on its calendar, spread at random
by `RandomizedDelaySec=`, `Persistent=yes`, enabled for `timers.target` by a
relative link, a part that is empty, more than one line or holds a `%`
refused with nothing written; `disable` by [apt](apt.md) for the timers the
root's packages enable; `condition` and `change` by [ssh](ssh.md), for the unit that
makes the host key and the one that is given it; `bound` by
[memory](memory.md), for every login together and each one. `condition` refuses, naming the unit, a name that is not a unit's, a
directive that is not a condition, a reason that is not one line, and a value
that is empty, has a space at either end, ends in a backslash or holds a
control character; a `%` is doubled, since systemd reads it as a specifier.
`change` refuses a name that is not a unit's or a drop-in's, a reason or a
description that is not one line, a program not named by its path, a word with
a NUL byte, and a credential whose name holds a slash or a colon or whose
source is not an absolute path without a space. `in_memory` refuses what `mount` refuses of
its path and its reason, and a share of memory of none or more than all of
it. `bound` refuses what `change`
refuses of names and reasons, a unit that is neither a slice nor a scope, and
a share of memory of none or more than all of it.

## Prerequisites

It runs after [system-file](system-file.md), because every unit is a system file
and is written through it. A module that installs a unit runs after this one
and after [packages](packages.md), because a service usually runs something a
package put there, and a unit pointing at a path nothing installed fails at
boot rather than at build.

A unit names a user; it does not create one. A fixed user is created by the
module that names it, through [account](account.md). `enable` does not check that
the packaged unit exists: the module that calls it installs the package first.

## Declared ports

None. A unit opens nothing and says nothing about ports. The module whose
service is reached declares its port, and the [firewall](firewall.md) opens it
on exactly the networks the configuration names.

## Hardening

Every unit gets these, whatever the caller asked for:

| Directive | Value | Why |
| --- | --- | --- |
| `NoNewPrivileges` | `yes` | No child can gain rights the parent did not have; the one that makes the others hold |
| `ProtectSystem` | `strict` | The filesystem is read-only except for what the service was given |
| `ProtectHome` | `yes` | |
| `PrivateTmp` | `disconnected` | What it writes to `/tmp` and `/var/tmp` is in a file system in memory of its own — a tenth of the memory, systemd's own bound for one — and gone when it stops; not a directory in the machine's `/tmp`, half of the memory, which one service could fill for everybody (Q-229, [measurement 0052](../measurements/0052-what-a-login-can-take.md)) |
| `TemporaryFileSystem` | `/dev/shm:mode=1777` | The memory it shares between its processes likewise: a `/dev/shm` of its own, a tenth of the memory |
| `ProtectProc`, `ProcSubset` | `invisible`, `pid` | A process table with nothing else in it |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs` | `yes` | The kernel is not the service's business |
| `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | `yes` | `ProtectClock` is left out for a service granted `CAP_WAKE_ALARM`, which it would take away again; the clock's system calls stay outside `@system-service` and its device behind `DevicePolicy=closed` |
| `RestrictSUIDSGID` | `yes` | No setuid binary it drops can be used to climb back out |
| `RemoveIPC`, `RestrictRealtime`, `RestrictNamespaces`, `LockPersonality` | `yes` | |
| `SystemCallArchitectures` | `native` | |
| `SystemCallFilter` | `@system-service` | The set a well-behaved service uses, and nothing beyond it |
| `SystemCallErrorNumber` | `EPERM` | |
| `MemoryDenyWriteExecute` | `yes` | No page is both writable and executable, so nothing the service was talked into downloading becomes something it runs |
| `UMask` | `0077` | What it creates is readable by nobody else |
| `DevicePolicy` | `closed` | The standard pseudo devices — `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` — and what was granted, nothing else; systemd's default lets a unit that granted nothing reach every device |

And these, decided from what the caller described rather than chosen by it,
under a comment in the unit that says atomos decided them:

- `RestrictAddressFamilies` is always written: `none` for a service that reaches
  nothing — empty rather than absent, because an absent directive allows
  everything — and `PrivateNetwork=yes` with it; `AF_UNIX` for one that
  reaches local sockets alone, with `PrivateNetwork=yes` too, as a socket bound
  to a path is reached across a network namespace.
- `CapabilityBoundingSet` is always written, and empty unless something was
  granted; `AmbientCapabilities` appears only for what was. Grants are sorted
  and deduplicated, so one set is never written two ways.
- `DeviceAllow` appears once per device granted, and not at all otherwise,
  under the closed policy every unit has.
- A user of its own, always: `DynamicUser=yes`, or a named service account --
  or root, as one of the cases below, said in a comment above `User=root`
  and `Group=root`.
- **A user of the moment leaves nothing behind.** Its uid is the next
  service's once it stops (`DynamicUser=` in systemd.exec(5)), so what it
  left would be that one's. ZFS gives what it makes to whoever makes it;
  stage 3 of 6004d425 found the runtime vault's directory owned so, and the
  machine halted. A dynamic user that reaches ZFS (`Device::Zfs`) or may
  write a path beside the directories systemd makes for it says why it makes
  nothing that outlasts it -- a **positive declaration**, `leaves_nothing`
  -- and `install` refuses one that does not. As a second guard, and no
  proof, it reads the commands: one that runs `zpool create` or `split`, or
  `zfs create`, `clone` or `receive` -- in its commands, before and after
  them, or in a script of atomos's own the same step wrote -- is refused
  whatever it declares. A script that calls another, or a program that
  makes a dataset through the ioctl, is the declaration's to answer for.
  The build's audit asks the same of every service unit of the finished
  image, whoever wrote it ([below](#what-the-build-asks-of-every-unit)).
- **A session on a console** (`Session`, Q-109), for a service that draws on the
  screen: `PAMName=` with the caller's PAM service, the console as its terminal
  (`TTYPath=/dev/ttyN`, reset, hung up and deallocated around it,
  `StandardInput=tty-fail` with the output in the journal, a `utmp` entry), the
  console's getty made way for (`Conflicts=` and `After=`, and after logins are
  allowed at all), `RuntimeDirectoryMode=0700`, `DeviceAllow=/dev/ttyN rw` —
  the one device it opens itself, because the screen and the input are handed
  over by logind; a policy of the unit's cgroup, which the
  session's processes leave for the scope logind makes for them, so that it
  does not hold for them (Q-154) — and `AF_UNIX AF_NETLINK` added to the socket
  families whatever the network says: a compositor's clients connect locally,
  and udev reports screens and keyboards over netlink. Refused for a
  dynamic user, whose session would be nobody's, for a PAM name that is not one,
  and for a console outside 1 to 63.

**Mounts** (`Mount`, `systemd::mount`, Q-061), the second kind of unit it
writes, because there is no `/etc/fstab` (master prompt D-30): what, where, the
filesystem and its options, under the name systemd insists on —
`escaped_path` is what `systemd-escape --path` makes of the path, and `Where=`
is the path that name says, so a doubled slash or a `.` in it cannot make a
unit systemd refuses. Every mount is `nodev,nosuid` and is enabled for
`local-fs.target`. A mount of a disk waits ten seconds for its device,
counted from udev's coldplug, the earliest a label or a UUID can be linked:
a drop-in for the device orders its job after `systemd-udev-trigger.service`
and gives it `JobRunningTimeoutSec=`. The ordering is what moves the start:
a device job has none of its own, so it runs -- and every timeout on it or
on the mount counts -- from the boot's transaction, before udev runs. On a
machine that came up slowly the mount's `JobTimeoutSec=` ran out 0.9 s
after the coldplug began, and the disk, there all along, was never mounted
(the effect stage, 2026-12-21); a disk's mount has no job timeout of its
own now. A mount of memory may take ten seconds once it runs
(`JobRunningTimeoutSec=`). A relative path, a `..`, something mounted that is not a
device, a `%`, a line break, a space at either end or a backslash at the end —
each of which systemd would read back as something else — and an option with a
comma, a space or nothing in it, are refused.

What is **deliberately absent** ([§12](../../CONTRIBUTING.md#two-directives-decided)):

- **`PrivateDevices`, for every unit but one with a session.** It takes away
  `/dev/net/tun`, which a VPN needs, and the block devices an installer needs.
  Taking every device away and handing some back is a blanket the caller then
  fights; device access is a positive grant instead, visible in the unit. A
  unit with a `session` is the one that has it: its processes leave the unit's
  cgroup for logind's scope, and the device policy with it, so what they may
  open is held in the mount namespace they keep — `PrivateDevices=yes`, the
  console bound in, and for a session that draws `/dev/dri` and `/dev/input`
  (Q-154).
- **A way to run as `root` by asking.** `root` is not a name a caller may
  give; it is a closed list of cases (`Root`), each argued in the module, as
  the exceptions are, and said in the unit -- §12b's "never as root unless
  there is no other way". Root adds ownership and nothing else: the bounding
  set is still the grant, the baseline is whole, and **root opens no socket
  of any family** but one daemon's (below) -- `install` refuses root with a
  network, netlink or a session. systemd takes any process of root's that reaches
  `/run/systemd/private` or D-Bus for an administrator, whatever its
  capabilities, and starts what it asks for outside every confinement; and
  the keyring takes a process of root's in a unit for systemd setting that
  unit's credentials up. And **root signals nobody**: each process a root
  unit runs is the first of a PID namespace of its own (`PrivatePIDs=yes`,
  systemd 257), written by the module for every case and no field. `kill(2)`
  lets a process signal every one whose real or saved uid is its own,
  capability or none -- from root, the keyring, journald and PID 1, which
  takes `SIGINT` for the console's three keys and reboots; in its own
  namespace `kill(-1)` reaches nothing and no other process has a number.
  zfs, zpool and `atomos-pools` need no process but their own and read
  `/proc/self` alone; systemd sets a unit's credentials up before it makes
  the namespace, so the keyring still finds the asker in the unit's cgroup.
  The first process of a PID namespace is given no signal it has no handler
  for, which would change how a service that keeps running is stopped: so
  `install` refuses root of a kind that keeps running (`Simple`, `Exec`,
  `Notify`, `Forking`) -- root runs what runs to its end. A user of the moment and a
  service account of its own share their uid with nobody, so the namespace
  would protect nothing there and is root's alone. The cases:
  - `Root::Storage` -- what makes a pool or a dataset ([storage](storage.md),
    the [backup](backup.md)'s check): ZFS gives a new filesystem's root to
    the uid that makes it, which must be root's, never a uid the next
    service is given.
  - `Root::JournalSealing` -- what makes the journal's sealing key, which
    journald reads and nobody else may ([journal](journal.md#sealed)).
  - `Root::HostKey` -- what keeps the SSH host key sealed to the TPM, on the
    ESP: `systemd-creds` works as root alone.
  - `Root::JournalPresentation` -- what presents the journal's sealing key to
    journald once the clock is trusted and withdraws it before the machine
    stops, each time having journald begin a new file (decision 0255).

  **Root reaches one daemon's socket where the daemon does the unit's work
  for root alone** (§12b, decision 0255): `daemon_socket`, one of a closed
  list (`DaemonSocket`) -- today journald's varlink socket, whose `Rotate`
  and `FlushToVar` systemd 257 answers to root alone. Such a unit reaches
  local sockets and nothing more (`RestrictAddressFamilies=AF_UNIX`,
  `PrivateNetwork=yes`, so no abstract socket of anybody's), and its `/run`
  is an empty directory of its own (`TemporaryFileSystem=/run`) with that
  one socket bound in read-only (`BindReadOnlyPaths=`) and its own runtime
  directory, which systemd binds in after it: neither
  `/run/systemd/private` nor the bus is there to reach. A path socket
  elsewhere in its view, which the baseline leaves read-only rather than
  hidden, the address family alone does not close; a daemon there that
  takes root for an administrator is no case of the list. `install` refuses
  the socket on any unit but one of root's that reaches local sockets and
  runs to its end, and root with a socket in any other shape.

  A service that must own what it leaves and reach a network -- the
  [backup](backup.md)'s restore -- runs as a service account of its own,
  made through [account](account.md).
- **A way to lift a directive.** The exceptions are a closed list of *cases*,
  each writing into the unit what was lifted and why
  ([§15](../../CONTRIBUTING.md#15-exceptions), items 6 and 13). A caller names
  the case, never the directive -- three cases today:
  - `Exception::Browser` (Q-109), each part measured — Chromium does not start
    without it: `MemoryDenyWriteExecute` and `ProcSubset` lifted, because it
    compiles the pages' scripts and reads the processor and the memory from
    `/proc`; `RestrictNamespaces` *narrowed* to `user pid net` rather than
    lifted, the three its sandbox confines each page in; and `chroot` allowed
    beyond `@system-service`, which the sandbox shuts each page out of the file
    system with.
  - `Exception::JournalSealing` (Q-439), measured -- no key is made without
    it: `ProcSubset` lifted for `atomos-journal-seal` alone, because
    `journalctl --setup-keys` reads the boot ID from
    `/proc/sys/kernel/random/boot_id`. Nothing else: `/proc/sys` stays
    read-only to it, and it runs once, to its end, with no socket.
  - `Exception::PacketFilter` (decision 0086): `bpf` allowed beyond
    `@system-service` -- the one call that loads the XDP program, makes its
    maps and attaches it -- and nothing lifted.
  - `Exception::PacketFilterTable` (decision 0086): the same call, for a
    unit with no capability at all that opens the one pinned table its
    group may write and writes it -- the clients that hold a lease -- and
    nothing lifted; a case of its own so that its reason says what it does.

### What the build asks of every unit

The module refuses what it is asked to write; a unit the engine writes by
hand, a package's, and a drop-in over either never pass through it. So the
build's audit of the finished image (`atomos_engine::audit`, §12b) reads
every service unit of the tree -- the one in `/etc/systemd/system` before a
package's of the same name, a masked one or an alias not read, and every
drop-in over it from both directories (the unit's, its prefixes', and
`service.d`), in the order systemd reads them -- and refuses three things:

- a unit whose user is of the moment (`DynamicUser=yes`) that may write a
  path beside its own state, cache, log and runtime directories
  (`ReadWritePaths=`, `BindPaths=`), or open `/dev/zfs` (`DeviceAllow=` of
  it, or of `char-misc`), and says nothing of why it leaves nothing there
  (`X-AtomosLeavesNothing=`);
- a unit of root's -- no `User=`, or `root` or `0` -- given a credential by
  the keyring (`LoadCredential=` from its socket, or the early keyring's)
  that may open a socket of the family `AF_UNIX`, as systemd reads
  `RestrictAddressFamilies=` in full: the keyring would take its own program
  for systemd;
- a unit of root's written for the machine -- its file in
  `/etc/systemd/system` -- in the machine's PID namespace: not
  `PrivatePIDs=yes`, and no line saying why it needs the machine's process
  numbers (`X-AtomosMachinePIDs=`). The engine's three say so: the keyring
  and its early unit read which unit asks them from `/proc/<pid>/cgroup`, by
  the number the kernel gives the asker, and the serial line's password
  agent asks whether the process behind a question is still there; the
  updater's three of root's -- the writer, its starter and the fallback --
  have a namespace of their own. A package's units are the
  package's: Debian runs its own as root by the dozen.

The test layer's unit, `atomos-testd`, is outside the image's tree; it is
root's, and none of the three. The claim `hardening:root_in_its_own_pids`
asks the same of systemd on the running machine, and a unit of root's
written there without either breaks it.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `the_hardening_baseline_is_there_whatever_the_caller_asked_for` | L1 | A plain service, one reaching the network, and one with a capability, a writable path and a named user all carry the baseline |
| `nothing_a_caller_can_say_turns_a_baseline_directive_off` | L1 | Granting paths, capabilities and the network leaves `ProtectSystem=strict` in place |
| `a_service_runs_as_a_user_of_its_own`, `a_named_account_is_rendered_for_a_service_that_owns_files` | L1 | `DynamicUser=yes` by default; `User=` and `Group=` when named, and never both |
| `root_is_one_of_the_cases_argued_here_said_in_the_unit_and_never_a_name` | L1 | Each case writes `User=root` and `Group=root` with its reason above them and `PrivatePIDs=yes`, keeps its bounding set, the baseline and `RestrictAddressFamilies=none`; root with local sockets, the network or netlink refused; root of a kind that keeps running refused; `root`, `0` and `00` as a name refused; a user of the moment given no PID namespace |
| `root_reaches_one_named_socket_of_a_daemon_s_and_nothing_else_of_run` | L1 | A oneshot or standing unit of root's given journald's socket writes `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `TemporaryFileSystem=/run` and `BindReadOnlyPaths=` of the socket, with the reason above them, and the whole baseline; no other unit writes either; root with the socket and another family, netlink or a kind that keeps running refused; the socket on a unit not root's, or root's without local sockets, refused |
| `a_unit_of_roots_written_for_the_machine_runs_in_a_pid_namespace_of_its_own` (engine, `tests/audit.rs`) | L1 | The audit's third rule: a unit of root's in `/etc/systemd/system` without `PrivatePIDs=yes` -- none, `no`, taken back by a later line or a drop-in, or written outside `[Service]` -- or with an empty declaration refused; every way systemd reads yes, the declaration, a drop-in that gives it, a user of the moment, an account and a package's unit let through |
| `a_user_of_the_moment_says_why_it_leaves_nothing_behind` | L1 | A dynamic user that may write a path, or reaches ZFS, refused without `leaves_nothing` and let through with it, the unit saying `X-AtomosLeavesNothing=`; one that makes a dataset refused whatever it says; a declaration from a named account or root, or one that is not a line, refused |
| `a_user_of_the_moment_that_may_leave_something_behind_is_refused`, `a_user_of_the_moment_that_leaves_nothing_behind_is_let_through`, `a_unit_of_roots_that_may_reach_the_keyring_it_is_given_by_is_refused`, `the_finished_image_is_asked_who_its_services_run_as` (engine, `tests/audit.rs`) | L1 | The audit of every unit: a path beside its own directories however it is said -- quoted, continued, bound -- and `/dev/zfs` by path or class refused, from a package's unit and through every kind of drop-in; its own directories, the declaration, a value taken back, a named account, `/etc` over a package's, and a masked unit let through. Root given the keyring's credential refused wherever `AF_UNIX` is left open, as systemd reads every way to say the list, and let through with none of it, or as another user |
| `a_user_of_the_moment_leaves_nothing_behind_it` | L1 | Every command that makes a pool or a dataset refused -- inline however it is joined, before, after, and in a script the step wrote; what makes nothing, a binary, and a script the image was given (not read) let through; root and a named account may write and make |
| `a_service_that_reaches_nothing_gets_a_network_of_its_own`, `what_a_service_may_reach_decides_the_families_it_may_open` | L1 | The three network answers and the address families each one allows; netlink added to them, a service that reaches nothing keeping its network of its own |
| `a_capability_is_granted_positively_and_never_by_default`, `the_same_capabilities_written_two_ways_are_one_grant` | L1 | An empty bounding set written out; grants sorted and deduplicated |
| `a_device_is_something_a_service_asks_for_and_nothing_else_reaches`, `the_same_devices_asked_for_twice_are_one_grant`, `every_device_in_the_list_names_a_path_the_kernel_has` | L1 | `DeviceAllow` only for what was asked, under a closed policy whether anything was or not |
| `a_group_of_system_calls_is_refused_by_name_after_the_baseline_s_and_never_by_default` | L1 | `~@mount` after the baseline's call set when asked for, once however often it is, and no line of it otherwise |
| `a_service_held_for_another_is_stopped_once_nothing_needs_it_and_never_by_default` | L1 | `StopWhenUnneeded=yes` in `[Unit]` for a held service, and never otherwise |
| `a_held_snapshot_is_mounted_while_its_maker_runs_and_needed_and_enabled_by_nothing`, `a_held_mount_that_cannot_be_said_is_refused` | L1 | A held snapshot's and dataset's mount: bound to its maker, stopped when unneeded, root's directories, no `[Install]` and no link; a relative path, a name that is neither a dataset nor a snapshot, a holder that is no unit and an option that is not one refused |
| `systemd_verifies_a_held_snapshot_s_mount_and_the_unit_that_takes_it` | oracle | `systemd-analyze verify` loads the held mount and the standing unit it is bound to |
| `a_browser_is_a_case_with_three_differences_and_one_call_more` | L1 | The browser's case lifts `MemoryDenyWriteExecute` and `ProcSubset`, narrows `RestrictNamespaces` to `user pid net`, adds `chroot` right after the baseline's call set, says so, and every other directive stays |
| `the_journal_s_sealing_is_a_case_with_one_difference_and_no_call_more` | L1 | The journal's sealing case lifts `ProcSubset` alone, says why in the unit, adds no call, and every other directive stays |
| `a_session_on_a_console_is_the_console_s_and_logind_s` | L1 | A session writes its PAM service, its console and everything around it, makes its getty make way, opens only its console of all devices — the render node beside it when granted — and gets `AF_UNIX AF_NETLINK` with whatever its network allows |
| `a_mount_is_named_as_systemd_names_its_path_and_where_matches_it` | L1 | Dashes, a leading dot, characters beyond ASCII, doubled slashes and `.` are named as systemd names them, and `Where=` is the path the name says |
| `a_mount_that_cannot_be_said_is_refused_and_nothing_is_written` | L1 | A relative path, `..`, something that is not a device, `%`, a line break, a trailing space or backslash, and an option with a comma, a space or nothing in it |
| `a_mount_that_cannot_be_written_says_which` | L1 | Where the unit or the device's drop-in would go is taken, and the refusal names the file |
| `systemd_verifies_every_mount_under_the_name_it_insists_on` | oracle | Every name is `systemd-escape --path`'s, and `systemd-analyze verify` loads each unit — it refuses one whose `Where=` is not its name's path. A name with a colon is held to the first and not given to the second, which cannot process such a file at all |
| `a_session_that_cannot_be_said_is_refused` | L1 | A dynamic user, a PAM name with a slash or none at all, console 0 and console 64 are each refused, and nothing is written |
| `everything_a_rich_caller_needs_reaches_the_unit`, `every_kind_restart_and_capability_has_a_name_systemd_knows` | L1 | The rich face reaches the unit, with the names systemd uses — a credential from the keyring's socket among it, and the ceiling on open files and the two bounds on swap |
| `what_runs_once_it_is_up_runs_in_order_after_its_program` | L1 | Each `ExecStartPost=` after `ExecStart=`, in the order given, and a word of one holding a NUL byte refused like any command's |
| `each_way_of_stopping_says_what_its_program_needs_and_nothing_else` | L1 | `AsAnything` writes nothing, `AsAnSshAgent` `SuccessExitStatus=2` alone |
| `the_same_description_renders_the_same_bytes` | L1 | Determinism |
| `a_unit_lands_where_systemd_looks_and_is_enabled_by_a_link`, `installing_twice_ends_in_the_same_state` | L1 | The unit carries the system-file header; the enabling link is relative; a second run is not refused |
| `a_unit_can_be_stopped_from_starting_and_saying_it_was_not_enabled_is_not_an_error` | L1 | `enable` and `disable` make and remove the link |
| `every_awkward_word_is_written_so_that_systemd_cannot_misread_it` | L1 | A specifier, a variable, a space, a quote, a backslash, a lone `;`, a control character and an empty word are each escaped, and a word that needs nothing is left alone |
| `systemd_reads_every_word_the_way_it_was_written` | oracle | The build machine's systemd (`systemd --test`, which loads units without starting anything) reads each of those words back as the word it was |
| `every_awkward_field_is_written_so_that_systemd_cannot_misread_it` | L1 | A working directory, an environment variable, writable paths and directories holding a specifier, a variable, a space, a quote, a backslash, a colon and a control character are each written the way their directive reads them |
| `systemd_reads_every_field_the_way_it_was_written` | oracle | systemd reads each of those back as the value it was, without a warning and without taking a colon for a link |
| `what_a_unit_cannot_say_is_refused_rather_than_misread` | L1 | Each value a unit file has no way to say is refused — a credential's name with a slash, a colon or `..`, one read from a relative path or a path with a space among them — and nothing is written |
| `a_ceiling_on_open_files_that_raises_nothing_is_refused` | L1 | A ceiling on open files at or below systemd's own 1024 is refused, and nothing is written; 1025 is written |
| `systemd_reads_every_unit_shape_without_a_complaint` | oracle | Every kind, restart, capability, device, exception, user -- root in each of its cases among them, and a user of the moment that says `X-AtomosLeavesNothing=` -- and network, and a unit given credentials — one read from a path with a `%` — that asks the kernel over netlink, loads without a warning — an ignored directive would be a service running without it — and `systemd-analyze verify` accepts each unit |
| `a_drop_in_resets_the_conditions_before_it_asks_its_own`, `what_a_drop_in_cannot_say_as_it_was_given_is_refused` | L1 | `condition` writes the reasons, one empty condition, then each condition asked, a `%` doubled; each value a drop-in cannot hold as given is refused, and nothing is written |
| `systemd_reads_exactly_the_conditions_a_drop_in_lays_over_a_unit` | oracle | With Debian's keygen unit beside the drop-in, systemd lists exactly the conditions asked — the first boot gone, the `%` a `%` |
| `a_change_replaces_the_command_rather_than_adding_one`, `a_change_of_one_part_writes_that_part_alone`, `what_a_change_cannot_say_as_it_was_given_is_refused` | L1 | `change` writes the reasons, the description with its `%` doubled, the reset and the new command, what runs after it the credential, the environment and what runs once it reloaded; a change of credentials alone leaves the command alone, and one of the description alone writes no service part; each value it cannot hold as given is refused -- a variable's name that is none, a value of two words, with a `$` or empty -- and nothing is written |
| `a_change_of_its_account_alone_writes_a_service_part_that_runs_as_it`, `an_account_a_drop_in_cannot_run_as_is_refused` | L1 | An account alone writes a service part of `DynamicUser=no`, `User=` and `Group=` it; root's, a name in upper case and none at all are refused, and nothing is written |
| `systemd_reads_a_change_as_it_was_written` | oracle | With Debian's keygen unit beside the drop-in, systemd runs one command where the package ran its own, and then the second — each word the word it was, a space, a quote, an empty word, a `%` and a `$` among them — requires and starts it after what was named, calls it what it was called, and complains about no line, the credential's included |
| `a_slice_is_bounded_by_a_share_of_the_memory_and_swaps_only_where_it_may`, `what_a_bound_cannot_say_is_refused` | L1 | `bound` writes the reasons and the share in the section named for the unit's kind, and the swap's bound only where it may not swap; each value it cannot hold as given is refused, and nothing is written |
| `a_directory_in_memory_of_its_own_is_a_tmpfs_of_a_share_of_the_memory`, `a_directory_in_memory_that_cannot_be_said_is_refused` | L1 | `in_memory` writes a tmpfs mount at the path, its share with the `%` doubled, and enables it; a path that is not absolute, a reason with a `%` and a share of none or more than all are refused, and nothing is written |
| `a_dataset_is_mounted_once_what_it_needs_has_started_and_not_waited_for_before`, `a_dataset_that_cannot_be_said_is_refused` | L1 | `dataset` writes the dataset as what is mounted, `Type=zfs`, what it needs required and waited for, ten seconds from its start and no job timeout, and, waiting for a key, none of a mount's default dependencies; a path that is not absolute, a name that is no `<pool>/<name>`, nothing that imports it, a unit's name that is none, an option of two or none and a reason of two lines are refused, and nothing is written |
| `systemd_verifies_a_dataset_s_mount_and_the_import_it_waits_for` | oracle | `systemd-analyze verify` loads a dataset's mount beside an early import unit with `/dev/zfs`, the disks and a time limit |
| `systemd_reads_a_directory_in_memory_as_a_tmpfs_of_its_share` | oracle | systemd, in test mode, reads it as a tmpfs where it was asked, its options with the share as a share, and complains about no line |
| `a_packet_filter_is_a_case_with_one_call_more_and_nothing_lifted`, `a_packet_filter_s_table_is_a_case_with_the_same_call_and_its_own_reason` | L1 | Each of the two cases adds `bpf` after `@system-service` and says why; nothing else of the baseline moves |
| `a_bpf_file_system_of_its_own_is_its_owner_s_and_runs_nothing` | L1 | `bpf` writes the mount at the path, `Type=bpf`, `nodev,nosuid,noexec,mode=0750` and the owner given, enabled for the local file systems; a relative path and a reason a unit cannot hold are refused, and nothing is written |
| `systemd_reads_a_bpf_file_system_as_its_owner_s` | oracle | systemd, in test mode, reads it as a BPF file system where it was asked, with its options, and complains about no line |
| `systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory` | oracle | systemd, in test mode, reads the drop-in over a slice as a quarter of the memory of the machine it runs on, to the page, and no swap, and complains about no line |

They are in `crates/atomos-modules/tests/systemd.rs`, those of who a
service runs as in `crates/atomos-modules/tests/systemd_users.rs`, and those
of a dataset's and a held mount in
`crates/atomos-modules/tests/systemd_datasets.rs`, those of the closed list
of exceptions in `crates/atomos-modules/tests/systemd_exceptions.rs`,
those of a mount in `crates/atomos-modules/tests/systemd_mounts.rs`, and
those of the XDP program's file system in
`crates/atomos-modules/tests/systemd_ingress.rs`.
They read the unit back, which is level one and proves only that the text is
what was meant -- except the oracles, which ask systemd itself (§7) and run in the
mechanism stage. What the machine does with a unit is claimed by the
expectations of the module that installed it, answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `hardening:confined/<unit>` | L3 | systemd's own measure of what the unit may do, `systemd-analyze security`, held under its ceiling on the running machine (Q-091) |
| `hardening:running/<unit>` | L3 | systemd, asked on the machine, says the unit is active |

For units that `enable` linked, the acceptance boot of the office gateway
example (`crates/atomos-cli/tests/qemu.rs`) waits for `Started ssh.service`,
`Started chrony.service` and `Finished nftables.service` — L4. For units
`disable` unlinked, `hardening:not_periodic/<timer>` for apt's and dpkg's
timers and `manuals:not_periodic/man-db.timer` ask `systemctl is-enabled` on
the machine (L3) -- apt's and dpkg's where the image keeps its package
tooling: where it does not, the timers went with it, and systemd knows no
such unit.

## Pitfalls

- **The command is not run by a shell.** It is a list of words, and each
  reaches the program as written: a `|`, a `$`, a quote or a space inside an
  argument is that character, and nothing a shell would have made of it
  happens. Each word is escaped on its way into `ExecStart=`.
- **The command is an absolute path**, the one the image has. systemd has no
  `PATH` to search here.
- **A service writes nowhere but its state directory.** `ProtectSystem=strict`
  makes the rest of the filesystem read-only and `ProtectHome=yes` hides `/home`;
  its state directory is the one place it may keep anything between boots.
- **A program that compiles while it runs fails under the baseline.** A JVM,
  Node or .NET under `MemoryDenyWriteExecute=yes` fails at its first compiled
  function; the one such program atomos runs, the kiosk's browser, is a named
  case of its own (§15.6, Q-092, Q-109).
- **The network a service on the internet reaches is IPv4, IPv6 and local sockets.**
  Anything that needs another address family — netlink, raw packets — is refused
  by `RestrictAddressFamilies`.
- **A fixed user is a reference, never a declaration.** The module that names
  it makes the account first, through [account](account.md); `root` is a
  case, never a name.

## Example

### Minimal

A service of the operator's own, the unit a short block leads to:
`iperf.service`, written by [services](services.md) through this module
with the whole baseline, its port opened on the one network that reaches it:

```yaml
# notes.atomos.yaml
networks:
  - network: home

services:
  - name: iperf
    package: iperf3
    command: [/usr/bin/iperf3, --server]
    ports: [tcp/5201]
    reachable_from: [home]
```

### Realistic

The same server on the office's gateway, reached from the network it
provides and from no other:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external

dns:
  upstream: [9.9.9.9, 149.112.112.112]

vault:
  unlock: passphrase

services:
  - name: iperf
    package: iperf3
    command: [/usr/bin/iperf3, --server]
    ports: [tcp/5201]
    reachable_from: [private]

acknowledge:
  - warning: state-in-memory
    because: what it keeps is fetched or handed out again at every start
```

## See also

- [services](services.md), [dyndns](dyndns.md), [kiosk](kiosk.md) — modules
  that install a unit through this one
- [account](account.md) — where a fixed user comes from
- [firewall](firewall.md) — where a service's port is opened
- [system-file](system-file.md) — how the unit file itself is written
- [apt](apt.md) — what disables the timers Debian's packages enable
- [Debian's units are Debian's](../build/modules.md#debians-units-are-debians) —
  why a packaged unit is enabled or disabled and never edited
