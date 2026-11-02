# systemd-unit

## Summary

The one place a systemd unit is written. Every service atomos runs goes through
it, so the [§12](../../CONTRIBUTING.md#12-the-hardening-maxim) hardening baseline
is applied to all of them without anybody remembering it: a module that wrote
its own unit could forget `NoNewPrivileges`, and a module that calls this one
cannot, because there is no argument for it.

It is a base module with two faces of very different sizes
([§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)). The
configuration reaches it only through the [`apps`](apps.md) block, which
says five or six things. Other modules reach it through Rust, where it can
express what a service *is* — how it starts, what it may reach, what it needs to
write, which capabilities and devices it was granted — but never how much of the
baseline it may skip.

It also owns the other two things a unit can have done to it: **enabling** a
unit a package shipped, and **disabling** one a package enabled. Both are a
symbolic link in a `.wants` directory, which is exactly what `systemctl enable`
and `systemctl disable` write. It contributes no build step of its own.

## Parameters

None directly. The fields that lead here are the `apps` block's
([the schema](../schema/README.md#apps-say-what-they-are-not-how-they-are-hardened)),
and this is what each becomes in the unit:

| Field | Type | Default | Required | In the unit |
| --- | --- | --- | --- | --- |
| `apps.name` | a [name](../schema/rules.md#names) | — | yes | The file `/etc/systemd/system/<name>.service` |
| `apps.description` | string | — | yes | `Description=` |
| `apps.command` | a [program to run](../schema/rules.md#values): a list, the program by its absolute path, then each argument | — | yes | `ExecStart=`, each word escaped so systemd reads it back as itself; no shell |
| `apps.isolated` | boolean | none — it must be written | yes | `true`: `PrivateNetwork=yes` and `RestrictAddressFamilies=none`. `false`: `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| `apps.state` | boolean | `false` | no | `true`: `StateDirectory=<name>`, which is `/var/lib/<name>`, made and owned by systemd |
| `apps.user` | the name of a service user under `users` | none | no | Absent: `DynamicUser=yes`. Named: `User=` and `Group=` with that name |

Every service the block declares is also `Type=simple`, `Restart=on-failure`,
and wanted by `multi-user.target`, through a relative link
`multi-user.target.wants/<name>.service -> ../<name>.service`.

`apps.reachable_from` does not reach the unit at all, and `apps.port`
reaches it in one way only: a port below 1024 grants `CAP_NET_BIND_SERVICE`,
the one capability such a service demonstrably needs. The firewall opens a
port, not a service, so both go to [the firewall](firewall.md), and the unit
says nothing about where it may be reached from.

### The interface other modules call

| Function | What it does |
| --- | --- |
| `install(rootfs, &Service)` | Writes the unit through [system-file](system-file.md), in a fixed order so the same description is the same bytes ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)), and links it into each target in `wanted_by` |
| `enable(rootfs, unit, target)` | Links a unit a package shipped, under `/usr/lib/systemd/system`, into `<target>.wants` |
| `disable(rootfs, unit, target)` | Removes that link, and says whether there was one — a unit nothing enabled is not an error |
| `condition(rootfs, &Conditions)` | Replaces the conditions of a unit a package shipped, in a drop-in `<unit>.d/10-atomos.conf`: an empty condition first, which resets every condition the unit had, then each one it is to ask. A caller lists the whole set — there is no way to drop one condition and keep the others by accident |
| `change(rootfs, &Changed)` | Changes what else of a unit a package shipped this image decides, in a drop-in `<unit>.d/<name>.conf`: its description, what it requires (`Requires=`), what it starts after, the command it runs — the package's reset first with an empty `ExecStart=`, since a drop-in's command is otherwise run after it — what runs once that has (`ExecStartPost=`), the credentials systemd reads into its credential directory (`LoadCredential=`), and what its processes find in their environment (`Environment=`). Every word escaped as a service's are; nothing here can take anything from the unit's confinement |
| `in_memory(rootfs, path, share, because)` | A file system in memory of its own at `path`, of `share` percent of the machine's memory at most: a tmpfs mount unit, root's until systemd makes a service's directory of it, enabled for the local file systems, its `%` doubled since a unit reads `%` as a specifier (Q-229). The [kiosk](kiosk.md)'s state |
| `bound(rootfs, &Bounded)` | Bounds what everything in a slice or a scope may hold together, in a drop-in `<unit>.d/<name>.conf` — `session-.scope.d` for every scope whose name starts so: `MemoryMax=` as a whole share of the machine's memory, which systemd works out on the machine — a build does not know how much it will have — and, for one that may not swap, `MemorySwapMax=0` (Q-229) |

`Service::new(name, description)` starts at the closed end of everything: it
runs as a dynamic user, reaches no network, writes nowhere, is granted nothing
and is pulled in by nothing. A caller then says what the service needs:

| Field | What a caller can say |
| --- | --- |
| `start`, `start_before` | The program, and what runs to completion before it (`ExecStartPre=`) |
| `kind` | `Simple`, `Exec`, `Oneshot` or `Notify` |
| `user` | `Dynamic`, or `Fixed(name)` for an account another module created. There is no `root` |
| `restart` | `Never`, `Always` or `OnFailure` |
| `working_directory`, `environment` | `WorkingDirectory=`, one `Environment=` per variable |
| `network` | `None` (a namespace of its own, and no socket at all), `Unix` (a namespace of its own, and the sockets bound to paths, which are reached across it) or `Internet` |
| `netlink` | Whether it asks the kernel over netlink — an interface's addresses, and each change of them — which adds `AF_NETLINK` to whatever the network allows |
| `credentials` | One `LoadCredential=` each: a name, and the file or socket systemd reads it from into the unit's own credential directory as it starts it — the keyring's socket for a secret the vault holds ([decision 0033](../decisions/0033-the-runtime-vault.md)) |
| `environment` | One `Environment=` each: a variable's name, and a value of one word with no quote, backslash, `$` or `%` in it — never a secret, which a credential is for |
| `capabilities` | A closed list: `BindPrivilegedPort`, `ManageNetwork`, `RawSocket`, `ChangeOwner`, `SwitchUser`, `SetClock`, `OverridePermissions`, `SignalOthers`, `WriteAudit`, `Administer`, `ChangeRoot`, `NarrowCapabilities`, `FileCapabilities`, `ActAsOwner`, `KeepSetId`, `TraceProcesses`, `ReachHardware` — `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_CHOWN`, `CAP_SETUID` with `CAP_SETGID`, `CAP_SYS_TIME`, `CAP_DAC_OVERRIDE`, `CAP_KILL`, `CAP_AUDIT_WRITE`, `CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_SETPCAP`, `CAP_SETFCAP`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SYS_PTRACE`, `CAP_SYS_RAWIO` |
| `devices` | A closed list: `Tunnel` (`/dev/net/tun`), `Virtualisation` (`/dev/kvm`), `Tpm` (`/dev/tpmrm0`), `GraphicsCompute` (`/dev/dri/renderD128`) |
| `directories` | `state`, `cache`, `logs`, `runtime`, `configuration` — systemd makes them with the right owner |
| `writable` | Further paths it may write: the escape from `ProtectSystem=strict`, as a list of exceptions visible in the unit |
| `limits` | `MemoryMax=`, `TasksMax=`, `CPUQuota=` |
| `after`, `wants`, `requires`, `wanted_by` | Ordering and what pulls it in; nothing in `wanted_by` means nothing starts it, which is right for a unit a timer or socket activates |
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

The `apps` block, the [kiosk](kiosk.md), [dyndns](dyndns.md) and
[postgres](postgres.md) are the callers of `install`. `enable` is called
by [firewall](firewall.md), [ssh](ssh.md), [time](time.md),
[networkmanager](networkmanager.md), [dnsmasq](dnsmasq.md) and
[health](health.md) for the units their packages ship; `harden` by [time](time.md),
[networkmanager](networkmanager.md), [dnsmasq](dnsmasq.md), [ssh](ssh.md),
[drivers](drivers.md), [caddy](caddy.md), [containers](containers.md) and
[health](health.md) for the daemons Debian ships; `timer` by
[storage](storage.md), for each pool's scrub and its error counters' check --
a `.timer` beside a service of atomos's own, on its calendar, spread at random
by `RandomizedDelaySec=`, `Persistent=yes`, enabled for `timers.target` by a
relative link, a part that is empty, more than one line or holds a `%`
refused with nothing written; `disable` by [apt](apt.md) and [manuals](manuals.md) for timers a
package enabled; `condition` and `change` by [ssh](ssh.md), for the unit that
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
and is written through it. `apps` runs after this module and after
[packages](packages.md), because a service usually runs something a package put
there, and a unit pointing at a path nothing installed fails at boot rather than
at build.

A unit names a user; it does not create one. A named `apps.user` is created
by [users](users.md) through [account](account.md). `enable` does not check that
the packaged unit exists: the module that calls it installs the package first.

## Declared ports

None. A unit opens nothing and says nothing about ports. A service that should
be reached says so with `apps.port` and `apps.reachable_from`, and the
[firewall](firewall.md) opens that port, for TCP, on exactly the networks named.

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
| `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | `yes` | |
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
- A user of its own, always: `DynamicUser=yes`, or a named service account.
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
unit systemd refuses. Every mount is `nodev,nosuid`, waits ten seconds for its
device (`JobTimeoutSec=`) and has the device waited for no longer
(`JobRunningTimeoutSec=` in a drop-in for the device), and is enabled for
`local-fs.target`. A relative path, a `..`, something mounted that is not a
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
- **A way to run as `root`.** There is no variant for it. A service that needs
  root is a design conversation, not a field.
- **A way to lift a directive.** The exceptions are a closed list of *cases*,
  each writing into the unit what was lifted and why
  ([§15](../../CONTRIBUTING.md#15-exceptions), item 6). A caller names the case,
  never the directive:
  - `Exception::JustInTime(Runtime)` for a Java virtual machine, a JavaScript
    engine or the .NET runtime, which lifts `MemoryDenyWriteExecute` and nothing
    else;
  - `Exception::Browser` (Q-109), each part measured — Chromium does not start
    without it: `MemoryDenyWriteExecute` and `ProcSubset` lifted, because it
    compiles the pages' scripts and reads the processor and the memory from
    `/proc`; `RestrictNamespaces` *narrowed* to `user pid net` rather than
    lifted, the three its sandbox confines each page in; and `chroot` allowed
    beyond `@system-service`, which the sandbox shuts each page out of the file
    system with.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `the_hardening_baseline_is_there_whatever_the_caller_asked_for` | L1 | A plain service, one reaching the network, and one with a capability, a writable path and a named user all carry the baseline |
| `nothing_a_caller_can_say_turns_a_baseline_directive_off` | L1 | Granting paths, capabilities and the network leaves `ProtectSystem=strict` in place |
| `a_service_runs_as_a_user_of_its_own`, `a_named_account_is_rendered_for_a_service_that_owns_files` | L1 | `DynamicUser=yes` by default; `User=` and `Group=` when named, and never both |
| `a_service_that_reaches_nothing_gets_a_network_of_its_own`, `what_a_service_may_reach_decides_the_families_it_may_open` | L1 | The three network answers and the address families each one allows; netlink added to them, a service that reaches nothing keeping its network of its own |
| `a_capability_is_granted_positively_and_never_by_default`, `the_same_capabilities_written_two_ways_are_one_grant` | L1 | An empty bounding set written out; grants sorted and deduplicated |
| `a_device_is_something_a_service_asks_for_and_nothing_else_reaches`, `the_same_devices_asked_for_twice_are_one_grant`, `every_device_in_the_list_names_a_path_the_kernel_has` | L1 | `DeviceAllow` only for what was asked, under a closed policy whether anything was or not |
| `a_runtime_that_compiles_while_it_runs_is_a_named_case_rather_than_a_field` | L1 | Each runtime lifts `MemoryDenyWriteExecute` only, the unit says so, and every other line of the baseline stays |
| `a_browser_is_a_case_with_three_differences_and_one_call_more` | L1 | The browser's case lifts `MemoryDenyWriteExecute` and `ProcSubset`, narrows `RestrictNamespaces` to `user pid net`, adds `chroot` right after the baseline's call set, says so, and every other directive stays |
| `a_session_on_a_console_is_the_console_s_and_logind_s` | L1 | A session writes its PAM service, its console and everything around it, makes its getty make way, opens only its console of all devices — the render node beside it when granted — and gets `AF_UNIX AF_NETLINK` with whatever its network allows |
| `a_mount_is_named_as_systemd_names_its_path_and_where_matches_it` | L1 | Dashes, a leading dot, characters beyond ASCII, doubled slashes and `.` are named as systemd names them, and `Where=` is the path the name says |
| `a_mount_that_cannot_be_said_is_refused_and_nothing_is_written` | L1 | A relative path, `..`, something that is not a device, `%`, a line break, a trailing space or backslash, and an option with a comma, a space or nothing in it |
| `a_mount_that_cannot_be_written_says_which` | L1 | Where the unit or the device's drop-in would go is taken, and the refusal names the file |
| `systemd_verifies_every_mount_under_the_name_it_insists_on` | oracle | Every name is `systemd-escape --path`'s, and `systemd-analyze verify` loads each unit — it refuses one whose `Where=` is not its name's path. A name with a colon is held to the first and not given to the second, which cannot process such a file at all |
| `a_session_that_cannot_be_said_is_refused` | L1 | A dynamic user, a PAM name with a slash or none at all, console 0 and console 64 are each refused, and nothing is written |
| `everything_a_rich_caller_needs_reaches_the_unit`, `every_kind_restart_and_capability_has_a_name_systemd_knows` | L1 | The rich face reaches the unit, with the names systemd uses — a credential from the keyring's socket among it |
| `the_same_description_renders_the_same_bytes` | L1 | Determinism |
| `a_unit_lands_where_systemd_looks_and_is_enabled_by_a_link`, `installing_twice_ends_in_the_same_state` | L1 | The unit carries the system-file header; the enabling link is relative; a second run is not refused |
| `a_unit_can_be_stopped_from_starting_and_saying_it_was_not_enabled_is_not_an_error` | L1 | `enable` and `disable` make and remove the link |
| `every_awkward_word_is_written_so_that_systemd_cannot_misread_it` | L1 | A specifier, a variable, a space, a quote, a backslash, a lone `;`, a control character and an empty word are each escaped, and a word that needs nothing is left alone |
| `systemd_reads_every_word_the_way_it_was_written` | oracle | The build machine's systemd (`systemd --test`, which loads units without starting anything) reads each of those words back as the word it was |
| `every_awkward_field_is_written_so_that_systemd_cannot_misread_it` | L1 | A working directory, an environment variable, writable paths and directories holding a specifier, a variable, a space, a quote, a backslash, a colon and a control character are each written the way their directive reads them |
| `systemd_reads_every_field_the_way_it_was_written` | oracle | systemd reads each of those back as the value it was, without a warning and without taking a colon for a link |
| `what_a_unit_cannot_say_is_refused_rather_than_misread` | L1 | Each value a unit file has no way to say is refused — a credential's name with a slash, a colon or `..`, one read from a relative path or a path with a space among them — and nothing is written |
| `systemd_reads_every_unit_shape_without_a_complaint` | oracle | Every kind, restart, capability, device, exception, user and network, and a unit given credentials — one read from a path with a `%` — that asks the kernel over netlink, loads without a warning — an ignored directive would be a service running without it — and `systemd-analyze verify` accepts each unit |
| `a_drop_in_resets_the_conditions_before_it_asks_its_own`, `what_a_drop_in_cannot_say_as_it_was_given_is_refused` | L1 | `condition` writes the reasons, one empty condition, then each condition asked, a `%` doubled; each value a drop-in cannot hold as given is refused, and nothing is written |
| `systemd_reads_exactly_the_conditions_a_drop_in_lays_over_a_unit` | oracle | With Debian's keygen unit beside the drop-in, systemd lists exactly the conditions asked — the first boot gone, the `%` a `%` |
| `a_change_replaces_the_command_rather_than_adding_one`, `a_change_of_one_part_writes_that_part_alone`, `what_a_change_cannot_say_as_it_was_given_is_refused` | L1 | `change` writes the reasons, the description with its `%` doubled, the reset and the new command, what runs after it the credential and the environment; a change of credentials alone leaves the command alone, and one of the description alone writes no service part; each value it cannot hold as given is refused -- a variable's name that is none, a value of two words, with a `$` or empty -- and nothing is written |
| `systemd_reads_a_change_as_it_was_written` | oracle | With Debian's keygen unit beside the drop-in, systemd runs one command where the package ran its own, and then the second — each word the word it was, a space, a quote, an empty word, a `%` and a `$` among them — requires and starts it after what was named, calls it what it was called, and complains about no line, the credential's included |
| `a_slice_is_bounded_by_a_share_of_the_memory_and_swaps_only_where_it_may`, `what_a_bound_cannot_say_is_refused` | L1 | `bound` writes the reasons and the share in the section named for the unit's kind, and the swap's bound only where it may not swap; each value it cannot hold as given is refused, and nothing is written |
| `a_directory_in_memory_of_its_own_is_a_tmpfs_of_a_share_of_the_memory`, `a_directory_in_memory_that_cannot_be_said_is_refused` | L1 | `in_memory` writes a tmpfs mount at the path, its share with the `%` doubled, and enables it; a path that is not absolute, a reason with a `%` and a share of none or more than all are refused, and nothing is written |
| `systemd_reads_a_directory_in_memory_as_a_tmpfs_of_its_share` | oracle | systemd, in test mode, reads it as a tmpfs where it was asked, its options with the share as a share, and complains about no line |
| `systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory` | oracle | systemd, in test mode, reads the drop-in over a slice as a quarter of the memory of the machine it runs on, to the page, and no swap, and complains about no line |
| `a_declared_service_becomes_a_unit_with_the_baseline_in_it`, `one_switch_in_the_configuration_decides_three_things_in_the_unit` | L1 | A `apps` entry, planned and run, becomes this unit |

The first group is in `crates/atomos-modules/tests/systemd.rs`, the last in
`tests/build.rs`. They read the unit back, which is level one and proves only
that the text is what was meant — except the eight oracles, which ask systemd
itself (§7) and run in the mechanism stage. What the machine does with it is
claimed by the expectations the `apps` block derives, answered on the booted
machine; the office gateway example declares a service, so the acceptance boot
answers them:

| Claim | Level | What it asks |
| --- | --- | --- |
| `apps:unit/<name>` | L1 | The unit exists |
| `apps:command/<name>`, `apps:description/<name>` | L2 | systemd read the command word for word, and the description, as they were written |
| `apps:state/<name>` | L2 | `/var/lib/<name>` is a directory — `/var/lib/private/<name>` for a service with no `user` |
| `apps:running/<name>` | L3 | systemd, asked on the machine, says the unit is active |
| `apps:runs_as/<name>` | L3 | `systemctl show --property=User` names the declared service user — a `User=` written and not applied would be a service running as root |
| `apps:isolated/<name>` | L3 | `systemctl show --property=PrivateNetwork` does not say `no` |
| `apps:reachable/…`, `apps:closed/…` | L4 | The port answers from the networks named and from no other |

For units that `enable` linked, the acceptance boot of the office gateway
example (`crates/atomos-cli/tests/qemu.rs`) waits for `Started ssh.service`,
`Started chrony.service` and `Finished nftables.service` — L4. For units
`disable` unlinked, `hardening:not_periodic/<timer>` for apt's and dpkg's
timers and `manuals:not_periodic/man-db.timer` ask `systemctl is-enabled` on
the machine (L3).

## Pitfalls

- **`isolated` has no default.** Leaving it out is refused, and so is asking for
  an isolated service with a `port`, a `reachable_from`, `state: true` or a
  `subvolume` — one
  switch over several things contradicts each of them rather than quietly
  winning.
- **The command is not run by a shell.** It is a list of words, and each
  reaches the program as written: a `|`, a `$`, a quote or a space inside an
  argument is that character, and nothing a shell would have made of it
  happens. A command that needs a shell wants a small script in the image.
  Each word is escaped on its way into `ExecStart=`.
- **The command has to be an absolute path**, the one the image has. systemd has
  no `PATH` to search here.
- **A service writes nowhere but its state directory.** `ProtectSystem=strict`
  makes the rest of the filesystem read-only and `ProtectHome=yes` hides `/home`;
  its state directory, on the subvolume it names, is the one place it may keep
  anything between boots.
- **A runtime that compiles while it runs says so.** A JVM, Node or .NET under
  `MemoryDenyWriteExecute=yes` fails at its first compiled function; a service
  that names its `runtime` has that one directive lifted (§15.6, Q-092).
- **The network a non-isolated service reaches is IPv4, IPv6 and local sockets.**
  Anything that needs another address family — netlink, raw packets — is refused
  by `RestrictAddressFamilies`.
- **`apps.user` is a reference, never a declaration.** It must name an
  account under `users` with `service: true`; a person's account and a name
  nothing declares are both refused.

## Example

### Minimal

A service that computes and exits, with no network, no state and a user systemd
makes up for it:

```yaml
# worker.atomos.yaml
apps:
  - name: rotate
    description: Rotates the reports nobody reads
    command: [/usr/local/bin/rotate, --once]
    isolated: true
```

### Realistic

A service that keeps state, runs as a named service user and is reachable from
one network. The unit gets `User=metrics`, `StateDirectory=metrics` and the
whole baseline; Caddy serves it as `metrics.office.example.com`, and the
firewall opens 443 for it ([`caddy`](caddy.md)):

```yaml
# gw01.atomos.yaml
networks:
  - name: private
    role: provider
  - name: external
    role: consumer
    address: dhcp

dns:
  upstream: [9.9.9.9, 149.112.112.112]

packages:
  - prometheus-node-exporter

users:
  - name: metrics
    service: true

apps:
  - name: metrics
    description: Node exporter for the office dashboard
    command: [/usr/bin/prometheus-node-exporter, --web.listen-address=:9100]
    isolated: false
    subvolume: metrics
    user: metrics
    port: 9100
    reachable_from: [private]

vault:
  unlock: passphrase

storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: metrics
acknowledge:
  - warning: pool-without-integrity
    because: its one disk is backed up every night, and that copy is the repair
```

### Refused

An isolated service has no network to be reached on:

```yaml refused apps.port
# worker.atomos.yaml
networks:
  - name: private
    role: provider

  - name: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]

apps:
  - name: worker
    description: Works
    command: [/usr/local/bin/worker]
    isolated: true
    port: 8080
    reachable_from: [private]
```

A service never runs as a person's account
([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user)):

```yaml refused apps.user
# worker.atomos.yaml
users:
  - name: ada

apps:
  - name: worker
    description: Works
    command: [/usr/local/bin/worker]
    isolated: false
    user: ada
```

## See also

- [apps](apps.md) — the small face on this module
- [account](account.md) — where a named service user comes from
- [firewall](firewall.md) — where a service's port is opened
- [system-file](system-file.md) — how the unit file itself is written
- [apt](apt.md) — what disables the timers Debian's packages enable
- [Debian's units are Debian's](../build/modules.md#debians-units-are-debians) —
  why a packaged unit is enabled or disabled and never edited
