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

It also owns what decides whether a unit starts: the image's preset,
`/usr/lib/systemd/system-preset/00-atomos.preset` (systemd.preset(5),
`systemd::presets`) -- an `enable` line for each unit a module runs, under
the module's name, and `disable *` last -- and the links it makes of it, as
`systemctl preset` makes them. Every link this module makes to start a unit
of the machine's own -- a service's, its socket's, a timer's, a mount's, a
boot's check's -- writes the unit's line under the module that asked for
it, so that one declaration says what starts and `systemctl preset-all`
changes nothing; a step that makes such a link declares the preset among
what it writes. A module that runs a package's unit calls `systemd::presets::enable` with its name and why it starts
without being asked (STD-PERF-13), which the package's unit cannot say: it writes the line, the reason
on a comment line above it -- `# zed.service starts because ...` --, and links the unit as its own
`[Install]` section says; after every install
[`apt`](apt.md#a-plain-package-brings-programs) applies the preset to the
units the packages ship (Q-398). The preset is written only of lines systemd
reads as rules -- `enable`, `disable` or `ignore` and a unit's name or glob
--, comments and blank lines, read by the one reader of preset files
(`atomos_modulekit::preset::read`) before it is written: any other line is
refused, the line said, as systemd would pass over it and the unit it meant
would start or not by another line. The preset is a registry every such module
adds to, so this module declares it replaceable, as the account files are.
It contributes no build step of its own.

systemd's own units, which no module installs and every image keeps as
systemd's script enables them -- `remote-fs.target` and
`systemd-pstore.service` (`systemd::OWN`) -- are this module's lines,
each with its reason, written by the root's step before systemd's script
runs (`systemd::presets::decide_shipped`, as `apt`'s `fstrim.timer`); this
module declares them its own (`package_units`). The third that script enables,
the login on the first console, is no image's: no text login on any
console (D-20261226-1715), and its unit is not unpacked
([hardening](hardening.md#no-login-at-a-console)).

## Parameters

None. No field of the configuration writes a unit: a service runs because a
module that needs it -- [dyndns](dyndns.md), [services](services.md), the
[kiosk](kiosk.md) -- describes it, and a port is opened by
[the firewall](firewall.md), never by the unit.

### The interface other modules call

| Function | What it does |
| --- | --- |
| `install(rootfs, &Service)` | Writes the unit through [system-file](system-file.md)'s `install_unit`, in a fixed order so the same description is the same bytes ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)), and links it into the unit its `activation` names ([below](#how-each-service-starts)); for a service that accepts connections, the template `<name>@.service` and its `.socket` unit, linked into `sockets.target.wants`; for a service whose program takes what is typed at a console, `Wants=` and `After=` the keymap's loader, and with one that asks the password agents the drop-in over systemd's console agent ([below](#what-is-typed-at-a-console)) |
| `enable(rootfs, unit, target)` | Links a unit a package shipped, under `/usr/lib/systemd/system`, into `<target>.wants` |
| `boot_check(rootfs, module, check, failed)` | Links a unit -- one of this project's, where `install` wrote it, or else one a package shipped -- into `boot-complete.target.requires`, as `systemctl add-requires` does, and orders it before the target by a drop-in of its own, `10-atomos-boot-check.conf` -- which a unit of `DefaultDependencies=no`, `nftables.service`, needs: a check of the boot's assessment (Q-383, [decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)) -- a version on trial whose such unit does not start is never marked good, and falls back. `check` is a `BootCheck`, as the module that makes the check declares it: the unit, and its `prerequisites`, each a `Prerequisite` -- `Tpm`, `tpm2.target` and `dev-tpmrm0.device`, for a check that reads the TPM -- which the drop-in has it want and be ordered after: what it needs comes before it. Its first verdict stands: the drop-in holds exactly `Before=boot-complete.target`, the fallback where it falls back, and the prerequisites' `Wants=` and `After=` -- no `Restart=`, no start limit, `RestartMode=` systemd's `normal`, so that its first failure passes through the failed state, failing the target and starting the fallback, whatever its unit's own `Restart=` (which stays the daemon's, for a crash; a unit whose own file set `RestartMode=` would keep it, which none does, and the claim `updates:checks_fall_back` holds `normal` on every machine). What follows a failure is `failed`, a `Failed`: `Said`, the unit failed and nothing more, or `FallsBack`, `OnFailure=atomos-update-check-failed.target` in the same drop-in, the target that wants the fallback -- a version on trial started again at once, a try counted off. `Failed::of(config)` is `FallsBack` where an administrator signs versions for the machine; a step that makes a check carries it as the input `a check that fails for good` (`Failed::carried`), and its run reads it back (`Failed::declared`), so that a check from the cache is the check the configuration asks for. A unit of this project's own is required by a relative link (`../<unit>`), as `install` links what it enables; a package's by its absolute path, as `systemctl add-requires` links it. Where the check's program leaves a pass of its own on its passing verdict alone (`BootCheck::passed`, an absolute path -- `atomos-update-floor.service`'s `/run/atomos-update-floor/held`), a drop-in of the target's, `boot-complete.target.d/<unit>.conf`, asserts it (`AssertPathExists=`): systemd 257 may count a check alone in its PID namespace as done while its program still runs, and the target then fails its start where the pass is not there -- the version marked good on the check's own pass, never on its unit's state (roadmap M9.101); a pass that is no absolute path, or holds a line's end, a space or a specifier's `%`, is refused. Called by the module that runs a unit that something the configuration names cannot do without, where it enables it: [updates](updates.md#the-boot-assessment-by-what-the-machine-runs) lists them, each with what it needs |
| `upheld(rootfs, by, unit, because)` | A drop-in of `by`'s own, `10-atomos-upholds.conf`, saying `Upholds=unit`: while `by` is active, systemd starts `unit` whenever it finds it inactive or failed. For a device's unit, the unit started at every appearance of the device -- and again once a stop its going queued has run, though it came back before: a start the device wants (`SYSTEMD_WANTS`) is dropped against that stop, and a `systemctl restart` run from a udev rule runs before systemd has the device. A name no unit has, or a reason of more than one line, is refused. Called by [ingress](ingress.md) for each network's device |
| `disable(rootfs, unit, target)` | Removes that link, and says whether there was one — a unit nothing enabled is not an error |
| `condition(rootfs, &Conditions)` | Replaces the conditions of a unit a package shipped, in a drop-in `<unit>.d/10-atomos.conf`: an empty condition first, which resets every condition the unit had, then each one it is to ask. A caller lists the whole set — there is no way to drop one condition and keep the others by accident |
| `change(rootfs, &Changed)` | Changes what else of a unit a package shipped this image decides, in a drop-in `<unit>.d/<name>.conf`: its description, what it requires (`Requires=`), what it starts after, the command it runs — the package's reset first with an empty `ExecStart=`, since a drop-in's command is otherwise run after it — what runs once that has (`ExecStartPost=`), what its stop runs in place of the package's, in order -- the package's reset first with an empty `ExecStop=`, since a drop-in's command is otherwise run after it; a caller that keeps the package's stop restates it after its own, as [journal](journal.md#what-a-stop-keeps)'s flush unit does, journald synchronised before it leaves the pool; each command runs to its end, and one that fails or outlasts the unit's stop timeout ends the stop's commands, so a stop makes no unit wait for the vault as a start does --, the credentials systemd reads into its credential directory (`LoadCredential=`) -- none it starts without: a package's unit given a secret of the vault waits for the vault's gate and does not start without it (Q-499) --, what its processes find in their environment (`Environment=`), and what runs once it reloaded, after the package's own reload (`ExecReload=`) -- nftables' reload filling the firewall's sets again ([threats](threats.md)). Every word escaped as a service's are; nothing here can take anything from the unit's confinement |
| `place(rootfs, unit, layer)` | Places a service a package ships, run as the package wrote it, in `layer`'s slice ([decision 0152](../decisions/0152-layer-isolation.md)): a `Changed` of `layer` alone, written by `change` as `<unit>.d/40-atomos-layer.conf` saying its layer's placement (`Slice=`, and in the workload `CPUWeight=`, `systemd::placed`) and its `OOMScoreAdjust=` (decision 0152 §5 as amended 2026-12-27) and nothing else -- for `nftables.service`, `ssh.service` and NetworkManager's `NetworkManager-wait-online.service`; a package's daemon this module confines (`harden`) names its layer in its `Daemon` instead, and a unit this module writes in its `Service` |
| `in_memory(rootfs, path, share, because)` | A file system in memory of its own at `path`, of `share` percent of the machine's memory at most: a tmpfs mount unit, root's until systemd makes a service's directory of it, enabled for the local file systems, its `%` doubled since a unit reads `%` as a specifier (Q-229). The [kiosk](kiosk.md)'s state |
| `bpf(rootfs, path, (uid, gid), because)` | A BPF file system of its own at `path` (decision 0086): a mount unit, `Type=bpf`, `nodev,nosuid,noexec`, mode 0750 and owned by the account and group given, enabled for the local file systems -- what is pinned there is reached by its path, under each pin's mode |
| `dataset(rootfs, &Dataset)` | A ZFS dataset's mount unit (decision 0054): `What=<pool>/<name>`, `Type=zfs`, `nodev,nosuid` and the options given, `Requires=` and `After=` the units it needs — the pool's import, and its key's — and `TimeoutSec=10s` from when it starts, the import before it having waited for the disks; enabled for the local file systems. One that waits for a key is not among them (`DefaultDependencies=no`, stopped at `umount.target`): the keyring that gives the key waits for them. The [storage](storage.md) module's |
| `target(rootfs, &Target)` | A target a boot starts into, named on the kernel's line (`systemd.unit=`): `Requires=` and `After=` the units it requires, `Conflicts=` and `After=` those it stops, and `AllowIsolate=yes`, as systemd isolates the unit a boot starts into. A name that is not a target's, a target that requires nothing, a unit that is not a unit's name, or a description or reason of more than one line is refused. The [setup](setup.md) module's |
| `reached(rootfs, &Reached)` | A target of atomos's own that something reaches as it happens -- a path unit as a file comes (`marked`, whose target it writes), a unit's `OnFailure=` as the unit fails (`atomos-update-check-failed.target`, the [updates](updates.md) module's) -- with its `Description=` alone: what wants it says so (`WantedBy=`), and a target's default dependencies order it after what it wants. A name that is not a target's, or a description or reason that is not one line a unit says as it is, is refused. `reached_at` names the place it writes |
| `watch(rootfs, &Watch)` | A path unit `<service>.path` that starts a service while a request is there: a file (`Watched::Exists`, `PathExists=`) or a directory that holds one (`Watched::HoldsOne`, `DirectoryNotEmpty=` with `MakeDirectory=yes`) -- level-triggered, checked again as the service ends, so a request made while it ran starts it again. Its conditions are the path unit's (`Condition...=`), as a service skipped by its own leaves the request there and is started again at once; enabled where `wanted_by` says -- `paths.target`, or the one unit that asks. `watched_by` names the two places it writes for a step to declare. A part that is not one line, a file that is not absolute, or a directive that is not a condition refused. The [threats](threats.md) module's feeds, the [keyring](keyring.md)'s serial password agent |
| `bound(rootfs, &Bounded)` | Bounds what everything in a slice, a scope or a service may hold of the memory together, and keeps what of it is kept for it, in a drop-in `<unit>.d/<name>.conf` — `session-.scope.d` or `user-.slice.d` for every unit whose name starts so, `getty@.service.d` for every instance of a template. The bounds each as a whole share of the machine's memory, which systemd works out on the machine — a build does not know how much it will have: `MemoryMax=`; `MemorySwapMax=` — `0` for one that may not swap, a share of the memory for one that may (systemd 257 takes it of the memory, not of the swap as its manual says; the claims hold it on the running machine); and a `Protection`, `Hard` as `MemoryMin=` or `BestEffort` as `MemoryLow=`, as the kernel's documentation names the two, of an `Amount`: a share, or a size in mebibytes for what a service runs in, which does not grow with the machine. One that bounds and keeps nothing, a unit that is no slice, scope or service, a share outside what memory is, a size of none, or a share kept above the share held is refused (Q-229, measurement 0193) |
| `made_a_boot_check(check)` | The places `boot_check` writes for the `BootCheck` `check` -- the link, the drop-in, the preset's line that enables it, and the target's drop-in that asserts its pass where it names one -- for a step to declare |
| `carried(rootfs, &Carried)` | A drop-in the image carries **outside** the units' directories, for a generator of atomos's own, or for a slice `atomos-init`, to lay over units at boot where it decides to ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md)): the reasons a line each, `SuccessAction=reboot` and `FailureAction=reboot` where asked, and `RuntimeMaxSec=` where a span is given -- or, for a slice, `bounds`: the settings of its memory and its tasks under `[Slice]`, each with no value, which `atomos-init` fills in from the machine's memory at every start ([decision 0152](../decisions/0152-layer-isolation.md)), and nothing else beside them. A path that is not absolute or lies in the units' directories, a line that is not one, a setting that is no slice's bound, refused. The [updates](updates.md) module's `on-trial.conf` and `rescued-on-trial.conf`, and the layers' `base-memory.conf` and `workload-memory.conf` |
| `generator(rootfs, program)` | A generator of atomos's own (`systemd.generator(7)`), the program the image carries at the absolute path `program`, linked into `/etc/systemd/system-generators` under its file's name, so that systemd runs it at every start and reload before it loads a unit; noted as the builder's. A path that is not absolute or names no file refused. The [updates](updates.md) module's `atomos-trial-generator`, which lays `on-trial.conf` and `rescued-on-trial.conf` on a counted boot |
| `deadline(rootfs, &Deadline)` | A `.timer` of the service's name that starts it once, a span after the timer started (`OnActiveSec=`, `AccuracySec=1min`), after the units given and `sysinit.target`, with no default dependencies, stopped at `shutdown.target` (`Conflicts=`, `Before=`), enabled for `multi-user.target` -- a deadline a boot has to meet, which holds the boot back for nothing; `written_by_deadline` names its places. A part that is empty, not one line or holds a `%`, a unit waited for that is no unit's name, and a reason that is no line a unit says as it stands, refused; the reason is said as `X-AtomosStartedBecause=`, beside `WantedBy=`. The updater's fallback, fifteen minutes after the keyring |

A unit is a `Service`: the program it runs, as its manifest describes it
([decision 0323](../decisions/0323-one-description-per-program-on-systemd.md)),
and beside it only what a unit alone says. The leaf `atomos-program-manifest`
holds the manifest, `ProgramManifest`, and the vocabulary below -- `User`,
`Root`, `Kind`, `Restart`, `Stopped`, `Network`, `Capability`, `Device`,
`SystemCalls`, `Exception`, `Directories`, `Limits`, `Session`, `Command` and
the baseline -- which callers name by that crate. `ProgramManifest::new(name,
description)` starts at the closed end of everything: it runs as a dynamic
user, reaches no network, writes nowhere and is granted nothing; a caller then
says what the program needs, in the fields below. `Service::declared(program)`
takes the manifest once -- `service.program` reads it and nothing changes it
after (`Declared`) -- and leaves the unit's own facts at the closed end: ordered
by nothing, pulled in by nothing, started by nothing but itself.

The unit's own facts are where it stands among the other units and what
activates it: `after`, `before`, `wants`, `requires`, `bound_to`, `part_of`,
`reloaded_with`, `mounts` (`RequiresMountsFor=`), `conditions`, `run_if`
(`ExecCondition=`), `listening`, `accepting` and `serving` (its socket unit:
a socket of records, the connections it accepts, or sockets on the network
systemd binds for it, whose networks it says on the service's unit too,
`IPAddressAllow=`), `starts` (its start limit), `then_starts` (`OnSuccess=`),
`on_failure` (`OnFailure=`), `halted` (where a machine its failure halts says
why), `ordering`, `at_shutdown` and `activation`. Every other field is the program's: what it may
reach of the clock (`clock`) among them.

A program of atomos's own is named by its entry in the one table of its
programs (`atomos_programs`): `ProgramManifest::program(&atomos_programs::TIME,
&["serve"])` sets `own`, and its unit's `ExecStart=` begins with the entry's
path, never one the manifest says (`argv()`). Any other program -- a package's,
or a command of the system's -- is named by its path (`running`).

The manifest's compiler, `Walls`, made from the manifest alone, writes every
unit's walls: what it reaches (`PrivateNetwork=`, `IPAddressDeny=`, the
families, capabilities and devices), its session's console and screen, and the
baseline with each case's lifts and additions. A unit whose text says a
directive the shipped systemd does not know in its section is refused as it is
written, naming it: systemd would read past it with a warning, and the wall it
says would be missing with no error. What the shipped systemd knows is its own
`systemd --dump-configuration-items`, recorded in the leaf beside its
`systemctl --version` line (`facts::SYSTEMD`, `facts::systemd_knows`) until
the recipe that builds it says both. `atomos-dyndns`, atomos-node's shipper and
the keyring's two units are declared by manifest functions of their own; the
other units move to theirs by domain (roadmap M4.143).

| Field | What a caller can say |
| --- | --- |
| `own` | Which of atomos's own programs it runs, by its entry in `atomos_programs`, which says where it lies; `None` for any other, which `start` names by its path |
| `clock` | `Closed` (the baseline's `ProtectClock=yes`), or `Read`: the kernel's discipline of the clock read -- `ProtectClock=` left out, said why, `SystemCallFilter=@clock` added, and no `CAP_SYS_TIME` to change it. `SetClock` among the capabilities leaves it out too and adds the same calls |
| `start`, `start_before`, `start_after`, `stop_after` | The program, what runs to completion before it (`ExecStartPre=`), what runs to completion once it is up, before anything ordered after it starts (`ExecStartPost=`) -- the [ssh](ssh.md) host key agent's key added to it, and its public half written -- and what runs after it has ended, however it ended (`ExecStopPost=`): what a run leaves behind let go even where it failed or was stopped -- the [backup](backup.md)'s snapshots. Each command names its program by its path, and none is empty but `start` and `reload`, which then write no line: systemd reads a first word that is no path for its prefixes (`-`, `@`, `:`, `+`, `!`, `!!`, `|`) or searches for it, and takes an empty line for a reset of the lines before it, so anything else is refused (the same holds for `reload`, `commands`, `run_if`, `change`'s commands and a person's unit) |
| `kind` | `Simple`, `Exec`, `Batch` (as `Exec`, and it ends by itself once its work is done: a run whose start does not wait for its end -- the threat feeds' fetch, which its timer starts), `Oneshot`, `Standing` (a oneshot that stays active once it has exited, `RemainAfterExit=yes`), `Held` (a standing one that systemd stops once nothing that needs it runs, `StopWhenUnneeded=yes`: what a service holds for another -- the backup's snapshots -- let go as soon as that one has ended, however it ended), `Notify`, `NotifyReload` (as `Notify`, reloaded by systemd's `SIGHUP`, `Type=notify-reload`: it says `RELOADING=1` and `READY=1` itself, and runs no command for it), `Act` (a standing one whose program says itself that its act is done -- `Type=notify`, `NotifyAccess=main`, `RemainAfterExit=yes`: `READY=1` and `sd_notify_barrier(3)`'s barrier at the act's successful end, and never before, so that systemd counting its command done while the program still runs fails the start, `Result=protocol`, where a oneshot's would pass in silence; its one command a program of atomos's own by its entry in the table, with nothing before, after or beside it -- [below](#a-unit-whose-program-says-its-act-done)), `Holding` (as `Notify`, stopped once nothing that needs it runs, its start alone bounded: what it holds for another until that one takes it over), `Forking` (up once the program systemd started has handed itself to a child and exited: the readiness of a daemon with no other way to say it -- `ssh-agent`, which binds its socket before it forks), or `Waiting(decision)` (`Type=exec`, and a line of the unit saying why: a program that is one blocking wait until it is stopped, with no loop of its own and nothing a hang would leave undone, by the decision it names -- written only for a case of root's that decision covers, `systemd::console`'s `ONE_WAIT`, today a console's holder by decision 0293, rule 2; a second such unit is refused until it states a decision of its own, the coordinator's ruling of 2026-12-28) |
| `user` | `Dynamic`, `Fixed(name)` for an account another module created -- never `root` or `0`, refused -- or `Root(case)`, one of the closed list of cases that cannot run as anybody else (below) |
| `layer` | The layer it stands in ([decision 0152](../decisions/0152-layer-isolation.md)), `atomos_config::layers::Layer`, said as its layer's placement (`Layer::placement`, written by `systemd::placed_within`, in its layer's slice or the one of a template's instances held together below it): `Slice=` its layer's slice and, in the workload, `CPUWeight=100`, a share of the workload's processors of its own (decision 0152 §2 as amended 2026-12-31), and beside it `OOMScoreAdjust=` its layer's weight to the kernel's killer (`Layer::oom_score_adjust`: -999 for the base's, 500 for the workload's; decision 0152 §5 as amended 2026-12-27) where its program says none of its own -- `base.slice` for the clock, `base-storage.slice`, `base-network.slice`, `base-trust.slice`, `base-agent.slice`, or `workload.slice`: `Workload` unless the caller declares it in the base (`Service::in_layer`), as protection is a privilege, declared as a capability is. The one way a unit names its slice -- a template whose instances are held together (`Accepting::together`) runs them in a slice of their own below its layer's, `<layer>-<template>.slice`, which the bound is written on |
| `failing` | What its failing does to the machine: `Said` (the unit failed, what needs it does not start), `Halts` (`FailureAction=halt`, the reason on the console: the early key that does not load, Q-399; with it the unit's `halted`) or `FallsBack` (`OnFailure=atomos-update-check-failed.target`, the target that wants the updater's fallback: a version on trial starts the version before, one marked good runs on -- the vault that does not open on a machine whose versions an administrator signs, decision 0152 §7) |
| `writable` | Paths it may write beside its own directories (`ReadWritePaths=`), each a visible exception to `ProtectSystem=strict` -- for a user of the moment only with `leaves_nothing` (below) |
| `leaves_nothing` | Why a user of the moment that reaches ZFS, or may write a path beside its own directories, makes nothing that outlasts it: one line, written as `X-AtomosLeavesNothing=`, a key systemd reads past -- every key that starts `X-` is the unit's author's own (systemd.unit(5)) -- and the build's audit of the finished image reads. Refused from anybody else |
| `restart` | `Never`, `Always`, `OnFailure`, `Backing(Backoff)` (started again only on the status that asks for it, after waits that double), `Recovering(Recovery)`: after every failure, after waits that grow from `first` to `last` in `steps` (`RestartSec=`, `RestartSteps=`, `RestartMaxDelaySec=`), and with no start limit (`StartLimitIntervalSec=0`) -- for a daemon a passing fault must not leave stopped for good, a network's Kea and the ingress program's clients' teller --, `Persisting(Recovery)`: whenever it stops, however it stopped, after the same growing waits and with no start limit -- for what is to be on the screen whatever ended it, a kiosk, or what the machine is reached by, the SSH host key agent --, or `OnceABoot`: one start a boot (`StartLimitIntervalSec=infinity`, `StartLimitBurst=1`), for the time service's steerer. A span that is not one is refused. A service started again after a failure is started in debug (`RestartMode=debug`, systemd 257): the run after a crash or a hang has `DEBUG_INVOCATION=1` and says what only whoever looks for the fault needs (D-20261224-1434-20; that it does is M7.78's). Where `on_failure` starts other units it is `RestartMode=direct` instead -- a run in debug passes through the failed state, as `normal` does, and would start them at its first failure; in `direct` they start only once it restarts no more -- and so it is for `OnFailureAfter`, whose restart alone restarts no unit bound to it -- one mode a unit, as in the boot checks' drop-in. The desktop's session is such a unit, its consoles started where it cannot start: its run after a crash is not in debug until that fall-back hangs on the restart limit's own unit (roadmap M7.82) |
| `watchdog` | `WatchdogSec=`: how long a service may go without saying it is alive (`WATCHDOG=1`, through `atomos_journal::notify::Watch`, every half of it) before systemd takes it for hung, says so (`UNIT_RESULT=watchdog`) and restarts it as `restart` says -- `systemd::WATCHDOG`, 2 min, where nothing asks for less: beating once a minute, as an idle machine allows (R22.5). Refused for a kind whose start is its run (`Oneshot`, `Standing`, `Held`), which systemd watches from the end of a start on, for a `Waiting` one, which has no loop to tell from, and for a service that may open no local socket, as the sign is a datagram to systemd's. **Required** of every service of atomos's own that runs until it is stopped (`systemd::watched`: its program in atomos's table, by its entry or its path, a kind that keeps running, no socket accepting for it, no `limits.time` but a `Holding`'s, which bounds its start alone, and no `Waiting` kind, whose program is one blocking wait with no loop to tell from): one without it is refused, as a hang of it would be seen by nobody (D-20261224-1434-20). The keyring and the early key among them: a hang is a failure, answered as `failing` declares it -- the machine halted where the vault or the early key does not hold (the coordinator's ruling of 2026-12-27) -- and two minutes, told every one by a loop that waits for nothing else, are past any wait of a loaded machine's |
| `stopped` | How it is told to stop, a closed list: `AsAnything` (`SIGTERM`, which ends a program without a handler for it by its default action; where each command runs the first process of a PID namespace of its own, which the kernel gives no signal it has no handler for but `SIGKILL`, the same end by `KillSignal=SIGKILL` -- what a stop cuts short a power cut could, and its next run tidies -- never a stop that waits for the program's own end or systemd's limit, which held every halt and shutdown during such a unit's run: measurement 0358; judged by what the program does, not by the namespace alone: a case of root's whose program handles `SIGTERM`, `Root::answers_its_stop` -- the power service's -- is stopped by `SIGTERM` there too, and says why), `AsAnSshAgent` (`SIGTERM`, which `ssh-agent` answers with status 2 once its socket is gone: `SuccessExitStatus=2`, so a stop asked for is never a failure), `Within(bound)` (`TimeoutStopSec=`: `SIGTERM`, and `SIGKILL` to what is left the bound after, never nought: for the first process of a PID namespace of its own that may handle `SIGTERM`, whose stop stands between a screen and the next start -- a kiosk's program, five seconds -- and for a unit whose starts are tried, whose window counts its stop timeout three times), or `KilledWithinSeconds` (`KillSignal=SIGKILL` and `TimeoutStopSec=5s`: killed at once, and given up where the kernel holds the process once each of the stop's four phases waited five seconds, for a oneshot of root's past its limit whose end something waits for: a pool's looks, which the disk disturbance waits for on a pool whose I/O may be suspended). Where each command runs the first process of a PID namespace of its own, each unit stopped by `SIGTERM` says why it reaches its program (`X-AtomosStopAnswered=`), which the build's audit reads: it refuses every such unit of every image that is stopped neither by `SIGKILL` nor says so |
| `working_directory`, `environment` | `WorkingDirectory=`, one `Environment=` per variable |
| `network` | `None` (a namespace of its own, and no socket at all), `Unix` (a namespace of its own, and the sockets bound to paths, which are reached across it), `Internet`, `Interfaces` (the machine's own namespace, whose interfaces a packet filter is attached to, and no socket at all: decision 0086), `Kernel` (the machine's namespace and netlink alone), `KernelAndUnix` (the machine's namespace, netlink and local sockets: what watches the kernel's tables and tells systemd and the journal of it, `atomos-node observe-isolation`), `KernelUnixAndFrames` (the same and packet sockets, nothing over IP: the atomos Network Manager's reconciler, which makes the packet socket of each link it hands that link's engine, decision 0139), `Link` (the machine's namespace, local sockets, IPv4's and packet sockets: a DHCP server, which answers a client with no address yet on the interface it asked on), `Ipv4` (the machine's namespace, local sockets and IPv4's, nothing of IPv6's, which every machine has off as a stack: a resolver), or `Local { networks, groups }` (the machine's namespace, local sockets and IP's, every address held by the kernel to the local networks and the multicast groups it is given: `IPAddressDeny=any` and `IPAddressAllow=` both -- the scan service, decision 0224. Each network a `Prefix` and each group a `Group` of `atomos_scand::found`, whose constructors make no prefix of nought bits, past its address's bits or with a bit set past it, and no group of an address that is not a multicast one -- a compile error in a constant. Refused with no network) |
| `netlink` | Whether it asks the kernel over netlink — an interface's addresses, and each change of them — which adds `AF_NETLINK` to whatever the network allows |
| `credentials` | One `LoadCredential=` each: a name, and the file or socket systemd reads it from into the unit's own credential directory as it starts it — the keyring's socket for a secret the vault holds ([decision 0033](../decisions/0033-the-runtime-vault.md)). One the keyring gives that is not among `optional_credentials` makes the unit require `atomos-vault-opened.service`, start after it and only where the keyring's socket that gives secrets is there (`Requires=`, `After=`, `ConditionPathExists=`, a line each): a unit that declares a secret does not start without it -- a dependency failed where the gate fails, a condition unmet where the machine's measured state keeps the vault shut and the gate ends with its declared status -- and everything else runs (Q-499, roadmap M7.34). One among them makes it want the gate and start after it (`Wants=`, `After=`), so that it is given the keyring's where the vault opened and `NOT_GIVEN` where it did not. So does a unit one of whose commands -- `start`, `start_before`, `start_after`, `stop_after`, `reload`, a step of `commands` or a check of `run_if` -- hands the keyring something to keep (`atomos-keyring keep`, decision 0033), which a vault that did not open refuses. So does a unit whose `own_run` shows it the keyring's socket that gives secrets, `/run/atomos-keyring/give`: its own program takes from the keyring itself (the SSH host key agent's `take`), and the gate is derived from that, never named by the module (fix round 1 2026-12-31). The same rule for a drop-in's `credentials`, `optional_credentials` and commands over a package's unit |
| `environment` | One `Environment=` each: a variable's name, and a value of one word with no quote, backslash, `$` or `%` in it — never a secret, which a credential is for. The name is a `Variable`, made by `Variable::new` -- in a constant, so that a refused name is a compile error where it is written: a letter or `_`, then letters, digits and `_`, and never one of `BYPASSING` ([below](#no-unit-hands-openssl-another-policy)) |
| `capabilities` | A closed list: `BindPrivilegedPort`, `ManageNetwork`, `RawSocket`, `ChangeOwner`, `SwitchUser`, `SetClock`, `OverridePermissions`, `SignalOthers`, `WriteAudit`, `Administer`, `ReachHardware`, `ReadEverything`, `LoadPrograms` — `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_CHOWN`, `CAP_SETUID` with `CAP_SETGID`, `CAP_SYS_TIME`, `CAP_DAC_OVERRIDE`, `CAP_KILL`, `CAP_AUDIT_WRITE`, `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_DAC_READ_SEARCH`, `CAP_BPF` |
| `devices` | A closed list: `Tunnel` (`/dev/net/tun`), `Virtualisation` (`/dev/kvm`), `Tpm` (`/dev/tpmrm0`), `GraphicsCompute` (`/dev/dri/renderD128`), `Word(lines)`, what a word of the one device vocabulary a service of the project's is granted by admits that no named device holds (Q-193; [services](services.md#devices)), its lines as the vocabulary's table says them, its groups the caller's to join -- a word whose files a named device opens is that device (`gpu` `GraphicsCompute`, `kvm` `Virtualisation`, `tun` `Tunnel`; `Tpm` no word's, [atomos's own units' alone](services.md#no-service-holds-the-tpm)), and no word's line names a file or a class of the named devices (`Device::NAMED`), so that each device is defined once; `Zfs` (`/dev/zfs`), `Disks` (`block-sd`, `block-virtblk`, `block-blkext` and `block-mmc`, read and written: what a ZFS import opens), `Slot(slot)` (one update slot's root and verity partitions, by the names udev links them under, `/dev/disk/atomos/<slot>` and `<slot>-verity`: not the other slot, nor the disk, whose table no update writes -- [decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md)), `SerialLine` (`/dev/ttyS0`, where a passphrase is asked beside the console) |
| `refused_calls` | A closed list of the groups of system calls a service is refused by name, beside the baseline's `@system-service`: `Mount` (`@mount`), beyond the baseline's list, for what reaches the network and reads what a remote sends -- the [backup](backup.md)'s endpoint, pull and fetch; `Privileged` (`@privileged`) and `Resources` (`@resources`), taken out of it, for a service of root's that holds keys and was granted no capability -- the [keyring](keyring.md)'s. Sorted and deduplicated, a `SystemCallFilter=~` line each right after the baseline's, and none unless asked for |
| `helpers` | `None`, or `Confined`: the service starts helpers that confine themselves ([decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md)), each laying its own Landlock domain and seccomp filter, and its unit allows the calls that do it, systemd's `@sandbox`, after the baseline's `@system-service` and before any group refused -- without it a helper is refused them and ends before its work (the init study's F-I1) |
| `directories` | `state`, `cache`, `logs`, `runtime`, `configuration` — systemd makes them with the right owner; and `group_access`, what the members of its group may do, one of a closed list: `None` (the baseline), `Read` -- what the service writes is its group's to read as well, its state and runtime directories 0750, its files under `UMask=0027` in place of the baseline's `0077`, for a service another reads as a member of its group: Kea's leases -- or `RuntimeRequests` -- its runtime directory 0770, where services of other accounts in its group take away the requests it leaves: the threat feeds' fetcher -- or `Connect` -- its runtime directory 0750, the group's to enter, every file it makes still its own (`UMask=0077`) and the socket it serves opened to the group by the program itself, which `connect(2)` asks write permission on: a kiosk's compositor, whose program runs as another account in its group, and Unbound, whose control socket the services that drive it reach as members of its group; each refused for a user of the moment, whose group is its own; and `alone`, which of its directories are its own alone to enter, mode 0700, refused beside any group access but none: `runtime` (`RuntimeDirectoryMode=0700`), where it keeps what nobody else may list -- the keyring's -- and `state` (`StateDirectoryMode=0700`), so that no other service lists what it keeps -- a project's service's; and `withheld`, for an account named in the image (`User::Fixed`), beside `runtime` alone and a runtime directory kept past its run (`runtime_preserved`), or beside `state` alone: what it keeps withheld from every other process of its account too, systemd's private places (`DynamicUser=yes` said beside `User=`, which systemd then runs it as), below root's `0700` `/run/private` or `/var/lib/private` and bound into the service's own mount namespace alone, no user of the moment to the image's audit either, which reads `DynamicUser=yes` beside an account the image defines as systemd does, its AppArmor grants under `/run/private` and `/var/lib/private` as a user of the moment's are; refused for a user of the moment or root, and where it keeps nothing its own alone past its run -- a runtime directory removed as each run ends systemd leaves at `/run/<name>`, the account's. It does not close the service's own root, `/proc/<pid>/root`, to a process of the account that sees it in `/proc` -- the way into every place the service writes -- which only an undumpable program would ([desktop](desktop.md), measurement 0588). Used for the overview's compiled shaders, in its runtime directory (M22.802). |
| `hidden` | Paths it may not reach at all (`InaccessiblePaths=`, each prefixed `-`: one not there yet, as another service's runtime directory before its start, is nothing to hide, where systemd would refuse to start the unit), though the baseline would let it read them: another service's configuration and runtime it has no business with |
| `writable` | Further paths it may write: the escape from `ProtectSystem=strict`, as a list of exceptions visible in the unit |
| `limits` | `MemoryMax=`, `TasksMax=`, `CPUQuota=`, and `TimeoutStartSec=` — a number not nought and `s`, `min`, `h` or `d`, for a oneshot, which systemd otherwise waits for without end; `files`, `LimitNOFILE=` soft and hard alike, raised above systemd's own 1024 -- the [ssh](ssh.md) host key agent's, a connection for each of `sshd`'s -- or lowered below it, the hard ceiling of 524288 with it, for a program that holds a known few -- a link's engine of the atomos Network Manager, 32 --, and refused below four, its three standard streams and one file more; and `unswapped`, `MemorySwapMax=0`, `MemoryZSwapMax=0` and `LimitCORE=0`, for a service whose memory holds a secret a swapped page or a core dump would leave on a device root reads -- the same agent's key, the keyring's vault |
| `after`, `wants`, `requires` (the unit's) | Ordering, and what it pulls in |
| `activation` (the unit's) | How it comes to run ([below](#how-each-service-starts)): on demand, the default, when something asks for it; `with`, whenever one of those services or targets of atomos's own starts, each for its reason; `at_boot: Some(AtBoot { stage, because })`, at every boot as the stage's target is reached, for its reason -- or both of the last two |
| `ordering` | `Default`: systemd's default dependencies. `Early`: `DefaultDependencies=no` for a unit that runs before the local file systems are mounted, as what they are mounted from has to — a pool's import — or where the boot's own units failed, or in a start that holds the system's initialisation and nothing else — atomos Setup's install — its socket listening before `sysinit.target`. `Unwaited`: `DefaultDependencies=no` for a unit no target that wants it waits for — one whose start ends once something outside the machine answers (the time's sync, [k3s](k3s.md)'s cluster), or one ordered after `boot-complete.target`. Either is ordered by `after` and `before`, and by the two of systemd's default dependencies it keeps, `Conflicts=` and `Before=shutdown.target` (`systemd.special(7)`): a shutdown ends it where it runs and cancels it where it is still to start, so that none starts while the machine stops |
| `activation`, `before` and `after` together | No service a target the boot's assessment waits for wants -- `multi-user.target`, `graphical.target`, `boot-complete.target`, `default.target`; of them `activation` names `multi-user.target` alone, at the boot (`Stage::MultiUser`) -- may be ordered after `network-online.target` while it keeps systemd's default dependencies, which order the target after it, nor any service ordered before one of them by its own `before`: a network that never answers would hold the boot and fail a version's trial (decision 0061; the brief trialnetwork). Refused as it is installed, naming the service and the target. A service that cannot start before the network is up is made `waited_for_by_no_target()`: `early`, and `Requires=` and `After=basic.target`, as the default dependencies would have it; every other starts without the network and acts when it comes |
| `at_shutdown` (the unit's) | What a shutdown does to a unit `early`: `Ended`, the default, as above; or `Awaited`, `Before=shutdown.target` alone, no conflict, and `Slice=system.slice` in place of its layer's, and no `CPUWeight=` (decision 0152 point 2 as amended 2026-12-28 and 2026-12-31: a layer's slice conflicts with `shutdown.target`, and a unit requires its slice, `src/core/slice.c` and `src/core/unit.c`), so that a start already queued runs to its end before the machine stops -- `atomos-consoles-halted.service`, whose start a unit whose failure halts the machine queues before systemd queues the halt (`unit_notify`, `src/core/unit.c` of systemd 257: the `OnFailure=` jobs, then `emergency_action`, which starts `halt.target` irreversibly), and which the conflict, or the stop of its slice, would cancel. Refused for a unit not `early`, whose default dependencies end it at a shutdown whatever it says, and for any unit but `atomos-consoles-halted.service` and the one loader of the enforced `AppArmor` profiles, `atomos-apparmor-profiles.service`, which loads its profile, which it wants and starts after, and whose start a stop would cancel -- waited for on every machine that enforces a profile (decision 0152 point 2 as amended 2026-12-30 by blocks unitwalls2 and oneprofileloader, the coordinator's ruling of 2026-12-30 14:45; for the unit the coordinator's ruling of 2026-12-28 and its ruling (b') of 2026-12-29: the consoles' unit of every other failure, `atomos-consoles.service`, keeps `Ended`) |
| `halted` (the unit's) | For a unit whose failure halts the machine (`failing: Halts`), where the machine says why ([decision 0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) point 3, as amended 2026-12-28), a `Halted`: `OnItsConsoles`, on a machine no session draws on the screen of, whose consoles are there already; or `ConsolesPutBack`, on a desktop's, whose kernel line keeps them off the screen: `OnFailure=atomos-consoles-halted.service` beside the unit's own `on_failure`, so that the consoles, with the reason on them, take the screen before the machine stops. `Halted::of(config)` is `ConsolesPutBack` where the machine has a desktop; every step that lays such a unit carries it as the input `where a halt says why` (`Halted::carried`), and its run reads it back (`Halted::declared`), as a check's `Failed` is carried. A unit that halts the machine without it, or one that says it and halts nothing, is refused |
| `conditions` | What systemd asks before it starts it, each a condition's directive and the value it checks, said as it is, a `%` doubled so that no specifier is read. A directive that is no condition, or a value systemd would read otherwise, is refused |
| `standard_error` | `Journal`, or `JournalAndConsole`: what it says on standard error goes to the console as well (`StandardError=journal+console`): a word that has to leave the machine as it is said -- why the [SSH host key](ssh.md) is not kept sealed to the TPM, the keyring's alarm where the vault does not open (Q-499) -- and its processes say what they say by the stream, below |
| `standard_output` | `Journal`, or `JournalAndConsole`: what it says on standard output goes to the console as well (`StandardOutput=journal+console`): the result a person at the machine reads -- [atomos Setup](setup.md)'s summary of its installation. A unit that listens hands the socket the one `StandardOutput=` |
| `exception` | The one named case that cannot run under the baseline — see below |
| `listening` | The socket systemd listens on for it (`Listening`), for a service its first connection starts: a `.socket` unit of its name, enabled for `sockets.target`, `Accept=no`, `SocketMode=` its `mode`, `DirectoryMode=0755`, the socket handed to the one process as its standard input (`StandardInput=socket`, `StandardOutput=journal`, `StandardError=journal`), the service requiring the socket and after it. How it frames what it carries (`Framing`): `Records`, `ListenSequentialPacket=` -- the broker that wakes the machine's fixed records -- or `Stream`, `ListenStream=` -- Varlink's messages, which frame themselves: the scan service's. A path outside `/run`, or one a unit would read otherwise, and a mode above 0777 refused |
| `accepting` | The connections systemd accepts for it (`Accepting`): it is written as the template `<name>@.service`, an instance for each connection, beside its sockets with `Accept=yes`, `MaxConnections=` its `connections` on each. Where it listens (`Address`): `Port { port, per_source, interfaces }`, a TCP port on each of the interfaces named alone -- a socket `<name>@<interface>.socket` each, `BindToDevice=` the interface, upheld by its device (a drop-in `Upholds=` on `sys-subsystem-net-devices-<interface>.device`) and stopped as it goes, no `[Install]`, its default dependencies written out but for `Before=sockets.target` (`DefaultDependencies=no`: a card that is not there holds no boot) and after the firewall's `nftables.service`; none, an invalid name or one twice refused -- the [firewall](firewall.md) says from where besides -- `MaxConnectionsPerSource=`, `NoDelay=yes`, `KeepAlive=yes`; or `Path { path, account }`, the socket `<name>.socket`, enabled for `sockets.target`, under `/run`, `SocketUser=` and `SocketGroup=` the account, `SocketMode=0600`, `DirectoryMode=0755`; or `Shared { path, per_account }`, a socket under `/run` every account may connect to, for a service that judges the caller by `SO_PEERCRED` itself -- `SocketMode=0666`, `DirectoryMode=0755`, `MaxConnectionsPerSource=` its `per_account`, which systemd counts per connecting user for a local socket (since systemd 256). Where what it says goes (`Answers`): `OverTheConnection`, its standard output back to whoever connected and its errors to the journal, or `InTheJournal`, both to the journal, for one that speaks over the connection itself, its input the connection (`StandardInput=socket`) with both; or `ByItsDescriptor`, both to the journal and the connection no standard stream at all, the one descriptor systemd hands it (3), for a program whose own seccomp filter speaks over that number alone -- a link's engine of the atomos Network Manager. All its instances at once, whichever socket accepted them, are bounded where it says so (`Together { mebibytes, tasks }`: a drop-in `10-atomos-together.conf` with `MemoryMax=` and `TasksMax=` on the slice of their own below its layer's that the template names); a port on more than one interface needs it. Refused beside `listening` -- one socket, one way -- and for no connection at all, port 0, a limit per source -- an address's, an account's -- of none or above the whole, a path outside `/run` or one a unit would read otherwise, and an account that is no account's name |
| `commands` | The steps of a oneshot that runs several, in order, a `Command` each: `ExecStart=` a line each, each run to its end before the next; with them `start` is empty. A `Command` is its words and `may_fail` (`-`: its failing fails nothing, and the next step runs). None runs outside the unit's confinement: the builder has no `+`. Asking whether the clock is set is done inside the sandbox by a unit granted the reading (`clock: ClockAccess::Read`) -- the clock's `+` left on 2026-12-23, when its waits were found holding every capability for minutes -- and the updater's trial, its reboot and the check that the version is marked good run confined since the same day (roadmap M4.145), which took the last `+` and its type `Outside` away. A program not named by its path refused |
| `run_if` | `ExecCondition=` lines, `Command`s as above, in order: one that ends 1 to 254 skips the start, no failure; 255 fails it |
| `imported_credentials` | `ImportCredential=` each: a credential systemd imports from what the machine was handed at boot -- a hypervisor's SMBIOS among it -- in memory, the service's alone. A name that is empty or holds a slash or a control character refused |
| `boot_in` | The environment variable its processes find the boot's identifier in, `Environment=<name>=%b`, as systemd says it: `/proc/sys`, where the kernel says it, is hidden from a unit by `ProcSubset=pid`. A `Variable`, as `environment`'s names are |
| `open_files` | `OpenFile=<path>:<name>:read-only` each: a file its manager opens for it, read-only, before its walls stand, and hands in under the name (`LISTEN_FDNAMES`, sd_listen_fds(3)); the program reads it again from its start, as one opened now. A path not absolute, or with a `:` or a control character, a name empty, longer than 255 bytes, with a space, a `:` or a byte that is no printable ASCII, or a name given twice is refused (`unsayable_open_files`) |
| `proc_reads` | What its program reads of `/proc` beside its own processes, each file by its path -- `/proc/cmdline`, a setting under `/proc/sys` -- however it is handed it: what `ProcSubset=pid`, which the baseline keeps, hides from it. Nothing is written for it; the unit is refused (`Walls::proc_unreached`) unless each is reached through its walls: its manager reads it for it as it starts it, a credential among `credentials` read from the same path (`LoadCredential=<name>:/proc/...`, a copy of that moment, for what holds for the boot -- the hardware's unit is handed `/proc/cmdline` so), or a file among `open_files` at that path (the compositor's `/proc/stat`), or its case's exception lifts `ProcSubset=` (§15) -- a lift no unit asks for itself, raised to the coordinator. A path of a process's own (`/proc/self`, `/proc/thread-self`, `/proc/<pid>`), one with an empty, `.` or `..` component, or one not under `/proc` refused. What `uname(2)`, `sysinfo(2)`, CPUID, sysfs or systemd (`boot_in`) say is read without `/proc`, and is no read of it |
| `own_run` | Of `/run`, an empty one of its own (`TemporaryFileSystem=/run`), and in it the paths given alone (a `Shown` each: read-only, `BindReadOnlyPaths=`, or `writable`, `BindPaths=`; `needed`, or prefixed `-` for a path another service makes, which may not be there yet): no socket of systemd's or of another daemon's is there to reach. A case of root's that may open a local socket is given one whatever this says, and the module adds the manager's notify socket for a `Notify` service and the bus's directory where the case acts on the manager over it ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)). A path outside `/run`, one a unit would read otherwise, one with an empty, `.` or `..` component, and of systemd's directory, the bus's or the users' (`/run/user`, each user manager's sockets) anything but the password agents' directory (`PASSWORD_QUESTIONS`) and, to read, the image's signed PCR policy (`PCR_POLICY`) and logind's records of the sessions and the users (`SESSION_RECORDS`), each itself, refused; so is a path of `/run` listed to write, to read or to hide beside a `/run` of its own, which would name a path of its own tmpfs |
| `read_only_dev` | `BindReadOnlyPaths=/dev`: no link udev made replaced, and a device node opened as the device policy allows -- not `ReadOnlyPaths=/dev`, which the API file systems' own mounts leave writable (measured on systemd 257, 2026-12-14) |
| `pids` | `Machine` (the default) or `Own`: `PrivatePIDs=yes` for a service account whose instances must not signal one another -- one taken over cannot signal another's away -- or whose program a person stands in front of and could lead astray, a kiosk's, which then sees no process but its own and has no number to signal another by. Refused but for a named account: root's is its case's, and a user of the moment shares its uid with nobody |
| `slice` | `Layer` (the default: its layer's slice, decision 0152), `Account(uid)` or `Session(uid)`. `Account(uid)`: `Slice=user-<uid>.slice`, the slice of the account it runs as under `user.slice`, for a program a seat session runs as its account -- a kiosk's -- counted and bounded with the logins (Q-229, measurement 0193; D-20261223-0720-3), and killed whole where that bound kills a process of it, `OOMPolicy=kill` (the unit's `memory.oom.group`): a program of many processes otherwise allocates on with its remains while the killed one's memory is given back, and the bound every login shares kills again among the other accounts' -- a service manager first, by its `OOMScoreAdjust=100` (measurement 0193 as amended 2026-12-24). `Session(uid)`: `Slice=user-<uid>-session.slice`, the account's session slice (`atomos_peer::unit::session_slice`), for a program of a person's session the system's manager starts as the person -- the shell's parts -- held as the person's work with the rest of it (D-20261223-0720-3, D-20261223-0822), and not killed whole: its unit starts each part again by itself. Either refused beside a session, whose leader logind moves into a scope of its own, and for a service of no fixed account |
| `declared_status` | `SuccessExitStatus=`: the status a run ends with that is no failure of the unit, as the program declares and says it -- the [updates](updates.md)' receiver refusing what it was handed, the [keyring](keyring.md)'s gate and early unit where the machine's measured state keeps the vault shut (69, Q-499). Status 0 refused, as a success already |
| `start_patience` | `TimeoutStartSec=` for a unit whose start is not its run (`Patience`): `Span`, as systemd writes one; `APerson`, `infinity`, for a person at the console; `ItsReadiness`, `infinity`, for a unit whose wait no span bounds; or `Tried(Tries)`, each start `each` at most and `count` of them in a row -- `TimeoutStartSec=` and `TimeoutStartFailureMode=kill`, each try killed at its timeout, and the start limit written to hold the tries (`StartLimitBurst=count`, `StartLimitIntervalSec=` of `count` times `each`, three stop timeouts and 2 s), so that a start that never comes up fails the unit for good and what its failure starts runs (CONTRIBUTING §11d, "A start that hangs ends"; measurement 0477). Refused for a oneshot, whose start is its run and its `limits.time`. A notify, holding or forking unit started again within its start limit (`Always`, `OnFailure`) is refused without `Tried` unless its restart or its starts say it is started again for ever (`Recovering`, `Persisting`, `Starts::Unlimited`); `Tried` is refused on any other unit, of nought, and beside a command before or after the program, a condition, a command after the stop, or a holding unit's bounded time |
| `unlimited_starts` | `StartLimitIntervalSec=0`: started however often it is asked, for a oneshot each of several others starts again before it runs |
| `then_starts` | `OnSuccess=<name>.service`: a service started once this one succeeded -- a step that has to reach what this one cannot: the machine started again, `succeeding: Restarts`, on a reason this one left. A name that is no service's, or a template's with no instance, refused |
| `succeeding` | `Said`, or `Restarts`: `SuccessAction=reboot`, the machine started again as the unit succeeds -- for a oneshot that runs no command at all and is started on a condition of systemd's (`conditions`), which a unit that decided left for it; any other refused, as every end of a command but a failure is a success, an `ExecCondition=` that skips among them ([measurement 0234](../measurements/0234-what-a-skipped-unit-triggers.md), systemd 257), and would start the machine again whatever it said. The [updates](updates.md) module's reboot, the [backup](backup.md) module's restart of a restore order |

**How its processes reach the journal** (decision 0256 as amended
2026-12-26, roadmap M0.472). Not an argument: the builder decides it from
what the unit is. journald learns a datagram's unit from its sender's
`/proc` as it reads it, which a process that has ended no longer has, and
`journalctl -u` misses such a line; a stream's unit it takes from the header
systemd writes as it opens the stream where the unit runs as root, and for
another user reads it at the first line, which misses it 2 to 16 times less
often, about 4 times over both rounds measured ([measurement 0431](../measurements/0431-a-short-program-s-lines-and-their-unit.md)). A program of atomos's says its entries by journald's
native protocol where systemd names its standard error the journal's stream
(`JOURNAL_STREAM`, `atomos_journal::STREAM`), and by the stream where not. So
a unit any of whose processes ends by itself withholds the variable
(`UnsetEnvironment=JOURNAL_STREAM`, with why above it): a kind that ends
(`Kind::ends`: `Batch`, `Oneshot`, `Standing`, `Held`), an instance for one
connection (`accepting`), and a command beside its program (`run_if`,
`start_before`, `start_after`, `stop_after`, `reload`) -- systemd gives every
process of a unit one environment, so the program beside it keeps the stream
too; and a unit whose errors reach the console as well, which only the stream
reaches. A drop-in over a package's unit that adds a command withholds it as
well. A timer starts only a run that ends and is over, `Oneshot` or `Batch`: one
that served, or stayed active after its run, would be started once and found
active ever after. A daemon that ends once nobody has asked it for a while --
the scan service, the device signer -- keeps its native lines and their fields
for its whole life: only its last line is at risk, which a unit not run as
root loses by the stream too, now and then (decision 0256 as amended
2026-12-26; roadmap M0.206 makes it sure). The build's audit holds every unit of
every image to it, whoever wrote it ([engine](../../crates/atomos-engine/src/audit/mod.rs)).

Every value a caller gives is written so that systemd reads it back as it was
given, by the one quoting of `atomos-unit-file` (`written::command_line`,
`quoted`, `listed`, `literal`; roadmap M3.340), and each directive reads its
value its own way: a command's words and an
`Environment=` assignment are unquoted with C escapes resolved, though `$` means
something only in the first; `WorkingDirectory=` takes the rest of its line and
only `%` means anything there; `ReadWritePaths=` and the directories are
unquoted with no C escapes, and a directory's name is split again at a colon.
What a unit file cannot say at all is refused by `install`, naming the service:
a NUL byte in a word or a value, a
working directory with a control character or a space at either end, a path
with a control character, a directory's name with a double quote, a
credential's name with a slash or a colon or read from a path that is not
absolute. An environment variable that is not a name never reaches it: a
`Variable` is one, or was never made.

### No unit hands OpenSSL another policy

`Variable::new` refuses `OPENSSL_CONF`, `OPENSSL_MODULES` and
`OPENSSL_ENGINES` (`atomos_program_manifest::BYPASSING`) with `Unsettable::Bypassing`, which
says why: every program on the machine starts its TLS from the machine's one
`openssl.cnf` ([`openssl`](openssl.md), the cryptography standard's section
3.5), and the first would hand a program another file, the other two other
code to load as OpenSSL's. A program whose TLS differs says so in its own
configuration -- its minimum version, suites or groups set as it makes its
context, which OpenSSL takes over the file -- where a reader of that program
sees it. The refusal is the builder's: a service's `environment` and
`boot_in` and a drop-in's `environment` take a `Variable` alone; the only
names the builder writes besides are its own, for a session and the
places of a person's own (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`,
`XDG_CONFIG_HOME` and their kin). A module names its variables as
constants, so that a name it may not set fails the build of atomos itself --
the constant's evaluation panics -- and never reaches an image: `Variable`'s
documentation holds the refused example, and its twin, the same text with a
name taken, compiles in its tests. The [Desktop](desktop.md)'s
`environment.d` file, which the person's service manager hands every one of
its units, is written from the same `Variable`s.

The [kiosk](kiosk.md), [dyndns](dyndns.md) and [services](services.md) are
among the callers of `install`. `enable` is called
by [firewall](firewall.md), [ssh](ssh.md), [time](time.md),
[networkmanager](networkmanager.md), [unbound](unbound.md), [kea](kea.md) and
[health](health.md) for the units their packages ship; `harden` by [time](time.md),
[networkmanager](networkmanager.md), [unbound](unbound.md), [kea](kea.md), [ssh](ssh.md),
[drivers](drivers.md) and [health](health.md) for the daemons Debian ships, each as
whom its `Daemon::user` says: an account of its own (`DaemonUser::Account`) --
`wpa_supplicant` --, with the capabilities its hardening keeps handed
to it (`AmbientCapabilities=`) in the same drop-in, or root for one of the closed list's
cases of a package's daemon (`DaemonUser::Root`, below), said in the drop-in; `timer` by
[storage](storage.md), for each pool's scrub and its error counters' check --
a `.timer` beside a service of atomos's own, which it writes with it, on its
calendar, spread at random by `RandomizedDelaySec=`, `Persistent=yes` where
its moments are more than an hour apart -- one that fires every hour or more
often comes back within the hour anyway, and would touch its stamp on the
pool each time ([REQ-STORAGE-354](../specification/storage.md)) --, enabled
for `timers.target` by a relative link, the service too where it starts as the
timers do (`First::WithTheTimers`: the [threat feeds' fetcher](threats.md)),
a part that is empty, more than one line or holds a `%` refused with nothing
written, and so a service a target wants or that is ordered before a target
([REQ-BOOT-166](../specification/boot.md)): systemd orders a timer before the
service it starts and a calendar timer after `time-sync.target`
(systemd.timer(5)), so the target would wait for the clock to be set, three
minutes at every start of a machine whose clock nothing sets
([decision 0207](../decisions/0207-the-time-service.md)); `disable` by [apt](apt.md) for the timers the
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

### A unit whose program says its act done

A oneshot's start is counted done as its command ends -- as systemd sees
it end. For a command that is the first of a PID namespace of its own
(`PrivatePIDs=yes`, every unit of root's, §12b), systemd may count it done
while the program still runs: its SIGCHLD handler can reap the
intermediary before it read the message that hands the real process over
(roadmap M24.79, "the early count"; no systemd version is promised to end
it, and its end is a fix in PID 1 upstream, decision 0300). A oneshot's
early count is a silent success: what requires the unit starts, and the
act has not ended -- or been done at all.

The kind `Act` (roadmap M24.107; rootsignalwall-report.md §2 (e), §4)
turns that count into a said failure, by systemd's own readiness protocol:
`Type=notify`, `NotifyAccess=main`, `RemainAfterExit=yes`, and the program
says `READY=1` at its act's successful end and never before, then waits
for `sd_notify_barrier(3)`'s barrier -- `BARRIER=1` with a pipe's end,
which systemd closes once it read every message before it
(`atomos_journal::notify::notify_heard`) -- so that its end never comes
before its word; a word systemd has not read, or a barrier it has not
closed, within half a minute is said and the program ends failed -- where
systemd had read the word and only closed the barrier late, the unit
started and fails after. A main process that ends with success before
it said `READY=1` is answered `Result=protocol`, a failed start (systemd
257.13 `service_sigchld_event`, service.c:4020-4030, on the condition
`!RemainAfterExit || NotifyAccess=main`, which `NotifyAccess=main` holds
for a unit that stays active): what requires the unit does not start, and
its `OnFailure=` does. Measured with the units under all loads: 0 early
successes and 2 said failures in 7,710 starts on 257, 0 and 1 in 6,270 on
263, where the oneshots beside them had 2 and 4 silent early successes. Its
start is bounded by its time limit (`TimeoutStartSec=`), as a oneshot's.

`install` refuses the kind, naming why, for a unit with more than one
command -- a step of a oneshot's (`commands`), a command before or after
its start (`ExecStartPre=`, `ExecStartPost=`) or one that decides whether
it runs (`ExecCondition=`, `Service::run_if`), each counted by systemd as
the start is and none saying it is ready -- and for a program that is not
atomos's own by its entry in the table of them (`ProgramManifest::own`):
a unit of several commands or of a foreign program takes the form once
its work is one program of atomos's. A command after its stop
(`ExecStopPost=`) is no part of the start and stays allowed. The brief
asked the refusal "by type"; it is by kind at `install`, as the unit
module holds every other form rule (`unsayable_*`) -- the coordinator's
word of 2026-12-31 -- since a start form that cannot hold those commands
would be a type every module that builds a `ProgramManifest` changes for.
A unit a timer starts takes no `Act` (a timer's service is a oneshot or a
batch run, `timed_alone`): `RemainAfterExit=yes` would leave it active
after its first run, and the timer would start it no more.

**Its cost:** a local socket, the manager's notify socket. Root that says
its act done is root that may open a local socket (`AF_UNIX` alone, its
network namespace still its own), held to [decision
0327](../decisions/0327-who-acts-on-the-service-manager.md)'s form
whatever its case: a `/run` of its own (`TemporaryFileSystem=/run`) that
shows it the notify socket read-only and what its caller names, never the
manager's private socket or its Varlink services; and a user namespace of
its own (`PrivateUsers=yes`), so that no other process's root opens to it
through `/proc/<pid>` -- but for the case that ZFS answers in the machine's
user namespace alone (`Root::machine_users`, decision 0327's one
exception). What arrives on the notify socket is taken from its main
process alone (`NotifyAccess=main`) and said of its own unit; but a
`MAINPID=` naming a process outside the unit systemd takes from a sender
of uid 0, which root in its own user namespace still is to systemd: such
a program could make systemd watch, and stop with its unit, a process not
its own -- as every unit of root's that tells its manager it is ready can
(the early key, the power service): a floor process taken over can have
systemd kill one other process at the unit's next stop. The coordinator
weighed it on 2026-12-31 a weighing within §12b and decision 0327 (as
amended 2026-12-30); roadmap M24.110 drops it once systemd can refuse
`MAINPID=` from a root sender. Its profile writes the
notify socket, as every program's that tells its manager it is ready.

The minimum's check, `atomos-update-floor.service` ([updates](updates.md)),
is the first: its early count, which `boot-complete.target`'s assertion of
its pass already kept from marking a version good (roadmap M9.101), now
fails the check itself, so the fallback starts and the try is counted off.
The other units of root's of one command of atomos's take the form as each
becomes one (roadmap M24.107 names them).

### How each service starts

A service of atomos's own starts in one of three ways, or the last two at
once, and says which by its `activation` (`systemd::Activation`;
STD-PERF-13, nothing resident without need):

- **on demand** (the default, what `Service::declared` gives): when
  something asks for it -- its socket's first connection (`listening`,
  `accepting`, `serving`), its timer (`timer`, `deadline`), its path unit
  (`watch`), another unit that requires, wants, upholds or follows it, or a
  program through the manager. Its unit has no `[Install]` section;
- **with units of atomos's own** (`with: Vec<With { unit, because }>`,
  `Service::with(unit, because)`): whenever one of them starts, as a part
  of it (`WantedBy=<unit>`), each for its reason: a service's unit name, or
  a target of atomos's own (`atomos-*.target`), which its units reach when
  something has happened -- never a target of the boot, nor of anybody
  else's. A service started with one the boot starts is started at every
  boot too, which is why this way says its reason as well;
- **at every boot** (`at_boot: Some(AtBoot { stage, because })`,
  `Service::at_boot`): as `stage`'s target is reached -- `sysinit.target`,
  `local-fs.target`, `timers.target` or `multi-user.target` -- for its
  reason, one line, said beside the targets in the unit as
  `X-AtomosStartedBecause=`, which systemd reads past -- one line for each
  unit in `WantedBy=`, in its order. No way writes `WantedBy=` for a
  service without a reason, so a service started at every boot, or with
  another unit, without one cannot be written; an empty reason, one with
  blanks around it, one that is not one line or holds a `%` or a backslash
  (`systemd::is_reason`), and a unit started with that is neither a service
  nor a target of atomos's own, are refused, naming the unit, before
  anything is written. A service started at the boot and with a unit
  besides names the boot's target first; the boot starts it, and the
  unit's start starts it again only if it is not running then
  (`WantedBy=` of a running unit starts nothing).

A timed service is on demand, or started with the timers for its reason as
well (`First::WithTheTimers(because)`). A deadline (`Deadline`) runs its
service a span into every boot, and so says its reason too, in its timer's
`X-AtomosStartedBecause=`. A service of a person's session's
infrastructure (`person::Unit::Infrastructure`) starts with every graphical
session of theirs and says why the same way, from its `because`; an app
starts by its name on the session bus alone.

The table below is generated from what the modules write -- every service
unit in a case of their golden copies (`crates/atomos-modules/tests/golden/`)
-- by `cargo xtask build golden --package atomos-modules --test activation`, and held to them by that
test, which also holds that every service started without being asked says
why. It reads each unit as systemd reads its start: the unit that wants it,
its socket, its timer, its path unit, its name on the session bus. A
package's own units (Debian's NetworkManager, OpenSSH's server and the like),
which a module runs through the image's preset (`presets::enable`) as their
`[Install]` says, are in it with the reason their line in the preset says.

<!-- @generated by `cargo xtask build golden --package atomos-modules --test activation` from crates/atomos-modules/tests/golden/, from here to the next section; never edited by hand. -->

| Unit | Manager | Module | How it starts | Why it starts without being asked |
| --- | --- | --- | --- | --- |
| `NetworkManager-wait-online.service` | the machine's | networks | as its package's `[Install]` says, enabled by the image's preset | what waits for the network to be online waits for NetworkManager to say it is |
| `NetworkManager.service` | the machine's | networks | as its package's `[Install]` says, enabled by the image's preset | every network the machine is on is brought up by it, and an update reaches the machine through one (Q-383) |
| `atomos-apparmor-profiles.service` | the machine's | hardening | when another unit or a program asks for it |  |
| `atomos-ask-password-serial.service` | the machine's | keyring | by its path unit |  |
| `atomos-backup-delegation.service` | the machine's | backup | at every boot, `multi-user.target` | the datasets the backup needs and its accounts' powers over each pool stand once the pool is imported |
| `atomos-backup-endpoint.service` | the machine's | backup | at every boot, `multi-user.target` | the hub, or a machine fetching its backups back, connects when its own schedule says |
| `atomos-backup-mark-data.service` | the machine's | backup | when another unit or a program asks for it |  |
| `atomos-backup-pull-files.service` | the machine's | backup | by its timer |  |
| `atomos-backup-snapshot-data.service` | the machine's | backup | by its timer |  |
| `atomos-backup-thin.service` | the machine's | backup | by its timer |  |
| `atomos-backup-undecided-files.service` | the machine's | backup | when another unit or a program asks for it |  |
| `atomos-clipboard-history.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-cluster-founding.service` | the machine's | k3s | by its socket |  |
| `atomos-connection-table.service` | the machine's | firewall | at every boot, `sysinit.target` | the connection table is sized for this machine's memory before the kernel's settings and the ruleset load |
| `atomos-consoles-halted.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-consoles.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-desktop-console.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-desktop.service` | the machine's | desktop | at every boot, `multi-user.target` | the machine's person is logged in on its first console as it starts |
| `atomos-device-errors-data.service` | the machine's | storage | by its timer |  |
| `atomos-device-errors-system.service` | the machine's | storage | by its timer |  |
| `atomos-device-vault-kept.service` | the machine's | keyring | at every boot, `multi-user.target` | what takes from the device vault is held back at every start until it is kept |
| `atomos-device-vault-record.service` | the machine's | keyring | at every boot, `multi-user.target` | the device vault's entry in its pool's record is told the keyring once a start |
| `atomos-drawing.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-dyndns.service` | the machine's | dyndns | at every boot, `multi-user.target` | the provider is told the machine's address as it changes, which nothing asks for |
| `atomos-early-key.service` | the machine's | storage | when another unit or a program asks for it |  |
| `atomos-early-unlock.service` | the machine's | keyring | when another unit or a program asks for it |  |
| `atomos-feeds-load.service` | the machine's | threats | by its path unit |  |
| `atomos-feeds-sets.service` | the machine's | threats | with `nftables.service`; by its path unit | the firewall's ruleset declares the feeds' sets empty, to be filled as it loads |
| `atomos-feeds.service` | the machine's | threats | at every boot, `timers.target`; by its timer | the feeds fetched since the last start are taken as soon as the clock is known |
| `atomos-greeter-session-console.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-greeter-session.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-greeter.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-ingress-assessment.service` | the machine's | ingress | at every boot, `multi-user.target` | a network the program does not protect is said at every start, which a version on trial waits for |
| `atomos-ingress-clients.service` | the machine's | ingress | when another unit or a program asks for it |  |
| `atomos-ingress.service` | the machine's | ingress | at every boot, `multi-user.target` | the XDP program stands in front of the network stack from the start |
| `atomos-ingress@admin.service` | the machine's | ingress | when another unit or a program asks for it |  |
| `atomos-ingress@lab.service` | the machine's | ingress | when another unit or a program asks for it |  |
| `atomos-ingress@private.service` | the machine's | ingress | when another unit or a program asks for it |  |
| `atomos-journal-back.service` | the machine's | journal | when another unit or a program asks for it |  |
| `atomos-k3s-authorities.service` | the machine's | k3s | when another unit or a program asks for it |  |
| `atomos-kea@lan.service` | the machine's | networks | with `atomos-ingress@lan.service` | it hands out the addresses of the network its ingress protects, while it does |
| `atomos-kea@private.service` | the machine's | networks | with `atomos-ingress@private.service` | it hands out the addresses of the network its ingress protects, while it does |
| `atomos-keyring.service` | the machine's | keyring | at every boot, `multi-user.target` | the vault is opened as the machine starts, and its secrets are asked of it at any time |
| `atomos-kiosk-console.service` | the machine's | kiosk | when another unit or a program asks for it |  |
| `atomos-kiosk-program.service` | the machine's | kiosk | when another unit or a program asks for it |  |
| `atomos-kiosk.service` | the machine's | kiosk | at every boot, `multi-user.target` | the kiosk's screen is shown from the start |
| `atomos-lease-names.service` | the machine's | networks | with `unbound.service` | the resolver forgets every name it was told when it stops, and is told them again |
| `atomos-node-health.service` | the machine's | health | at every boot, `multi-user.target` | a temperature, a fan or a memory controller past its limit is said as it happens, which nothing asks for |
| `atomos-node-journal.service` | the machine's | telemetry | at every boot, `multi-user.target` | the journal is shipped as it is written, which nothing asks for |
| `atomos-node-security.service` | the machine's | telemetry | at every boot, `multi-user.target` | the journal is shipped as it is written, which nothing asks for |
| `atomos-node-status.service` | the machine's | telemetry | at every boot, `multi-user.target`; by its socket | what the machine is judged by is judged whether anyone asks or not, and a finding is raised in the journal as it is found |
| `atomos-pcrphase-pools.service` | the machine's | keyring | when another unit or a program asks for it |  |
| `atomos-pod-tasks.service` | the machine's | k3s | at every boot, `multi-user.target` | each pod that reaches its bound of tasks is said as it does, which nothing asks for |
| `atomos-pool-create-data.service` | the machine's | storage | at every boot, `local-fs.target` | the pool is created at the first start, before its import, and never again |
| `atomos-pool-create-system.service` | the machine's | storage | at every boot, `local-fs.target` | the pool is created at the first start, before its import, and never again |
| `atomos-pool-import-data.service` | the machine's | storage | at every boot, `local-fs.target` | the pool is imported before its datasets are mounted |
| `atomos-pool-import-system.service` | the machine's | storage | at every boot, `local-fs.target` | the pool is imported before its datasets are mounted |
| `atomos-pool-key-system.service` | the machine's | storage | when another unit or a program asks for it |  |
| `atomos-pool-lost-data.service` | the machine's | storage | at every boot, `multi-user.target` | what the pool lost is said at every start |
| `atomos-pool-lost-system.service` | the machine's | storage | at every boot, `multi-user.target` | what the pool lost is said at every start |
| `atomos-pool-reserve-data.service` | the machine's | storage | at every boot, `local-fs.target` | each kept dataset's room is set once its pool is imported |
| `atomos-pool-reserve-system.service` | the machine's | storage | at every boot, `local-fs.target` | each kept dataset's room is set once its pool is imported |
| `atomos-pool-room-data.service` | the machine's | storage | by its timer |  |
| `atomos-pool-room-system.service` | the machine's | storage | by its timer |  |
| `atomos-power.service` | the machine's | sleep | at every boot, `multi-user.target`; by its socket | the power profile is held, and an empty battery powers the machine off, whether or not a person asks anything of it |
| `atomos-realtime.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-reflect@mdns.service` | the machine's | reflect | at every boot, `multi-user.target` | what it reflects between the networks comes at any time, which nothing asks for |
| `atomos-reflect@ssdp.service` | the machine's | reflect | at every boot, `multi-user.target` | what it reflects between the networks comes at any time, which nothing asks for |
| `atomos-resident.service` | the machine's | sleep | at every boot, `multi-user.target` | what the way to sleep and back reads is in memory before the lid first closes, which no request announces |
| `atomos-resolver-tls.service` | the machine's | networks | at every boot, `multi-user.target`; by its socket | the resolver is served over TLS to the networks from the start |
| `atomos-restore-check-data.service` | the machine's | backup | when another unit or a program asks for it |  |
| `atomos-restore-fetch-data.service` | the machine's | backup | when another unit or a program asks for it |  |
| `atomos-restore-release-data.service` | the machine's | backup | at every boot, `multi-user.target` | what a fetch a stop of the machine cut short left is taken away at the next start |
| `atomos-scrub-data.service` | the machine's | storage | by its timer |  |
| `atomos-scrub-system.service` | the machine's | storage | by its timer |  |
| `atomos-search-feed@.service` | the machine's | desktop | by its socket, an instance for each connection |  |
| `atomos-session-manager.service` | the machine's | desktop | with `atomos-desktop.service` | the session's apps ask for its name as they start up |
| `atomos-session-places-ada.service` | the machine's | storage | at every boot, `multi-user.target` | the places the session's parts bind are made, as their person, before the parts start |
| `atomos-setup-restart.service` | the machine's | setup | with `atomos-setup-installed.target` | a machine atomos Setup installed starts again from the disks it wrote |
| `atomos-setup.service` | the machine's | setup | with `atomos-setup.target` | a machine started from atomos Setup's medium is installed as it reaches its setup |
| `atomos-shell-close-dialog.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-shell-overview.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-shell-panel.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-shell-switcher.service` | the machine's | desktop | when another unit or a program asks for it |  |
| `atomos-ssh-host-key-agent.service` | the machine's | ssh | when another unit or a program asks for it |  |
| `atomos-ssh-host-key-directory.service` | the machine's | ssh | when another unit or a program asks for it |  |
| `atomos-ssh-host-key-open.service` | the machine's | ssh | at every boot, `sysinit.target` | the host key PID 1 handed on is opened before the SSH server starts |
| `atomos-ssh-host-key-seal.service` | the machine's | ssh | with `ssh.service` | a host key made at this start is sealed as the server starts, so that every later start opens the same key |
| `atomos-time-retain-journal.service` | the machine's | journal | by its timer |  |
| `atomos-time-serve.service` | the machine's | time | at every boot, `multi-user.target`; by its socket | the clock is served to the networks from the start |
| `atomos-time-steer.service` | the machine's | time | by its socket |  |
| `atomos-time-wait.service` | the machine's | time | at every boot, `multi-user.target` | time-sync.target is reached once the clock is set, which the boot's timers wait for |
| `atomos-time.service` | the machine's | time | at every boot, `multi-user.target` | the clock is kept for as long as the machine runs |
| `atomos-trim-data.service` | the machine's | storage | by its timer |  |
| `atomos-trim-system.service` | the machine's | storage | by its timer |  |
| `atomos-update-brake-clock.service` | the machine's | updates | when another unit or a program asks for it |  |
| `atomos-update-brake-keep.service` | the machine's | updates | by its timer |  |
| `atomos-update-fallback.service` | the machine's | updates | with `atomos-update-check-failed.target`; by its timer, 15min into every boot | a version on trial whose check of the boot's assessment failed for good falls back at once; a version on trial whose boot never completes runs out of tries (decision 0067) |
| `atomos-update-floor.service` | the machine's | updates | at every boot, `multi-user.target` | the version that runs is held to the minimum the TPM keeps at every start |
| `atomos-update-hardware.service` | the machine's | updates | at every boot, `multi-user.target` | a reader's fault or Secure Boot turned off is said at every start, on every machine |
| `atomos-update-networks.service` | the machine's | updates | at every boot, `multi-user.target` | a version's own administration and update networks are checked at every start, as a version on trial is judged by them |
| `atomos-update-push-a@.service` | the machine's | updates | by its socket, an instance for each connection |  |
| `atomos-update-push-b@.service` | the machine's | updates | by its socket, an instance for each connection |  |
| `atomos-update-raise.service` | the machine's | updates | at every boot, `multi-user.target`; with `atomos-time-synchronised.target` | each start raises the minimum version to the version marked good, after the start is complete, so that no trial waits for it; a raise the clock held back runs once the clock is synchronised |
| `atomos-update-reboot.service` | the machine's | updates | with `atomos-update-trial-restart.target` | a version on trial whose boot did not complete starts again once the trial left its reason, never once its unit is counted done |
| `atomos-update-receive@.service` | the machine's | updates | by its socket, an instance for each connection |  |
| `atomos-update-report@.service` | the machine's | updates | by its socket, an instance for each connection |  |
| `atomos-update-restart.service` | the machine's | updates | when another unit or a program asks for it |  |
| `atomos-vault-opened.service` | the machine's | keyring | at every boot, `multi-user.target` | what needs a secret of the vault is held back at every start until the vault is open |
| `atomos-wake.service` | the machine's | desktop | by its socket |  |
| `atomos-zfs-arc.service` | the machine's | storage | at every boot, `local-fs.target` | the ARC is held to its share before any pool is read |
| `atomos-zfs-hostid.service` | the machine's | storage | at every boot, `local-fs.target` | the host ID is written before any pool is created or imported |
| `console-setup.service` | the machine's | keyboard | as its package's `[Install]` says, enabled by the image's preset | every console shows the machine's font and takes its keyboard's layout once the system is up |
| `echo.service` | the machine's | services | at every boot, `multi-user.target` | a service the configuration declares runs from the start, as it declares |
| `fstrim.timer` | the machine's | apt | as its package's `[Install]` says, enabled by the image's preset | the blocks freed on the data partition are told to its disk once a week |
| `k3s.service` | the machine's | k3s | at every boot, `multi-user.target` | a server of the site's cluster, which its members and workloads reach at any time |
| `keyboard-setup.service` | the machine's | keyboard | as its package's `[Install]` says, enabled by the image's preset | a password asked on the console early in the start is typed in the layout of the machine's keyboard |
| `nftables.service` | the machine's | firewall | as its package's `[Install]` says, enabled by the image's preset | the ruleset stands in front of every network, loaded before the first comes up |
| `pipewire-pulse@36398.service` | the machine's | media | with `pipewire@36398.service` | a client of the person's sound server starts with it, after a crash too |
| `pipewire@36398.service` | the machine's | media | with `user-runtime-dir@36398.service` | the person's sound server runs from their first login to their last |
| `releases.service` | the machine's | services | at every boot, `multi-user.target` | a service the configuration declares runs from the start, as it declares |
| `remote-fs.target` | the machine's | systemd-unit | as its package's `[Install]` says, enabled by the image's preset | what waits for the network's file systems waits for it, at every start |
| `smartmontools.service` | the machine's | health | as its package's `[Install]` says, enabled by the image's preset | every disk's health is watched from the start, and a disk about to fail is said |
| `ssh.service` | the machine's | ssh | as its package's `[Install]` says, enabled by the image's preset | an administrator reaches the machine over the network through it, at every start |
| `sshd-keygen.service` | the machine's | ssh | as its package's `[Install]` says, enabled by the image's preset | the machine's own host key is made at its first start, before the server starts |
| `systemd-boot-check-no-failures.service` | the machine's | updates | as its package's `[Install]` says, enabled by the image's preset | a version on trial is marked good only after a start in which no unit failed (decision 0067) |
| `systemd-pstore.service` | the machine's | systemd-unit | as its package's `[Install]` says, enabled by the image's preset | what a crash left in the firmware's store is kept, and the store emptied for the next |
| `unbound.service` | the machine's | networks | at every boot, `multi-user.target` | names are answered for this machine and its networks from the start |
| `wireplumber@36398.service` | the machine's | media | with `pipewire@36398.service` | a client of the person's sound server starts with it, after a crash too |
| `wpa_supplicant.service` | the machine's | drivers | as its package's `[Install]` says, enabled by the image's preset | a wireless network is joined through it, which NetworkManager asks for as it starts |
| `zfs-zed.service` | the machine's | storage | as its package's `[Install]` says, enabled by the image's preset | it says in the journal what the pools go through, as ZFS finds it |
| `zfs.target` | the machine's | storage | as its package's `[Install]` says, enabled by the image's preset | the pools' units and zed are wanted by it, and it by every start |
| `app-de.ts13.atomos.ArchiveManager.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.ArchiveManager` |  |
| `app-de.ts13.atomos.Calculator.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.Calculator` |  |
| `app-de.ts13.atomos.Clocks.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.Clocks` |  |
| `app-de.ts13.atomos.Console.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.Console` |  |
| `app-de.ts13.atomos.Files.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.Files` |  |
| `app-de.ts13.atomos.SoundRecorder.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.SoundRecorder` |  |
| `app-de.ts13.atomos.SystemMonitor.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.SystemMonitor` |  |
| `app-de.ts13.atomos.SystemSettings.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.SystemSettings` |  |
| `app-de.ts13.atomos.TextEditor.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.TextEditor` |  |
| `atomos-clocks-alarms.service` | a person's | desktop | with every session, `graphical-session.target`; by its name on the session bus, `de.ts13.atomos.Clocks.Alarms` | The session's infrastructure, where the broker that wakes the machine looks for it (decision 0138). |
| `atomos-console-host.service` | a person's | desktop | by its name on the session bus, `de.ts13.atomos.ConsoleHost` |  |
| `atomos-search.service` | a person's | desktop | with every session, `graphical-session.target`; by its name on the session bus, `de.ts13.atomos.Search` | The session's infrastructure: the person's index of names, and the desktop shell's provider of file names (decision 0205, roadmap M22.48). |
| `atomos-secret-service.service` | a person's | desktop | by its name on the session bus, `org.freedesktop.secrets` |  |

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

The baseline is one table, the program manifest's `BASELINE` (decision
0323): this module writes every unit from it, and the claims read it back
from `systemctl show` (a browser's departures from it are the table
`A_BROWSER` beside it, which the kiosk's claim reads too).

Every unit gets these, whatever the caller asked for:

| Directive | Value | Why |
| --- | --- | --- |
| `NoNewPrivileges` | `yes` | No child can gain rights the parent did not have; the one that makes the others hold |
| `ProtectSystem` | `strict` | The filesystem is read-only except for what the service was given |
| `ProtectHome` | `yes` | `tmpfs` for `Exception::OwnHome` alone, its account's home bound in over it (below) |
| `PrivateTmp` | `disconnected` | What it writes to `/tmp` and `/var/tmp` is in a file system in memory of its own — a tenth of the memory, systemd's own bound for one — and gone when it stops; not a directory in the machine's `/tmp`, half of the memory, which one service could fill for everybody (Q-229, [measurement 0052](../measurements/0052-what-a-login-can-take.md)) |
| `TemporaryFileSystem` | `/dev/shm:mode=1777,noexec` | The memory it shares between its processes likewise: a `/dev/shm` of its own, a tenth of the memory; nothing written there is executable, said where the file system is made, as `NoExecPaths=/dev/shm` would replace it with the machine's (measured on atomos-build3, 2026-12-31) |
| `ProtectProc`, `ProcSubset` | `invisible`, `pid` | A process table with nothing else in it |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs` | `yes` | The kernel is not the service's business |
| `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | `yes` | `ProtectClock` is left out for a service granted `CAP_WAKE_ALARM`, which it would take away again, and for one granted the reading of the clock's discipline (`clock: ClockAccess::Read`, `SystemCallFilter=@clock` added), as it refuses even a reading -- with no `CAP_SYS_TIME` in the bounding set the kernel refuses every change; the clock's system calls stay outside `@system-service` and its device behind `DevicePolicy=closed` |
| `RestrictSUIDSGID` | `yes` | No setuid binary it drops can be used to climb back out; left out for a program that opens files beneath a directory with `openat2(2)` and writes nowhere (below, "A program that opens beneath a directory") |
| `RemoveIPC`, `RestrictRealtime`, `RestrictNamespaces`, `LockPersonality` | `yes` | |
| `SystemCallArchitectures` | `native` | |
| `SystemCallFilter` | `@system-service memfd_secret` | The set a well-behaved service uses, and nothing beyond it but `memfd_secret(2)`, which systemd puts in no set: every secret atomos-secret's types hold is kept in the memory it makes, which the kernel itself does not map ([atomos-secret](../../crates/atomos-secret/src/lib.rs)), and a program refused it ends saying so rather than keep a secret in ordinary memory. It gives the program memory of its own alone, counted against its memory-lock limit |
| `SystemCallErrorNumber` | `EPERM` | |
| `MemoryDenyWriteExecute` | `yes` | No page is both writable and executable, so nothing the service was talked into downloading becomes something it runs. On Linux 6.3 and later systemd lays it as `prctl(PR_SET_MDWE)`, which judges each mapping alone: the three rows below hold it, after it, and go with it where a case lifts it, the `noexec` of the unit's own `/dev/shm` kept even there (archreview-r163 R163-3, `WRITE_XOR_EXECUTE`) |
| `SystemCallFilter` | `~shmat shmget` | System V's shared memory refused, after every call the unit is allowed: a segment written through one attach would run through a second, `SHM_RDONLY\|SHM_EXEC`, which the prctl lets through (systemd issue 45482; measured on atomos-build8, 2026-12-31) |
| `NoExecPaths` | `/ /dev /tmp /var/tmp` | Nothing outside `/usr` is executable, nor mapped executable, and the unit's own temporary directories neither, nor `/dev`, which a unit of root's may write: `NoExecPaths=/` reaches no mount systemd makes for the unit and not the machine's `/dev` (measured), so they are named, and each place the unit is granted to write -- its state, runtime, cache and log directories, its writable paths and the destination of each bind it writes through -- is named in a `NoExecPaths=` of its own, the unit's last line of the walls. A memory file written and mapped executable stays possible: no wall of a unit refuses it, `vm.memfd_noexec` neither (measured), and the mandatory access control is to (`memfd_file execute`, decision 0451) |
| `ExecPaths` | `/usr` | What the unit runs, read-only under `ProtectSystem=strict`; a program it runs outside `/usr`, an operator's at the path they wrote, is named in an `ExecPaths=` of its own, itself alone |
| `UMask` | `0077` | What it creates is readable by nobody else |
| `DevicePolicy` | `closed` | The standard pseudo devices — `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` — and what was granted, nothing else; systemd's default lets a unit that granted nothing reach every device |

And these, decided from what the caller described rather than chosen by it,
under a comment in the unit that says atomos decided them:

- `RestrictAddressFamilies` is always written: `none` for a service that reaches
  nothing — empty rather than absent, because an absent directive allows
  everything — and `PrivateNetwork=yes` with it; `AF_UNIX` for one that
  reaches local sockets alone, with `PrivateNetwork=yes` too, as a socket bound
  to a path is reached across a network namespace.
- `IPAddressDeny=any` for every service that opens no socket of IP's --
  every network answer but `Internet`, `Link`, `Ipv4` and `Local` -- and for
  `Local`, beside `IPAddressAllow=` its networks and groups, in that order,
  which take precedence over it: said where
  `systemd-analyze security` scores it, and held by the kernel for every
  socket the service opens itself -- not for one socket activation hands
  it, which its socket unit's own list governs
  (systemd.resource-control(5)).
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
  stage 3 of 6004d425 found the device vault's directory owned so, and the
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
  screen: `PAMName=` with the caller's PAM service, the console named to PAM
  (`TTYPath=/dev/ttyN`, which makes the session the console's for logind, a
  `utmp` entry), started after logins are allowed at all
  (`After=systemd-user-sessions.service`; no console has a getty to make way,
  D-20261226-1715), `RuntimeDirectoryMode=0700` unless its `group_access`
  opens the directory to its group, and `AF_UNIX AF_NETLINK` added to the socket
  families whatever the network says: a compositor's clients connect locally,
  and udev reports screens and keyboards over netlink. A program that draws
  in text (`Screen::Text`) holds the console as its terminal (reset, hung up
  and deallocated around it, `StandardInput=tty-fail`, its output the
  console's) and is granted it, `DeviceAllow=/dev/ttyN rw` —
  the one device it opens itself, because the screen and the input are handed
  over by logind; a policy of the unit's cgroup, which the
  session's processes leave for the scope logind makes for them, so that it
  does not hold for them (Q-154) — and `AF_UNIX AF_NETLINK` added to the socket
  families whatever the network says: a compositor's clients connect locally,
  and udev reports screens and keyboards over netlink. A compositor that takes
  its devices from logind (`Screen::NodesFromLogind`) has the GPUs' render
  nodes bound into its `/dev` of its own (`BindPaths=-/dev/dri/renderD128`
  to `renderD191`), and how Mesa draws in that confinement said after the
  unit's own environment (`MESA_ENVIRONMENT`, measurement 0237): softpipe
  where it draws in software (`GALLIUM_DRIVER=softpipe`), since
  `MemoryDenyWriteExecute` kills llvmpipe, and no shader cache on disk
  (`MESA_SHADER_CACHE_DISABLE=true`), since `ProtectHome` hides the home
  Mesa would keep it in and a cache elsewhere gains nothing measurable. A
  compositor holds no terminal and has no console in its `/dev`: `install` writes beside
  its unit the **console's holder**, `<unit>-console.service`, which runs
  `atomos-init hold-the-console` as `Root::ConsoleHolder` -- the console as
  its terminal, reset, hung up and deallocated around it, the console its one
  device, no capability, no socket, out of the out-of-memory killer's
  reach (`OOMScoreAdjust=-1000`) and out of the workload's (it stands in the
  agent's layer, `base-agent.slice`, decision 0152), stopped and
  started again with the session where its stop or restart is asked for
  (`PartOf=`) but holding the console across an end of the session's own
  -- a logout or a crash -- that the session's restart answers, and its failure the session's (`OnFailure=`
  the same) -- and binds the session's unit to it (`BindsTo=`, `After=`): the
  holder gone, the session ends ([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md),
  rule 2). Refused for a
  dynamic user, whose session would be nobody's, for a PAM name that is not one,
  for a console outside 1 to 63, for a console held by anything but its
  holder, and for a compositor's unit whose own environment says either of
  Mesa's variables again.

**Mounts** (`systemd::dataset`, `systemd::held`, `systemd::in_memory`,
`systemd::bpf`, Q-061), the second kind of unit it writes, because there is no
`/etc/fstab` (master prompt D-30): a dataset of a pool, one held for as long
as a service needs it, memory, or BPF -- nothing found by its UUID or its
label, since what outlives a start lies on a pool
([D-20261229-1348](../planning/decided.md)). Each is written under the name
systemd insists on -- `mount_unit` is what `systemd-escape --path
--suffix=mount` makes of the path, by `atomos_programs::unit_name` -- and
`Where=` is the path that name says, so a doubled slash or a `.` in it cannot
make a unit systemd refuses. Every mount is `nodev,nosuid`; all but a held one
are enabled for `local-fs.target`. A mount of memory or of BPF may take ten
seconds once it runs (`JobRunningTimeoutSec=`); a dataset's mount, and a
held one, ten seconds to mount (`TimeoutSec=`), started once its pool is
imported -- and, for an encrypted dataset, its key loaded -- or what holds
it has started. A relative path, a path with a
`..` part, which systemd names no unit after, a `%`, a line break, a space at
either end or a backslash at the end -- each of which systemd would read back
as something else -- and an option with a comma, a space or nothing in it,
are refused.

What is **deliberately absent** ([§12](../../CONTRIBUTING.md#two-directives-decided)):

- **`PrivateDevices`, for every unit but one with a session.** It takes away
  `/dev/net/tun`, which a VPN needs, and the block devices an installer needs.
  Taking every device away and handing some back is a blanket the caller then
  fights; device access is a positive grant instead, visible in the unit. A
  unit with a `session` is the one that has it: its processes leave the unit's
  cgroup for logind's scope, and the device policy with it, so what they may
  open is held in the mount namespace they keep — `PrivateDevices=yes` and
  the console bound in; a compositor's screen and input are logind's to hand
  over: no input device is in it, and the GPUs' nodes it holds -- every
  card's primary node, which Mesa names the handed card's driver by and no
  person may open (decision 0293, rule 1), and every render node -- give
  it nothing logind did not (Q-154).
- **A way to run as `root` by asking.** `root` is not a name a caller may
  give; it is a closed list of cases (`Root`), each argued in the module, as
  the exceptions are, and said in the unit -- §12b's "never as root unless
  there is no other way". Root adds ownership and nothing else: the bounding
  set is still the grant, the baseline is whole, and **root opens no socket
  but a local one its case argues for** -- `install` refuses root with a
  network, netlink or a session, and with local sockets (`AF_UNIX`) for every
  case but the four that answer or ask over one (`Root::local_sockets`): the
  keyring, its early half, the serial line's password agent and the power
  service -- and, whatever its case, a unit whose program says its act done
  (`Act`), which opens one: the manager's notify socket, the one socket its
  `/run` of its own shows (roadmap M24.107). The
  updater's other units open none: systemd starts the machine again as one
  succeeds, the boot loader's variables and the kernel's clock are read
  inside the sandbox, and a connection is handed in. systemd takes any process of root's that reaches
  `/run/systemd/private` or D-Bus for an administrator, whatever its
  capabilities, and starts what it asks for outside every confinement; and
  the keyring takes a process of root's in a unit for systemd setting that
  unit's credentials up -- so a case that may open a local socket is one
  whose program is this project's own and is argued here, and the updater's
  writer and reporter see an empty `/run` of their own besides. **Such a
  case never reaches the manager but where its case says why**
  ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)):
  it sees a `/run` of its own whatever its caller says, in which the
  manager's private socket and Varlink services are not -- nor any a later
  systemd adds -- and the bus's directory only where its case acts on the
  manager over it (`Root::acts_on_the_manager`, said as
  `X-AtomosManagerByBus=`: the keyring, which restarts a unit whose
  credential it renewed, and the power service, which starts
  `poweroff.target` at an empty battery); and it runs in a user namespace of its own
  (`PrivateUsers=yes`), in which no other process's root, working
  directory or descriptors open to it through `/proc/<pid>` -- the early
  key too, which is derived from the vault's unlock key and reads no pool
  (decision 0258 as amended 2026-12-23). The claim `hardening:manager_out_of_reach` asks it from inside
  each such unit running on the machine when it is asked. Four cases
  are a package's daemon's (`Root::packaged`), which its package's unit runs
  as root and `harden`'s drop-in says why: NetworkManager, until atomos's own
  network manager takes its place (M21.27), smartd and zed, until an account
  of their own is measured to do what they do, and sshd-keygen, whose host
  key is root's as sshd is. `install` refuses them for a unit of atomos's,
  `harden` every other case; and a package's daemon of root's opens a local
  socket, netlink or the network only where its case says why
  (`Root::local_sockets`, `Root::hears_the_kernel`,
  `Root::reaches_the_network`) -- the network NetworkManager alone. And **root
  signals nobody**: each process a root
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
  for but `SIGKILL`, which would change how a service that keeps running is
  stopped: so `install` refuses root of a kind that keeps running (`Simple`,
  `Exec`, `Notify`, `Forking`) -- root runs what runs to its end -- and a
  stop cuts that run short by `SIGKILL` (`KillSignal=SIGKILL`), as `SIGTERM`
  would end a program with no handler outside a namespace, never by a
  `SIGTERM` the kernel drops, after which systemd waits for the program's
  own end or its limit, which held every halt and shutdown during such a run
  (measurement 0358; the build's audit refuses it of every unit). The one
  exception is a case whose program handles `SIGTERM`
  (`Root::answers_its_stop`: the power service's and atomos Setup's, which
  read it from a signal descriptor of their own): it may keep running, the
  signal reaches it, and its unit is stopped by `SIGTERM` and says why
  (`X-AtomosStopAnswered=`), so that the stop is the program's own end,
  never a kill -- the power service's a clean one, Setup's at once, as a
  power cut ends it, saying how far it came (roadmap M8.50). **A stop
  such a unit holds off is waited for only from systemd 258 on** (the
  coordinator's ruling of 2026-12-24 on zfsjoincover's held stop, its
  version corrected by the ruling of 2026-12-27 on the power red). Under
  Debian's 257, `setup_private_pids()` (`src/core/exec-invoke.c`) forks
  with `FORK_NEW_PIDNS` alone, so the program is the executor's child;
  `service_set_main_pidref()` (`src/core/service.c`) marks it
  `main_pid_alien`; and `unit_kill_context_one()` (`src/core/unit.c`)
  returns `!is_alien`, so nothing waits for it. `unit_kill_context()`
  waits only where `cg_kill_recursive()` hit another process, so a program
  alone in its unit that handles `SIGTERM` -- the pools' creation, the
  restore checks -- is cut at once: 20 of 20 stops "Supervising process N
  which is not our child" (257.13, atomos-build20, 2026-12-25). systemd's
  commit 698ac172aa ("exec-invoke: Use FORK_DETACH when forking off pid
  namespace child", first in v258-rc1; not on `v257-stable`) forks
  `FORK_NEW_PIDNS|FORK_DETACH` (exec-invoke.c:2612-2613@v258.3,
  3175-3202@v263), and `pidref_safe_fork_full()`
  (`src/basic/process-util.c:1545-1625@v263`) waits for the intermediary
  to exit, so the program is reparented to the manager before it is
  handed over, and is its child and waited for. The same race ends a
  running service's stop unrecorded: systemd 257 took `atomos-power`'s
  program over as no child of its own, killed it at the stop and recorded
  no exit (QA's look at 639c3aeae1, 2026-12-26), so its guest test judges
  the clean exit only where the journal of the run it names does not say
  so, and fails once a systemd from 258 on says it. The guest test
  `held_stop::a_stop_held_off_in_a_pid_namespace_of_its_own_is_waited_for_every_time`
  (zfsjoincover's, red under 257) is the systemd recipe's acceptance test
  once 258 or later boots in a guest (roadmap M24.78). The one exception
  is a case that cannot see the machine's processes from a namespace of its
  own because it tells who asks it by the asking process's number, or must
  itself lead the session its console is held by (`Root::shares_processes`):
  it runs among the machine's processes, keeps
  running, and says why in its unit, as `X-AtomosMachinePIDs=` in place of
  `PrivatePIDs=yes` -- the rule of 2026-12-14 (roadmap M19.5) that root runs
  to its end in a namespace of its own, and the keyring, its early half and
  the serial agent declare the machine's. Such a case is written without
  `ProtectProc=`: `hidepid=` hides from a process every one whose
  capabilities it does not hold, root's included, and a case with none
  would be shown none of the processes it reads by number; its `/proc` is
  still the processes alone (`ProcSubset=pid`). A user of the moment shares its uid
  with nobody, so the namespace would protect nothing there; a service
  account asks for one where its own instances must not signal one another,
  or where a person stands in front of its program and could lead it
  astray, a kiosk's (`pids: Own`): it then sees no process but its own,
  and is stopped as its program wants (`AsAnything`, by `SIGKILL` there, or
  `Within` for one that may handle `SIGTERM`). The cases:
  - `Root::Storage` -- what makes a pool or a dataset ([storage](storage.md),
    the [backup](backup.md)'s check): ZFS gives a new filesystem's root to
    the uid that makes it, which must be root's, never a uid the next
    service is given.
  - `Root::PoolUpkeep` -- what keeps an imported pool
    ([storage](storage.md), attack-r35-1, roadmap M19.76): its
    reservations, scrub, trim, health and room, each through `/dev/zfs`,
    which is root's alone -- an account it opened to could use a
    delegation stored on a dataset, which whoever holds the disk plants
    without its key. `CAP_SYS_ADMIN` where its act asks for it and none
    where it reads; no socket of any family, a PID namespace of its own,
    the machine's user namespace (it opens no socket, so it is given none
    of its own), and it runs to its end.
  - `Root::HostKey` -- what keeps the SSH host key sealed to the TPM on the
    ESP ([ssh](ssh.md), decision 0065): the key and its sealed copy are
    root's, and `systemd-creds` works as root alone.
  - `Root::Vault` -- the [keyring](keyring.md), which opens the vault at
    boot and holds it (Q-115, decision 0031): the vault's keys are root's,
    and NetworkManager, which asks it for two of them, is root (Q-120).
    Keeps running among the machine's processes, local sockets alone.
  - `Root::EarlyKey` -- the keyring's early half, which opens the key of the
    first pool's encrypted datasets before the local filesystems (Q-399);
    as the keyring.
  - `Root::VaultOpened` -- the vault's gate, `atomos-vault-opened.service`
    ([keyring](keyring.md), Q-499, roadmap M7.34): it looks whether the
    keyring made its socket that gives secrets, in the keyring's runtime
    directory, which is root's alone. No socket of any family, and it runs
    to its end.
  - `Root::DeviceVault` -- the device vault's gate,
    `atomos-device-vault-kept.service` ([keyring](keyring.md),
    D-20261225-0413-3): it asks the keyring once, over its socket in the
    keyring's runtime directory, which is root's alone, whether it holds the
    device vault open. Local sockets alone, a PID namespace of its own, and
    it runs to its end.
  - `Root::DeviceVaultRecord` -- the pool's act that reads the device
    vault's record, `atomos-device-vault-record.service`
    ([storage](storage.md), D-20261225-0413-3): it reads and writes the
    record of what the pool was given, with `CAP_SYS_ADMIN` (`zfs set`) and
    `/dev/zfs` alone of the devices, and says one word to the keyring on its
    socket, the one path of a `/run` of its own. Local sockets alone, a PID
    namespace of its own (`ProtectProc=invisible`), no bus, nothing that
    falls back, and it runs to its end. The one case that runs in the
    machine's user namespace (`Root::machine_users`; decision 0327's point
    4 and its one exception): ZFS answers there alone, and its unit says so
    in a comment line where every other case writes `PrivateUsers=yes`.
  - `Root::PasswordAgent` -- systemd's password agent on the serial line
    (Q-115): it answers a question of the keyring's on the socket the
    question names, and asks whether the process behind it is still there
    by its number. Keeps running among the machine's processes, local
    sockets alone.
  - `Root::Update` -- the updater's units of root's ([updates](updates.md),
    decisions 0067, 0078, 0097, 0098): the slots' partitions, the ESP, the
    TPM and the firmware's variables are root's. Each runs to its end in a
    namespace of its own, with no socket of any family -- but the
    minimum's check, which says its act done (`Act`) over the notify
    socket alone, behind a `/run` of its own, in a user namespace of its
    own.
  - `Root::KernelParameters` -- what gives the kernel at every start a
    parameter only the running machine knows: the ARC's most, of its memory,
    and the host ID, of its machine ID ([storage](storage.md#the-arc),
    decision 0054), and the connection table with the SYN proxy's thresholds,
    of its memory ([firewall](firewall.md), measurement 0097). OpenZFS's
    module parameter, `/etc/hostid` and the files of the image's that
    `systemd-sysctl` and the ruleset read are root's, and none asks a
    capability of root, so the unit holds none and may write those paths
    alone (`ReadWritePaths=`, beneath `ProtectKernelTunables=yes`).
  - `Root::ConsoleHolder` -- the holder of a compositor's session's console
    (decision 0293, rule 2): the leader of a session of its own whose
    controlling terminal the console is, in root's name, which no process of
    the person's can end -- a holder in the person's name would let the
    console go to the person's processes as it ended. It holds the console's
    descriptor and nothing else. Keeps running among the machine's
    processes, so that it is the leader itself, with no socket of any family.

  A service that must own what it leaves and reach a network -- the
  [backup](backup.md)'s restore -- runs as a service account of its own,
  made through [account](account.md).
- **A way to lift a directive.** The exceptions are a closed list of *cases*,
  each writing into the unit what was lifted and why
  ([§15](../../CONTRIBUTING.md#15-exceptions), item 6). A caller names
  the case, never the directive -- seven cases today:
  - `Exception::Browser` (Q-109), each part measured — Chromium does not start
    without it: `MemoryDenyWriteExecute` and `ProcSubset` lifted, because it
    compiles the pages' scripts and reads the processor and the memory from
    `/proc`; `RestrictNamespaces` *narrowed* to `net pid user` rather than
    lifted, the three its sandbox confines each page in; and `chroot` allowed
    beyond `@system-service`, which the sandbox shuts each page out of the file
    system with.
  - `Exception::PacketFilter` (decision 0086): `bpf` allowed beyond
    `@system-service` -- the one call that loads the XDP program, makes its
    maps and attaches it -- and nothing lifted.
  - `Exception::PacketFilterTable` (decision 0086): the same call, for a
    unit with no capability at all that opens the one pinned table its
    group may write and writes it -- the clients that hold a lease -- and
    nothing lifted; a case of its own so that its reason says what it does.
  - `Exception::RealtimeGrant` (decision 0253): `RestrictRealtime` and
    `ProtectProc` lifted, `ProcSubset=pid` kept -- setting another user's
    thread's realtime policy is its work, and it reads that caller's
    `/proc/<pid>/limits` and `/proc/<pid>/task`.
  - `Exception::ContainerHost` (decision 0148, Q-550, §15.17): every
    directive lifted, `NoNewPrivileges` too, for k3s alone, with
    `Root::ContainerHost`.
  - `Exception::OwnHome` (D-20261226-1659, §15.20): `ProtectHome` *narrowed*
    to `tmpfs` -- every home, `/root` and `/run/user` an empty file system --
    and the home of the account it runs as bound in over it (`BindPaths=`),
    named by the writer from the account's name; nothing lifted, no right
    added. Said only of a named account (`User::Fixed`), refused of a user
    of the moment or root: the [storage](storage.md) module's unit that makes
    the places of a person's home as the person.
  - `Exception::ChangeFeed` (decision 0205): `fanotify_init` and
    `fanotify_mark` allowed beyond `@system-service` (systemd puts both in
    `@privileged`), which mark a person's home's whole file system for the
    search's feed of its changes; and `ProtectHome` *narrowed* to
    `read-only` rather than lifted, as the feed opens each home's mount point
    where the mount table names it and writes none. That it opens them with
    `openat2(2)` is its program's, below.
- **A program that opens beneath a directory** (REQ-PERM-280, roadmap
  M0.512). systemd's `RestrictSUIDSGID=` cannot read the flags `openat2(2)`
  holds in a struct, so its seccomp rule answers the call `ENOSYS` as a
  whole (systemd.exec(5)), and a program that opens beneath a directory
  through no link has no other way to. Whether a program does is no
  caller's ask and no case: its crate declares `opens_beneath = true` in
  `[package.metadata.atomos]`, the table of programs carries it
  (`atomos_programs::Program::opens_beneath`), and atomos-conformance's
  C-HARDENING-4 holds the declaration to the code -- declared exactly where
  a crate the program links names `openat2` outside its tests, the two
  wrappers of the call aside, each held to name it only within its own
  `openat2`. A unit that runs such a program -- named by its row
  (`ProgramManifest::program`) or by its path, as its start, a oneshot's
  step or what runs before, after or on a reload, all under the one filter
  -- then has `RestrictSUIDSGID=` left out of its walls, with the reason in
  a comment where the line would be -- only where that costs no
  protection: the unit runs as a user fixed in the image, never one of the
  moment (`DynamicUser=` implies the directive whatever the unit says),
  under `NoNewPrivileges=yes`, and writes nowhere but what is its own
  unit's alone and gone when it stops (`ProtectSystem=strict`, no writable
  path, no state or runtime directory, nothing of a person's or a
  session's bound in), so that no set-user-ID file it could make is there
  for another. `install` refuses any other unit of such a program
  (`Walls::beneath_unlifted`) until the coordinator rules it a case with
  its reason. The feed of a
  home's changes is one today; a person's units lift the directive for the
  same property ([desktop](desktop.md)).

### What is typed at a console

The kernel's own keymap is a US keyboard's: a passphrase typed on another
layout before the machine's keymap is loaded is another string, and the
person with the right secret is refused -- the TPM counting the tries where
it checks one (REQ-VAULT-98). So the builder orders every unit whose program
takes what is typed at a console after the unit that loads the keymap,
`systemd::KEYMAP_LOADED` -- console-setup's `keyboard-setup.service` today;
the move to `systemd-vconsole-setup.service` (the coordinator's
D-20261227-1347-3, roadmap M24.21) changes that one constant. Which units
those are is read from the program's walls, not asked of the caller
(`systemd::takes_what_is_typed`): one that may write a question for
systemd's password agents (`/run/systemd/ask-password`, or a directory above
it, among its writable paths or shown to write into a `/run` of its own,
[decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)), one
granted the serial line a passphrase is asked on (`Device::SerialLine`), and
a session that draws in text on a console (`Screen::Text`), which reads its
keys from it. A program whose
walls allow none of these cannot read a keystroke of the console's; a
compositor's session reads its keyboard by its own layout. The edge is
written into the unit's `Wants=` and `After=` whatever the caller listed,
once -- the loader started where nothing else started it, and waited for;
and with a unit that asks the agents, `install` lays a drop-in over
systemd's own console agent,
`systemd-ask-password-console.service.d/20-atomos-keymap-<service>.conf`,
one for each unit that asks and named by it, so that two modules that ask
never write one file (§11c), with the same `Wants=` and `After=` --
systemd's unit orders it after `systemd-vconsole-setup`, which Debian's
systemd does not ship. No unit that asks at a console is written without the
edge; a test over every unit of every example's image reads the units as
systemd merges them and holds each to it, with its breaker.

A serial line takes no keymap of the machine's -- the terminal at its other
end sends what its own layout types -- and its agent is ordered all the same:
one rule for every reader of a question, at no cost, since the question
itself waits for the keymap. No unit asks before the root: `atomos-init`
asks nobody, and the early key's unit, the first to ask, runs in the root
before the local filesystems, as `keyboard-setup.service` does (it orders
itself before `local-fs-pre.target` and after nothing).

### Only this module writes a unit

A unit in an image is a record of this module's, rendered, or it is not
there; the property is held by construction rather than by searching the
code for unit text (archreview-r16 R16-5). The image's tree itself -- the
module kit's `Rootfs`, which every module and the engine write through --
refuses a file, a link or a hard link in any of systemd's directories
(`atomos_objects::in_systemd_s_directories`: those it reads units
from, `UNIT_DIRECTORIES`, the list the configuration's own rule against a
file copied there reads too, those it runs generators from,
`GENERATOR_DIRECTORIES`, the managers' environment generators among
them, those it reads presets from, `PRESET_DIRECTORIES`, and those it runs
programs from at shutdown or around sleep,
`SHUTDOWN_AND_SLEEP_DIRECTORIES`), and a link or a file above one of
them, to every writer --
`write`, `put`, `link`, and so [system-file](system-file.md)'s four --
with `Error::Reserved` (`Reserved::Units`): a link there is loaded as the unit it points
at, a generator's link runs a program that writes units, and a link above
them decides where they are. And `remove` takes away no file or link
there -- what this module placed, a drop-in holding a package's unit to
the baseline, or a package's own mask or drop-in. This module takes back
what it placed and the links a package's script made to start a unit
(`Rootfs::remove_unit`, by the same grant: `presets::apply`,
`presets::take_back_for_people`), and nothing else: a package's unit,
drop-in or mask is the package manager's. One writer reaches them,
`Rootfs::place_unit`, which takes a `UnitGrant`; the grant's one
constructor is refused by Clippy everywhere but the files
`ci/owners.tsv` grants it to -- this module, and the cache's reader of a
layer, which puts back what this module placed -- and here it is held by a
`Builder`, a value whose one field is private to this module, so that
nothing outside it can make one. Every unit and drop-in this module
renders -- services and their sockets, mounts, timers, deadlines,
targets, a person's units, the drop-ins of `condition`, `change`,
`harden`, `bound`, `boot_check` and the rest
-- reaches the image through its one private function `write_unit`, and
every link it makes there -- a unit enabled by the preset, a check named,
a generator placed (`generator`), a unit enabled for every person
(`enable_for_people`) -- through `link_unit`. What `place_unit` places is noted in the tree's own record
of units (`Rootfs::placed_units`): each path with the entry placed, its
bytes or target, its mode and its owner, for as long as nothing else
changes it -- the sandbox's work over it, a removal or a restore takes it
out -- kept beside the tree like the packages atomos built, and carried
through the cache by a mark on each path of a step's layer. No other
module, and not the engine, holds a constructor of raw unit text: the
keyring's units, the updater's and every other module's are `Service`
records handed to `install`. `carried` drop-ins lie outside systemd's
directories by its own refusal, where atomos-trial-generator reads them,
and are rendered here and written as the system files they are.

Each unit and drop-in is built as the typed form of `atomos-unit-file`, the
one reader and writer of systemd's unit files (roadmap M3.340): its
sections in order, each directive a name and a value, and the one text of
that form, so that the same description gives the same bytes (§13) and a
value its text could not carry as it is -- one that spans lines, has a
blank at an end, ends in a backslash that would continue it or makes a line
of systemd's `LONG_LINE_MAX` -- is refused
by `install`, naming the service. Before a unit is placed, `write_unit`
reads its text back with the same crate's reader, as systemd 257's parser
reads it: a line systemd would refuse or pass over, or a directive it does
not know in its section, is refused before anything is written.

What a package brings there is the package's: its units and the links
its scripts make come in by the package manager in the sandbox, or are
laid from its archive when the root is laid
(`atomos_engine::bootstrap`), as somebody else's software's work
(`Rootfs::undergo`), and a package atomos builds holds its own units in a
package's tree (`Rootfs::payload`), which reaches an image only by the
package manager. Those doors, and the two that put a tree back as it was
(`Rootfs::restore`, `Rootfs::seeded`), ask nothing of what they put in,
so no module writes through them: Clippy refuses each everywhere but the files
`ci/owners.tsv` grants it -- the sandbox, the root's unpacking, the build's
tools, the cache's reader of a layer, OpenZFS's package, and tests -- each
with an `expect` that says why. The tree's other writers refuse a file or
a link in or above systemd's directories, and `remove` takes none away --
the builder's or a package's: Debian's mask of `sudo.service` taken away
would start what the System V generator makes of its script. The links a
package's script makes for the system's manager are decided by the
image's preset after every install (`presets::apply`, through this
module's grant), which keeps systemd's own (`OWN`) and `fstrim.timer`,
which the root enables and every image keeps (`apt::ROOT_UNITS`); those
it makes for every person's (`/etc/systemd/user`), where the image has no
preset, are taken back (`presets::take_back_for_people`). A module that
runs such a unit enables it here (`presets::enable`; `enable_for_people`:
PipeWire's, by the media module).

The positive oracle is an equality of two enumerations
(`Built::units_are_the_builders`, in
`crates/atomos-modules/tests/common/mod.rs`): every file and link a build
left in systemd's directories that the stand-in image -- what Debian's
packages lay -- did not hold, with its bytes or target, its mode and its
owner, against the tree's record of units, entry for entry; the set
equal to the set a module's step wrote itself through the tree; and each
file with the header this module writes. It holds every golden case and
every machine of every example project built in process
(`every_unit_of_every_example_machine_is_the_unit_builder_s_by_its_record`).
A unit brought past the builder, header and all, or a unit of the
builder's changed after it was placed, breaks it. The same machines built
for real -- Debian's root, the sandbox, the archive, every package's
script run -- are held to it too (`tests/example_units.rs`, over the
network): every file and link in systemd's directories is the builder's,
entry for entry, or one a package ships by dpkg's lists, or one of the
named links every image keeps, and nothing else.

A test image's own units -- the daemon that answers the claims, the
journal's hand-over (its socket and the copier of each connection), the
access points, atomos Setup's two stand-ins and the test's slices, which its
layer lays after the image's archive and never in the tree, each laid
without systemd's default dependencies saying how it meets a stop of the
machine -- are
this module's too, in a case of their own (`systemd::tested`, roadmap
M3.259): each a `Tester` that says the walls of the baseline it lifts and
why, and the capabilities, address families, devices and the paths below
`ProtectSystem=strict` it keeps, those the kernel recorded it using over
the acceptance tier's claims (measurement 0574);
and the drop-ins the test lays over the image's own units, a closed list of
what none of them lifts a wall by, and the two the claims' daemon copies over
a unit its breaker breaks. The case renders and places nothing: it
hands the test image's layer the files, and the tree's door into systemd's
directories stays this module's grant alone. What the construction leaves
open: the delivery's drop-ins over a measured image's units
(`atomos_engine::deliver`, roadmap M0.101), the one writer of a unit's text
beside this module and the claims' breakers.

### The exposure each unit says

Every service unit the module renders, and every hardening drop-in `harden`
lays over a package's unit, ends its `[Service]` section with the score
`systemd-analyze security` gives it, as `X-AtomosExposure=` -- a key systemd
reads past. The module computes it from the text it has just written
(`systemd::exposure`): systemd 257's table of 81 checks with their weights,
and what each check reads of a unit, taken from its source; for a drop-in,
from the package's unit with the drop-in over it. No number is kept by hand
and none is added for room: the running machine holds the unit to exactly
what its walls earn (`hardening:exposure/every_unit_held`, and the unit's own
claim where it has one), and an oracle test scores every unit of every
example with `systemd-analyze security --offline`, check by check, so that a
systemd whose weights differ fails the build. systemd reads two checks two
ways: the running machine counts `PrivateMounts=` as implied by
`PrivateTmp=`, `ProtectSystem=` and the like, `--offline` counts it unset as
set; and the running machine counts an allowed address as the loopback's
only as `127.0.0.0/8` or `::1/128`, `--offline` any loopback address
([measurement 0506](../measurements/0506-the-two-readings-of-systemd-analyze-security.md)).
The ceiling is the running machine's. Every ceiling an example's unit says
stands in one committed table,
`crates/atomos-modules/tests/golden/hardening/ceilings.txt`, beside the checks
of systemd's its grants leave open beyond the baseline's own: a change that
raises a ceiling changes its row, and names there the check its grant opened,
for the review to read -- never a widening that comes along unseen.

### What the build asks of every unit

The module refuses what it is asked to write; a package's unit, a drop-in
over one that is not this module's, and the units the engine adds to an
image built for a test never pass through it. So the
build's audit of the finished image (`atomos_engine::audit`, §12b) reads
every service unit of the tree -- the one in `/etc/systemd/system` before a
package's of the same name, a masked one or an alias not read, and every
drop-in over it from both directories (the unit's, its prefixes', and
`service.d`), in the order systemd reads them -- and refuses four things:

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
  numbers (`X-AtomosMachinePIDs=`). The [keyring](keyring.md) module's three
  say so, as their cases write it: the keyring and its early unit read which
  unit asks them from `/proc/<pid>/cgroup`, the process the kernel names
  by its pidfd, and the serial line's password agent asks whether the process
  behind a question is still there; the updater's units of root's have a
  namespace of their own. A package's units are the
  package's: Debian runs its own as root by the dozen;
- a unit of any writer's whose commands each run the first process of a
  PID namespace of its own (`PrivatePIDs=yes`) and that is stopped by a
  signal the kernel does not give such a process from outside -- any but
  `SIGKILL`, `KillSignal=` unsaid or reset among them -- and says nothing of
  why its program answers it (`X-AtomosStopAnswered=`): its stop would wait
  for the program's own end or systemd's limit, and every halt and shutdown
  with it (measurement 0358);
- a unit that runs a program of atomos's in a process that ends by itself,
  with the journal's stream named to it (no `UnsetEnvironment=JOURNAL_STREAM`
  in force): the program of a oneshot, of a service a timer starts -- by its
  name or by `Unit=` -- or of an instance of a socket that accepts, and any
  command beside a unit's program. The timers and sockets are read as systemd
  loads them, drop-ins and masks included. A daemon that ends once idle is
  let through, as the unit builder writes it; the person's own units (the
  user manager's) are not read.

The test layer's unit, `atomos-testd`, is outside the image's tree; it is
root's, and none of the first four. The claim
`hardening:root_in_its_own_pids` asks the third of systemd on the running
machine, and a unit of root's written there without either breaks it -- a
reason of spaces alone is none --, as does one written there that both runs
in a namespace of its own and says why it needs the machine's, which
contradicts itself; `hardening:stops_reach_their_services` asks the fourth
of every service unit systemd knows there, with every drop-in it reads --
`/run`'s and an instance's among them, which the image does not hold -- and
a unit written there in a namespace of its own and stopped by `SIGTERM`
breaks it.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `the_hardening_baseline_is_there_whatever_the_caller_asked_for` | L1 | A plain service, one reaching the network, and one with a capability, a writable path and a named user all carry the baseline |
| `nothing_a_caller_can_say_turns_a_baseline_directive_off` | L1 | Granting paths, capabilities and the network leaves `ProtectSystem=strict` in place |
| `a_unit_that_writes_in_its_account_s_home_sees_that_home_alone` (`tests/systemd_exceptions.rs`) | L1 | `Exception::OwnHome` of a named account: `ProtectHome=tmpfs`, `BindPaths=` its home, its reason in the unit, no `ReadWritePaths=`, every other directive of the baseline as without it; a named account without it keeps `ProtectHome=yes`; a user of the moment and root refused, saying it runs as no named account |
| `a_service_runs_as_a_user_of_its_own`, `a_named_account_is_rendered_for_a_service_that_owns_files` | L1 | `DynamicUser=yes` by default; `User=` and `Group=` when named, and never both |
| `root_is_one_of_the_cases_argued_here_said_in_the_unit_and_never_a_name`, `root_runs_only_what_runs_to_its_end` | L1 | A case of root's that runs in a namespace of its own (`Root::Storage`) writes `User=root` and `Group=root` with its reason above them and `PrivatePIDs=yes`, keeps its bounding set, the baseline and `RestrictAddressFamilies=none`; root with local sockets where its case gives no reason for them, the network or netlink refused; root of a kind that keeps running refused where its case does not share the machine's processes; `root`, `0` and `00` as a name refused; a user of the moment given no PID namespace. The cases that keep running among the machine's processes are the [keyring](keyring.md)'s, held by its tests |
| `a_unit_of_roots_written_for_the_machine_runs_in_a_pid_namespace_of_its_own` (engine, `tests/audit.rs`) | L1 | The audit's third rule: a unit of root's in `/etc/systemd/system` without `PrivatePIDs=yes` -- none, `no`, taken back by a later line or a drop-in, or written outside `[Service]` -- or with an empty declaration refused; every way systemd reads yes, the declaration, a drop-in that gives it, a user of the moment, an account and a package's unit let through |
| `a_user_of_the_moment_says_why_it_leaves_nothing_behind` | L1 | A dynamic user that may write a path, or reaches ZFS, refused without `leaves_nothing` and let through with it, the unit saying `X-AtomosLeavesNothing=`; one that makes a dataset refused whatever it says; a declaration from a named account or root, or one that is not a line, refused |
| `a_user_of_the_moment_that_may_leave_something_behind_is_refused`, `a_user_of_the_moment_that_leaves_nothing_behind_is_let_through`, `a_unit_of_roots_that_may_reach_the_keyring_it_is_given_by_is_refused`, `the_finished_image_is_asked_who_its_services_run_as` (engine, `tests/audit.rs`) | L1 | The audit of every unit: a path beside its own directories however it is said -- quoted, continued, bound -- and `/dev/zfs` by path or class refused, from a package's unit and through every kind of drop-in; its own directories, the declaration, a value taken back, a named account, `/etc` over a package's, and a masked unit let through. Root given the keyring's credential refused wherever `AF_UNIX` is left open, as systemd reads every way to say the list, and let through with none of it, or as another user |
| `a_unit_whose_program_ends_by_itself_withholds_the_stream_and_one_that_serves_does_not`, `a_command_beside_a_serving_program_withholds_the_stream_from_the_unit`, `an_instance_for_one_connection_and_a_unit_that_speaks_to_the_console_withhold_the_stream`, `a_drop_in_that_adds_a_command_withholds_the_stream_and_one_that_adds_none_does_not`, `a_timer_starts_a_run_that_ends_by_itself_and_never_one_that_serves` (`tests/systemd_streams.rs`) | L1 | REQ-IMAGE-344: every kind that ends (`Batch`, `Oneshot`, `Standing`, `Held`; `Act` in `tests/systemd_acts.rs`, whose program must be atomos's own) writes `UnsetEnvironment=JOURNAL_STREAM` with why above it, every kind that serves writes none; a condition, a command before, after, after the stop and a reload beside a serving program each withhold it from the unit; an instance for one connection, answering over it or in the journal, a unit whose errors reach the console and one that halts the machine withhold it, the console's reason said once; a drop-in that adds a command before, after or after the reload withholds it, one that adds none does not; a timer writes a run that ends with it withheld and refuses every kind that serves, nothing written |
| `a_unit_whose_ending_program_of_atomos_s_may_say_its_lines_natively_is_refused`, `a_unit_whose_programs_of_atomos_s_serve_or_whose_ending_programs_are_another_s_passes`, `a_build_refuses_an_image_whose_oneshot_of_atomos_s_may_lose_its_last_lines` (engine, `tests/audit.rs`) | L1 | REQ-IMAGE-345, the audit's rule of a program's last lines, by breakers: a program of atomos's run by a oneshot, beside a serving program (`ExecStartPost=`), by an instance of a socket that accepts, by a service a timer starts by its name or by `Unit=`, by a drop-in over a package's oneshot, and a oneshot whose withholding a later drop-in takes back (`UnsetEnvironment=`) each refused, naming the unit, the program and its key, and each let through once a drop-in withholds the variable; a serving program of atomos's, a oneshot of another's program, a template whose socket does not accept and a command a drop-in takes back let through; the build refuses the image |
| `a_user_of_the_moment_leaves_nothing_behind_it` | L1 | Every command that makes a pool or a dataset refused -- inline however it is joined, before, after, and in a script the step wrote; what makes nothing, a binary, and a script the image was given (not read) let through; root and a named account may write and make |
| `a_unit_whose_program_says_its_act_done_waits_for_its_main_process_and_stays_active`, `root_that_says_its_act_done_sees_the_notify_socket_alone_of_run_in_namespaces_of_its_own`, `a_unit_that_says_its_act_done_runs_one_program_of_atomos_s_own_and_nothing_beside_it`, `a_unit_that_says_its_act_done_is_held_as_every_unit_whose_start_is_its_run`, `no_timer_starts_a_unit_whose_program_says_its_act_done` (`tests/systemd_acts.rs`) | L1 | `Act`: `Type=notify`, `NotifyAccess=main` once, `RemainAfterExit=yes`, `TimeoutStartSec=` and no `RuntimeMaxSec=`, `AF_UNIX` alone in a network namespace of its own; of root's, a `/run` of its own showing the notify socket alone, `PrivateUsers=yes` and `PrivatePIDs=yes`, where the same case's oneshot keeps `RestrictAddressFamilies=none` and the machine's `/run`; a step, a command before or after its start, one deciding whether it runs, and a program not atomos's own each refused, naming why (roadmap M24.107); root that says its act done with the network, a patience of its start and a backoff refused; a timer of it refused, nothing written |
| `a_service_that_reaches_nothing_gets_a_network_of_its_own`, `what_a_service_may_reach_decides_the_families_it_may_open` | L1 | The network answers and the address families each one allows; netlink added to them, a service that reaches nothing keeping its network of its own |
| `a_service_held_to_the_local_networks_reaches_their_addresses_and_its_groups_alone`, `a_reach_of_the_local_networks_systemd_would_read_otherwise_is_refused` | L1 | `Local`: `IPAddressDeny=any` and `IPAddressAllow=` exactly its networks and groups, IP's families, the machine's namespace; prefixes of one bit and of each family's full length written as they are; no network refused with nothing written |
| `a_service_started_by_its_socket_is_handed_it_and_its_socket_is_enabled` (`tests/systemd_sockets.rs`) | L1 | A service its socket starts, its socket of records (`ListenSequentialPacket=`) or a stream (`ListenStream=`), handed it as its standard input, enabled for `sockets.target` |
| `a_capability_is_granted_positively_and_never_by_default`, `the_same_capabilities_written_two_ways_are_one_grant` | L1 | An empty bounding set written out; grants sorted and deduplicated |
| `a_device_is_something_a_service_asks_for_and_nothing_else_reaches`, `the_same_devices_asked_for_twice_are_one_grant`, `every_device_in_the_list_names_a_path_the_kernel_has` | L1 | `DeviceAllow` only for what was asked, under a closed policy whether anything was or not |
| `a_group_of_system_calls_is_refused_by_name_after_the_baseline_s_and_never_by_default` | L1 | `~@mount` after the baseline's call set when asked for, once however often it is, and no line of it otherwise |
| `a_service_held_for_another_is_stopped_once_nothing_needs_it_and_never_by_default` | L1 | `StopWhenUnneeded=yes` in `[Unit]` for a held service, and never otherwise |
| `a_browser_is_a_case_with_three_differences_and_one_call_more` | L1 | The browser's case lifts `MemoryDenyWriteExecute` and `ProcSubset`, narrows `RestrictNamespaces` to `net pid user`, adds `chroot` right after the baseline's call set, says so, and every other directive stays |
| `a_plain_unit_carries_the_one_baseline_and_a_browser_s_departs_from_it_by_its_table` | L1 | Every directive of `BASELINE` is written into a plain unit with its value, and a browser's unit lifts and narrows exactly what `A_BROWSER` says: the tables the claims read |
| `a_session_on_a_console_is_the_console_s_and_logind_s` | L1 | A session writes its PAM service, its console and everything around it, starts after logins are allowed, opens only its console of all devices — a compositor's `/dev/dri` exactly every card's primary node and every render node, and no console; the render node beside it when granted — and gets `AF_UNIX AF_NETLINK` with whatever its network allows |
| `a_mount_is_named_as_systemd_names_its_path_and_where_matches_it` (`tests/systemd_mounts.rs`) | L1 | Dashes, a leading dot, characters beyond ASCII, doubled slashes and `.` are named as systemd names them, and `Where=` is the path the name says |
| `a_mount_that_cannot_be_said_is_refused_and_nothing_is_written` (`tests/systemd_mounts.rs`) | L1 | A relative path, `..`, something that is not a device, `%`, a line break, a trailing space or backslash, and an option with a comma, a space or nothing in it |
| `a_mount_that_cannot_be_written_says_which` (`tests/systemd_mounts.rs`) | L1 | Where the unit or the device's drop-in would go is taken, and the refusal names the file |
| `systemd_verifies_every_mount_under_the_name_it_insists_on` (`tests/systemd_mounts.rs`) | oracle | Every name is `systemd-escape --path`'s, and `systemd-analyze verify` loads each unit — it refuses one whose `Where=` is not its name's path. A name with a colon is held to the first and not given to the second, which cannot process such a file at all |
| `a_compositor_s_confinement_says_how_mesa_draws_in_it` | L1 | A compositor's session says `GALLIUM_DRIVER=softpipe` and `MESA_SHADER_CACHE_DISABLE=true` after its unit's own environment, beside its render nodes; a session that draws in text has its unit's environment alone |
| `a_session_that_cannot_be_said_is_refused` | L1 | A dynamic user, a PAM name with a slash or none at all, console 0 and console 64, and a compositor's unit whose own environment names `GALLIUM_DRIVER` or `MESA_SHADER_CACHE_DISABLE` are each refused, and nothing is written |
| `a_session_whose_group_connects_to_its_socket_opens_its_runtime_directory_to_the_group` | L1 | `GroupAccess::Connect` on a session writes `RuntimeDirectoryMode=0750` once, in place of the session's 0700, keeps the baseline's `UMask=0077`, and is refused for a user of the moment |
| `a_program_in_front_of_a_person_sees_no_process_but_its_own` | L1 | `Pids::Own` writes `PrivatePIDs=yes` for an account's unit, once for root's, and nothing where the machine's is kept; `SupplementaryGroups=` names the group it joins |
| `a_seat_session_s_program_runs_in_its_account_s_slice`, `a_slice_of_an_account_s_is_refused_where_it_would_say_nothing_or_nobody_s` | L1 | `Slice::Account` writes `Slice=user-<uid>.slice` once and `OOMPolicy=kill`, `Slice::Layer` its layer's slice once and no `OOMPolicy=`; an account's slice or its session slice beside a session, for a user of the moment or for root refused |
| `everything_a_rich_caller_needs_reaches_the_unit`, `every_kind_restart_and_capability_has_a_name_systemd_knows` | L1 | The rich face reaches the unit, with the names systemd uses — a credential from the keyring's socket among it, and the ceiling on open files and the two bounds on swap |
| `an_early_service_keeps_the_shutdown_s_default_dependencies_and_its_own_order` | L1 | An early unit says `DefaultDependencies=no`, `Conflicts=shutdown.target` and `shutdown.target` after its own `Before=` units, with and without them |
| `a_shutdown_waits_for_an_early_unit_it_does_not_end` | L1 | `AtShutdown::Awaited` writes `Before=shutdown.target`, no `Conflicts=` and `Slice=system.slice`, `Ended` both and its layer's slice; `Awaited` on a unit with systemd's default dependencies, or on any but the consoles' unit and the one loader of the enforced profiles, refused -- a loader of one profile by the template's old name among them |
| `a_unit_that_halts_a_machine_whose_desktop_keeps_the_consoles_off_the_screen_puts_them_back` | L1 | `Halted::ConsolesPutBack` adds `atomos-consoles-halted.service` to the unit's own `OnFailure=` units, `OnItsConsoles` nothing; a unit that halts without saying where, or says it and halts nothing, refused with nothing written |
| `the_pcr_barrier_is_laid_only_for_a_step_that_uses_the_tpm_stack` | L1 | Decision 0065's barrier refused a step short of either need of the TPM stack, or, while Debian's packages lay the image, of a package that meets it, or carrying no `Halted`; laid with `FailureAction=halt` and `Before=network-pre.target`, and `OnFailure=atomos-consoles-halted.service` where the step carries `ConsolesPutBack` alone |
| `what_runs_once_it_is_up_runs_in_order_after_its_program` | L1 | Each `ExecStartPost=` after `ExecStart=`, in the order given, and a word of one holding a NUL byte refused like any command's |
| `each_way_of_stopping_says_what_its_program_needs_and_nothing_else` | L1 | For a user of the moment, in the machine's PID namespace, `AsAnything` writes nothing, `AsAnSshAgent` `SuccessExitStatus=2` alone, `KilledWithinSeconds` `KillSignal=SIGKILL` and `TimeoutStopSec=5s` |
| `a_stop_reaches_the_first_process_of_a_pid_namespace_by_the_signal_it_takes` (`tests/systemd_runs.rs`) | L1 | Over the user (of the moment, an account in the machine's namespace or its own, root's of a case in its own -- whose program handles no `SIGTERM`, and the power service's, which does -- or sharing the machine's) and the way of stopping: `PrivatePIDs=yes` and `KillSignal=SIGKILL` exactly where each command runs first of a namespace of its own, `AsAnything` stops it and its program handles no `SIGTERM`; the power service's case, `AsAnSshAgent` and `Within` never `SIGKILL`, and say why `SIGTERM` reaches their program (`X-AtomosStopAnswered=`) exactly there; `KilledWithinSeconds` `SIGKILL` and `TimeoutStopSec=5s` in every case, and nothing said of a `SIGTERM` it is never sent |
| `a_unit_in_a_pid_namespace_of_its_own_is_stopped_by_a_signal_that_reaches_it`, `a_drop_in_has_the_last_word_on_how_a_unit_in_its_own_pid_namespace_is_stopped` (engine, `tests/audit.rs`) | L1 | The audit's rule of a stop: a unit with `PrivatePIDs=yes` stopped by `SIGTERM` -- unsaid, said, reset by an empty assignment, taken back by a later line, said outside `[Service]` -- or another signal, or with a bound alone or an empty declaration, refused with what to do; `SIGKILL` by each of its names, the declaration, the machine's namespace, a drop-in that takes the namespace back and one that says `SIGKILL` let through, one that resets the unit's `SIGKILL` refused; a package's unit refused by the audit of the whole tree |
| `every_service_unit_systemd_knows_is_claimed_stopped_by_a_signal_that_reaches_it` (config, `tests/expectations/hardening.rs`) | L1 | The claim `hardening:stops_reach_their_services` against a `systemctl` that answers for each unit: its own namespace stopped by `SIGTERM` -- without a declaration, with an empty or a blank one -- named, once however often systemd lists it; `SIGKILL` loaded or installed alone, an instance, the machine's namespace and a declaration let through, a template never asked; its breaker writes such a unit and its mend takes it away |
| `the_same_description_renders_the_same_bytes` | L1 | Determinism |
| `a_unit_lands_where_systemd_looks_and_is_enabled_by_a_link`, `installing_twice_ends_in_the_same_state` | L1 | The unit carries the system-file header; the enabling link is relative; a second run is not refused |
| `a_unit_can_be_stopped_from_starting_and_saying_it_was_not_enabled_is_not_an_error` | L1 | `enable` and `disable` make and remove the link |
| `every_awkward_word_is_written_so_that_systemd_cannot_misread_it` | L1 | A specifier, a variable, a space, a quote, a backslash, a lone `;`, a control character and an empty word are each escaped, and a word that needs nothing is left alone |
| `systemd_reads_every_word_the_way_it_was_written` | oracle | The build machine's systemd (`systemd --test`, which loads units without starting anything) reads each of those words back as the word it was |
| `every_awkward_field_is_written_so_that_systemd_cannot_misread_it` | L1 | A working directory, an environment variable, writable paths and directories holding a specifier, a variable, a space, a quote, a backslash, a colon and a control character are each written the way their directive reads them |
| `systemd_reads_every_field_the_way_it_was_written` | oracle | systemd reads each of those back as the value it was, without a warning and without taking a colon for a link |
| `what_a_unit_cannot_say_is_refused_rather_than_misread` | L1 | Each value a unit file has no way to say is refused — a credential's name with a slash, a colon or `..`, one read from a relative path or a path with a space among them — and nothing is written |
| `a_ceiling_on_open_files_below_a_program_s_fewest_is_refused` | L1 | A ceiling on open files below four -- a program's three standard streams and one file more -- is refused, and nothing is written; 4, 32 and 1025 are written |
| `systemd_reads_every_unit_shape_without_a_complaint` | oracle | Every kind, restart, capability, device, exception, user -- root in each of its cases among them, and a user of the moment that says `X-AtomosLeavesNothing=` -- and network, and a unit given credentials — one read from a path with a `%` — that asks the kernel over netlink, loads without a warning — an ignored directive would be a service running without it — and `systemd-analyze verify` accepts each unit |
| `a_drop_in_resets_the_conditions_before_it_asks_its_own`, `what_a_drop_in_cannot_say_as_it_was_given_is_refused` | L1 | `condition` writes the reasons, one empty condition, then each condition asked, a `%` doubled; each value a drop-in cannot hold as given is refused, and nothing is written |
| `systemd_reads_exactly_the_conditions_a_drop_in_lays_over_a_unit` | oracle | With Debian's keygen unit beside the drop-in, systemd lists exactly the conditions asked — the first boot gone, the `%` a `%` |
| `a_change_replaces_the_command_rather_than_adding_one`, `a_change_of_one_part_writes_that_part_alone`, `a_change_of_its_stop_alone_replaces_the_package_s_stop_with_its_commands_in_order`, `what_a_change_cannot_say_as_it_was_given_is_refused` | L1 | `change` writes the reasons, the description with its `%` doubled, the reset and the new command, what runs after it, the stop's reset and its commands in order, the credential, the environment and what runs once it reloaded; a change of credentials alone leaves the command alone, and one of the description alone writes no service part; each value it cannot hold as given is refused -- a value of two words, with a `$` or empty -- and nothing is written; a variable's name that is none is no `Variable` |
| `Variable`'s `compile_fail` example, and `a_constant_naming_a_bypassing_variable_is_the_twin_that_compiles_with_a_name_taken` | L1 | A constant naming `OPENSSL_CONF` fails the build of atomos; the example is the twin that compiles, the refused name the one difference (REQ-SEC-246) |
| `a_name_that_bypasses_the_machine_s_openssl_policy_is_refused_and_every_other_name_taken`, `a_name_is_taken_exactly_where_it_is_one_and_bypasses_nothing` | L1 | `Variable::new` by partition: each of `BYPASSING` refused as bypassing; `HOME`, `SSL_CERT_DIR`, `OPENSSL_CONF_INCLUDE`, `_` among the names taken; an empty name, one starting with a digit, one with a `-`, a space, a `=` or a letter outside ASCII refused as no name -- and, over generated names, one taken exactly where it is a name and none of the three |
| `systemd_reads_a_change_as_it_was_written` | oracle | With Debian's keygen unit beside the drop-in, given a stop of its own, systemd runs one command where the package ran its own, and then the second, and to stop it the change's two commands in their order and nothing of the package's — each word the word it was, a space, a quote, an empty word, a `%` and a `$` among them — requires and starts it after what was named, calls it what it was called, and complains about no line, the credential's included |
| `a_slice_is_bounded_by_a_share_of_the_memory_and_swaps_only_where_it_may`, `what_a_bound_cannot_say_is_refused`, `a_share_no_memory_is_or_more_kept_than_held_is_refused` | L1 | `bound` writes the reasons and, in the section named for the unit's kind -- a slice's, a scope's, a service's -- the share held, the swap's bound as `0` where it may not swap or a share where it may, and what is kept, a share or a size; each value it cannot hold as given is refused -- a unit of another kind, a name or a reason it cannot say, a share of none or more than all of the memory, a size of none, more kept than held, a bound that says nothing -- and nothing is written |
| `a_directory_in_memory_of_its_own_is_a_tmpfs_of_a_share_of_the_memory`, `a_directory_in_memory_that_cannot_be_said_is_refused` | L1 | `in_memory` writes a tmpfs mount at the path, its share with the `%` doubled, and enables it; a path that is not absolute, a reason with a `%` and a share of none or more than all are refused, and nothing is written |
| `a_dataset_is_mounted_once_what_it_needs_has_started_and_not_waited_for_before`, `a_dataset_that_cannot_be_said_is_refused` | L1 | `dataset` writes the dataset as what is mounted, `Type=zfs`, what it needs required and waited for, ten seconds from its start and no job timeout, and, waiting for a key, none of a mount's default dependencies; a path that is not absolute, a name that is no `<pool>/<name>`, nothing that imports it, a unit's name that is none, an option of two or none and a reason of two lines are refused, and nothing is written |
| `systemd_verifies_a_dataset_s_mount_and_the_import_it_waits_for` | oracle | `systemd-analyze verify` loads a dataset's mount beside an early import unit with `/dev/zfs`, the disks and a time limit |
| `systemd_reads_a_directory_in_memory_as_a_tmpfs_of_its_share` | oracle | systemd, in test mode, reads it as a tmpfs where it was asked, its options with the share as a share, and complains about no line |
| `a_packet_filter_is_a_case_with_one_call_more_and_nothing_lifted`, `a_packet_filter_s_table_is_a_case_with_the_same_call_and_its_own_reason` | L1 | Each of the two cases adds `bpf` after `@system-service` and says why; nothing else of the baseline moves |
| `a_bpf_file_system_of_its_own_is_its_owner_s_and_runs_nothing` | L1 | `bpf` writes the mount at the path, `Type=bpf`, `nodev,nosuid,noexec,mode=0750` and the owner given, enabled for the local file systems; a relative path and a reason a unit cannot hold are refused, and nothing is written |
| `systemd_reads_a_bpf_file_system_as_its_owner_s` | oracle | systemd, in test mode, reads it as a BPF file system where it was asked, with its options, and complains about no line |
| `systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory` | oracle | systemd, in test mode, reads each drop-in as shares of the memory of the machine it runs on, to the page, and complains about no line: a quarter and no swap; three fifths, three twentieths in swap -- of the memory, not of the swap -- and three tenths kept (`MemoryLow`); `system.slice`'s 8 % guaranteed (`MemoryMin`) with no bound of its own; every account's quarter over `user-.slice`, the person's own drop-in over `user-1000.slice` after it; and a template's 4 MiB over its instance, in bytes |
| `a_socket_a_unit_cannot_say_as_it_was_given_is_named_and_one_it_can_is_not`, `the_socket_unit_says_where_it_listens_whose_it_is_and_how_many_it_serves`, `an_instance_reads_its_connection_and_answers_where_it_was_described_to`, `an_instance_whose_errors_reach_the_console_keeps_them_there` | L1 | A socket that accepts connections: each part refused where a socket unit cannot say it, at nought and one past the limit; `Accept=yes` and its limits, its owner and mode or its port's options, the description's `%` doubled; the instance's streams where `Answers` puts them, one `StandardError=` alone |
| `a_service_that_accepts_connections_is_a_template_beside_its_enabled_socket`, `a_service_that_listens_and_accepts_at_once_or_at_no_port_is_refused` | L1 | The template `<name>@.service`, its socket and the `sockets.target.wants` link, the places a step declares the ones written; one socket, one way |
| `each_way_a_command_runs_is_said_by_the_prefix_systemd_reads_it_by`, `a_script_s_dollars_and_percents_reach_the_shell_as_they_were_written` | L1 | `-`, `+` and `-+`, the reason above a `+` line; a shell script's `$` and `%` reach the shell as written |
| `a_deadline_starts_its_service_once_a_span_after_it_and_is_enabled_for_the_boot`, `a_deadline_that_cannot_be_said_as_it_is_is_refused_with_nothing_written` | L1 | A deadline's timer, its ordering and its link; a part that cannot be said refused, nothing written |
| `a_failed_check_falls_back_only_where_versions_are_signed_and_the_step_says_which`, `a_step_that_carries_no_word_or_another_is_refused` | L1 | `Failed::of` and the step's input, `OnFailure=` the target that wants the fallback in the check's drop-in where it falls back and nowhere else; a step carrying no word, or another, refused |
| `a_carried_drop_in_says_each_action_and_the_limit_where_systemd_reads_them`, `a_carried_drop_in_of_a_slice_s_bounds_leaves_each_number_out`, `a_carried_drop_in_inside_the_units_directories_or_of_broken_lines_is_refused` | L1 | A carried drop-in's actions and run limit, its reasons; a slice's bounds left without a value; one in the units' directories, relative, of a broken line, of a setting that is no slice's bound or of one beside a service's actions refused |
| `a_check_is_ordered_on_what_it_reads_and_judged_on_its_first_start` | L1 | `boot_check`'s whole drop-in for a check that reads the TPM: before the target, the fallback, `Wants=` and `After=` its target and device, nothing that restarts it though its unit restarts by itself; an own unit's link relative, a package's absolute; `made_a_boot_check` names both places and the preset's line |
| `a_check_whose_pass_is_its_own_file_has_the_target_assert_it` | L1 | A check that names its pass has `boot-complete.target` assert it, `AssertPathExists=` in `boot-complete.target.d/<unit>.conf`, which `made_a_boot_check` names; a check without one asserts nothing; a pass that is relative, or holds a space, a `%` or a line's end, refused (roadmap M9.101) |
| `every_check_s_drop_in_is_its_order_its_fallback_and_its_prerequisites` | L1, property | Over generated units -- their names, own or a package's, and what their files say of restarting, or nothing -- both failures and the prerequisites: the drop-in exactly its order, its fallback and its prerequisites, written out from systemd.unit(5); the unit's own file untouched |
| `a_target_requires_conflicts_and_is_isolated_to_after_both`, `what_a_target_cannot_say_is_refused_naming_it`, `a_tree_that_refuses_the_target_is_said_naming_it` | L1 | A target's requirements, conflicts and ordering, isolatable, placed by the builder; a name, a unit or a line it cannot say refused with nothing written; a tree that refuses it said naming it |
| `a_reached_target_says_its_description_alone_and_refuses_what_it_cannot_say` | L1 | A reached target's one directive, its `Description=`, placed with its reason; a name that is no target's, a line of two or a specifier's `%` refused with nothing written |
| `the_run_after_a_failure_is_started_in_debug_unless_a_failure_starts_others`, `a_service_of_atomos_s_own_that_runs_until_it_is_stopped_is_watched_and_no_other`, `an_unwatched_service_of_atomos_s_own_is_refused_and_a_watched_one_is_written` (`tests/systemd_restarts.rs`) | L1 | A decision table of `restart` against `on_failure` for `RestartMode=`; the partitions of `watched`; the refusal of an unwatched service of atomos's own, naming why |
| `every_service_an_example_writes_is_watched_and_restarted_in_debug_as_its_lines_ask` (`tests/hardening.rs`) | L1 | Every service every example machine's units hold: `RestartMode=` as its `Restart=`, its span and `OnFailure=` ask, and `WatchdogSec=` on each of atomos's own that keeps running, but a console's holder, which may open no socket |
| `Built::units_are_the_builders` (in every golden case, `tests/golden.rs`), `every_unit_of_every_example_machine_is_the_unit_builder_s_by_its_record` | L1 | The unit files and links a build leaves in systemd's directories are, entry for entry, the tree's record of units and the ones a module's step wrote through this module, each file with its header -- in every golden case and every machine of every example project |
| `a_unit_brought_beside_the_builder_fails_the_units_oracle_header_and_all`, `a_link_of_the_builder_s_changed_after_it_fails_the_units_oracle` | L1 | The oracle's breakers: a unit the sandbox brings, header and all, and a link of the builder's another writer changed |

They are in `crates/atomos-modules/tests/systemd.rs`, those of a timer
and a path unit in `crates/atomos-modules/tests/timers.rs`, those of the
accepting socket, the commands, the deadlines, the targets and the drop-ins
in the unit module's own sources (`src/systemd/accepting.rs`, `commands.rs`,
`timers.rs`, `targets.rs`, `drop_ins.rs`, `mod.rs`), those of the memory's bounds in
`crates/atomos-modules/tests/systemd_bounds.rs`, those of who a
service runs as in `crates/atomos-modules/tests/systemd_users.rs`, those of a mount's unit
in `crates/atomos-modules/tests/systemd_mounts.rs`, and those
of a dataset's mount in
`crates/atomos-modules/tests/systemd_datasets.rs`, those of a unit whose
failure halts the machine, the consoles' unit the shutdown waits for and
decision 0065's barrier in `crates/atomos-modules/tests/systemd_halts.rs`,
those of the closed list
of exceptions in `crates/atomos-modules/tests/systemd_exceptions.rs`, and
those of the XDP program's file system in
`crates/atomos-modules/tests/systemd_ingress.rs`.
They read the unit back, which is level one and proves only that the text is
what was meant -- except the oracles, which ask systemd itself (§7) and run in the
mechanism stage. What the machine does with a unit is claimed by the
expectations of the module that installed it, answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `hardening:confined/<unit>` | L3 | systemd's own measure of what the unit may do, `systemd-analyze security`, held under the ceiling the unit says (`X-AtomosExposure=`) on the running machine (Q-091) |
| `hardening:running/<unit>` | L3 | systemd, asked on the machine, says the unit is active |

For units that `enable` linked, the acceptance boot of the office gateway
example (`crates/atomos-cli/tests/qemu.rs`) waits for `Started ssh.service`,
`Started atomos-time.service` and `Finished nftables.service` — L4. For units
the preset disables, `hardening:not_periodic/<timer>` for apt's and dpkg's
timers asks `systemctl is-enabled` on the machine (L3) -- where the image
keeps its package tooling: where it does not, the timers went with it, and
systemd knows no such unit. `manuals:not_shipped/man-db.timer` and its
service's, and `networks:not_shipped/NetworkManager-dispatcher.service`,
ask that systemd knows no such unit, as dpkg does not unpack them.

## Pitfalls

- **The command is not run by a shell.** It is a list of words, and each
  reaches the program as written: a `|`, a `$`, a quote or a space inside an
  argument is that character, and nothing a shell would have made of it
  happens. Each word is escaped on its way into `ExecStart=`.
- **The command is an absolute path**, the one the image has. systemd has no
  `PATH` to search here.
- **A service writes nowhere but its state directory.** `ProtectSystem=strict`
  makes the rest of the filesystem read-only and `ProtectHome=yes` hides `/home`;
  its state directory is the one place it may keep anything between boots --
  but for the paths it was given (`writable`), and for a unit excepted as
  `Exception::OwnHome`, which sees no home but its account's own, bound in
  over an empty `/home`, and writes there.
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
    socket: pci-0000:00:10.0
    tagged: false

services:
  - name: iperf
    package: iperf3
    command: [/usr/bin/iperf3, --server]
    speaks: [tcp/5201]
    reachable_from: [home]
```

### Realistic

The same server on the office's gateway, reached from the network it
provides and from no other -- and, as the gateway carries the office's
traffic, asked by a test of its own whether it answers in time: an
application nobody tests is a finding on such a machine
([`application-without-tests`](../warnings/application-without-tests.md)):

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:11.0
    tagged: false

dns:
  upstream: [9.9.9.9, 149.112.112.112]

vault:
  unlock: passphrase

services:
  - name: iperf
    package: iperf3
    command: [/usr/bin/iperf3, --server]
    speaks: [tcp/5201]
    reachable_from: [private]

tests:
  - name: iperf-answers-in-time
    latency: tcp/5201
    within: 200ms
    from: private

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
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
