# The build sandbox: what it protects, and from what

A security analysis of the sandbox that runs Debian's maintainer scripts
during a build ([the sandbox](sandbox.md), [decision
0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md)), and of
the recipe's sandbox of one id that the build facility builds in (roadmap
M24.6; [below](#a-recipes-namespace-the-builders-own-id)). It names what is protected and
what the sandbox is up against. For each boundary it says how it holds, and
how it is tested. It assesses every residual, and gives the handling decided
for each. It is kept in step with the code: a change to the sandbox that
moves a boundary changes this page in the same commit.

## What is protected

| Asset | Why it matters |
| --- | --- |
| The build machine: the operator's account, files and network | A build runs code atomos did not write; it must not reach past the tree it builds |
| The image's integrity: every file, owner, mode and capability | An image is signed and booted on other machines; a wrong owner is a security fault there |
| The build's honesty: a run that went wrong says so | A silent difference is worse than a failed build |

## What runs in it, and what it is up against

| Source | Trust | What it can do |
| --- | --- | --- |
| Debian's packages, their maintainer scripts | Signed by Debian, checked against the archive's signed index ([0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)) | Run any program as root of the namespace, or as any id of its range, for as long as the step runs |
| The operator's configuration | The operator's own | Chooses the packages; runs nothing in the sandbox itself |
| atomos's own modules | atomos's code, reviewed | Ask the package module for packages by name; the one module granted it installs a package it built, and each recipe of the closed list is run by its own module, with places and names refused unless they are such; no module hands the sandbox a command: the three doors that make a grant are the module kit's, `pub(crate)`, so a call from another crate does not compile, and each way through them is refused by the `clippy` stage outside the files `ci/owners.tsv` grants it: the image's cache builders' step, which names no program, is held to `atomos_engine::image_caches`, the stage that runs it over the finished image (CONTRIBUTING §3, §15.18, roadmap M15.127). Code that reaches a granted program as data runs: a package atomos built carries its module's maintainer scripts, until decision 0300's base layer (M24.3); a recipe's sources run as its build runs them, held to their pinned digest; and dpkg and the maintainer scripts read and run what modules wrote into the image -- held by review and §12a |
| A compromised package (the supply chain) | Not trusted: the case the boundaries are for | Everything the row above can, with intent |
| A local user of the build machine | Not trusted | Run `atomos` as themselves, which makes a user namespace |
| `newuidmap` and `newgidmap` | The build machine's, set-user-ID root: §15's exception 4 | Map the range `/etc/subuid` and `/etc/subgid` give the person building, and no other; asked by the package path alone |
| A recipe's build system (`configure`, `make`) over its official release | Held to its pinned hash and its project's signature (decision 0056) | Run any program as the namespace's root -- the person building -- over a read-only root, writing `/source`, `/build`, `/destination` and `/tmp` |

The sandbox does not defend against the operator, and it does not judge what
a package installs. Judging that is the job of the checks that run after it
([integrity](#integrity-after-the-run)) and of the scan.

## The boundaries

### The namespace: a range of ids, the caller's own

The programs run in a user namespace that maps 0 to the caller and 1 to
65535 to the first 65,535 of the caller's subordinate ids (0055). Whatever
they do on the build machine, they do as the operator's account or as an id
the machine set aside for that account, and nothing more:
- the range is the one `/etc/subuid` and `/etc/subgid` give the caller;
  `newuidmap` and `newgidmap` map no other, and nobody else's;
- the helpers are run at `/usr/bin`, never found through `PATH`, with an
  empty environment;
- the supplementary groups the caller had are dropped before anything runs.

The namespace has the namespaces that go with it:
- **Mount:** the tree is made the root with `pivot_root`, and the build
  machine's root is detached, not merely out of sight.
- **PID:** a `/proc` of its own; the build's own processes are not in it.
- **UTS and IPC:** its own name, and no shared memory with the machine.
- **Network:** a namespace with nothing in it but its loopback, which is
  brought up before the programs start -- by the build, the namespace's
  owner, on every machine alike, through a socket of that network the
  sandbox hands it, closed before the sandbox goes on
  ([residual R5](#residuals)): a program that serves and asks itself
  reaches itself. The packages are fetched before the programs run,
  so the programs reach nothing else: not the mirror, not the build
  machine.

**Where the range cannot be mapped**, no program runs: under
`no_new_privs` the helpers lose `CAP_SETUID`, and a machine may lack them or
the range. A build there succeeds from the cache alone; a step that would run
a program is refused before the tree is written out, with
`Error::Unready` naming the cause and the fix. Nothing falls back to running
the programs another way.

**Tested:**
- `a_root_of_its_own`: the tree is the root, and the old root is gone.
- `somebody_else`, `credentials_read_back`, `before_and_after`: what a
  program is, as the kernel says.
- `an_account_a_script_made`: a `postinst` adds an account, gives it a
  directory and writes there as it; every owner is in the image, and on the
  build machine under the range.
- `past_the_range`, `under_no_new_privs`: the two refusals.
- The networked package test: the owners Debian gives, and `SO_PEERCRED`,
  `CLONE_PARENT` and `O_TMPFILE` as Debian's Perl asks them.

**The kernel attack surface:** inside, the programs hold capabilities over
their own namespaces. `CAP_NET_ADMIN` over an empty network and
`CAP_SYS_ADMIN` over their own mounts reach kernel code that unprivileged
code otherwise cannot. This is why Ubuntu restricts user namespaces. It is
narrowed in two ways:
- **On every machine, by withholding:** before the programs start, the
  capabilities that reach the kernel's own code leave their bounding set, the
  namespace's `user.max_user_namespaces` becomes 0, and `no_new_privs` is
  set ([residual R6](#residuals)). The kernel keeps all three; nothing a
  program does undoes them.
- **On Ubuntu, by AppArmor:** the programs run under a profile of their own,
  stacked on the sandbox's, that has no `userns`, no `mount`, and only the
  capabilities owners need ([residual R5](#residuals)).
- **On every machine, by the confinement of a program action** (roadmap
  M15.93, [residual R19](#residuals)): last before the first program starts,
  the programs' process lays on itself what every program inherits --
  limits of each process's data, a file's size and its user's processes,
  and no dump; a Landlock domain that lets the programs read and run
  everything in the tree and write beneath what they may write -- today
  the whole tree -- and make no device anywhere; and a seccomp filter that
  answers the calls that reach past the sandbox without a capability --
  io_uring's, the kernel's keyrings, `bpf`, `perf_event_open`,
  `userfaultfd`, another process's memory, `ptrace`, a file's handle -- as
  calls the kernel does not have, and a socket or a pair of them of any
  family but `AF_UNIX`, `AF_INET`, `AF_INET6` and route netlink as one of
  a family or a netlink protocol the kernel does not have
  (`EAFNOSUPPORT`, `EPROTONOSUPPORT`), which programs go on from: shadow's
  `groupadd` without the kernel's audit. The calls the withheld capabilities refuse already --
  mounts and namespaces -- the filter leaves to them, so that each refusal
  is held the one way it is, and `chroot` too: a root of its own beneath
  the tree, which the Landlock domain holds as it holds every path
  (`atomos_confinement::program`).

### A recipe's namespace: the builder's own id

A recipe (roadmap M24.6) runs in a user namespace that maps 0 to the
person building and nothing else, written by the build for a namespace it
owns (`user_namespaces(7)`): no helper is asked, so `no_new_privs` changes
nothing, and nothing of the machine's ranges is reachable from in there.
- **Nobody else to be.** Every other id is unmapped: a program's `chown` or
  `chgrp` to one is `EINVAL`, and a `setuid` to one is refused. What the
  programs make is the person building's on disk.
- **No groups to drop.** The kernel denies `setgroups` in such a namespace
  before the map is written; the caller's supplementary groups stay, as the
  overflow group to every program ([R17](#residuals)).
- **A read-only root.** The recipe's root -- the toolchain -- is a bind of
  the tree the build wrote, read-only, `nosuid`, `nodev`; nothing a program
  does changes it, so no fingerprint of it is needed. `/source`, `/build`,
  `/destination` and `/tmp` are directories of one file system in memory,
  the sandbox's own, held to the step's room (R18), each bound at its
  place, writable, `nosuid`, `nodev`; nothing of them is on the build
  machine's disk.
- **One output, read inside.** What comes back is `/destination`, read by
  the namespace's first process once every program has ended with the PID
  namespace -- never through a link, a device node or pipe refused -- every
  path root's. A link in it is kept as its text and never followed, and a
  second name of a file outside `/destination` cannot be made: each place
  is a mount of its own, though the four share one file system, and
  `link(2)` across two mounts is `EXDEV`.
- **Privilege only as data.** A set-ID file nobody declared, a file
  capability (which no declaration carries), or a declaration of a path the
  programs did not make, of a file's second name or of one path twice
  refuses the build; sources are laid `0644` whatever the builder's umask: what
  the image gets of privilege is the recipe's own data. A second name is
  given what its file was declared.
- **Taken away by the warden.** Everything the build laid out is the
  person building's, and the sandbox's warden takes it away as it takes the
  package path's tree -- after the build, and when the build is killed --
  through descriptors that follow no link and cross no mount
  ([sandbox.md](sandbox.md#it-takes-its-tree-away-again-killed-or-not)), so
  a link a program left, or put in a directory's place, leads nowhere
  outside. Where the subordinate ids cannot be mapped, the warden maps the
  builder's own id alone, and needs no helper either.
- **Everything else as the package path's**: the PID, mount, UTS and IPC
  namespaces, the empty network, the sandbox's own `/proc`, `/dev` and
  `/sys`, `pivot_root` with the old root detached, the withheld capabilities,
  `no_new_privs` and the AppArmor change ([R5](#residuals),
  [R6](#residuals)).

**Tested:** `a_recipe_under_no_new_privs` (the maps read back from inside,
from a thread with `no_new_privs`, where the package path's sandbox is
refused), `a_recipe_gives_nothing_away`, `a_recipe_s_root_is_read_only`,
`only_the_output_comes_back`, `owners_and_modes_are_declared`,
`closed_to_its_owner`, `a_recipe_refuses_what_it_cannot_lay_or_carry`,
`the_output_leads_nowhere`, `left_behind_under_no_new_privs`, and the
units `a_file_of_two_names_is_declared_by_its_first` and
`what_the_builder_owns_goes_however_it_was_closed`; and `no_further_reach`, `reaches_no_network`,
`processes_of_its_own`, `devices_of_its_own`, `not_the_machine_s_name` and
`nothing_to_write_to_outside`, each in both sandboxes.

### Integrity after the run

The sandbox is not what an image's correctness rests on. After every
sandbox run, each of these is checked, and a difference makes the build fail
(roadmap M15.6):
- every owner an image's file carries is an account or group the image
  defines (built: the finished image's audit, `Carries::Unowned`);
- the layer below is unchanged (built: a fingerprint of the kept tree --
  the tree itself and each name in it, by inode, size and change time --
  before the programs run and after, a difference failing the run as
  `Error::LowerLayerChanged` and nothing of it kept);
- two builds of the same input give the same bytes (built: the effect
  stage's `the_same_configuration_built_twice_is_the_same_image`, the
  office gateway with its packages built twice, each in a cache
  of its own so that every step runs again, one image byte for byte).

A check of each file a package installed against its `.deb`'s tar header
was built and measured, and run by no build after 2026-12-07, since nothing
records which `chown` and `chmod` a maintainer script made. It was removed
on 2026-12-26, ahead of the package path it served, which leaves at stage
B5 (roadmap M24.69, M24.29; the owner's decisions D-20261224-0207 and
D-20261224-0210): a component's owners and modes become data of its
recipe's declared outputs (M24.3).

## Residuals

Each is something the sandbox does not do as the machine the image boots on
would, or a way past it that is narrowed rather than closed. Each has a test
that holds the behaviour, or a reason it cannot arise, and a decided
handling. Any one accepted is discussed with the owner first. R1 to R4, R8
and R9 were the owners emulation's, and went with it (0055); R7 changed
with it. R10 was the `.deb`-header check's, and went with it (M24.69).

| | What | Effect | Handling |
| --- | --- | --- | --- |
| R5 | On Ubuntu, a user namespace is lent only to a program whose AppArmor profile allows one, and atomos's sandbox needs one. Until 2026-12-24 the shipped profile lent it to the whole of the installed `atomos`, unconfined, so a person's own code loaded into it -- `LD_PRELOAD` from their home, `/tmp`, `/var/tmp` or `/dev/shm`, `LD_AUDIT`, or a tracer of theirs injecting the call -- made a namespace, mounted in it and brought a network up in it (`CAP_NET_ADMIN`), which Ubuntu withholds from everybody else (measured on Ubuntu 26.04.1, Linux 7.0, AppArmor 5.0.2; hostupdate report §2.2) | What remains: every local user who can run the installed atomos reaches, through its sandbox, the kernel's overlayfs, tmpfs, proc, devpts and bind mounts in a user namespace with `CAP_SYS_ADMIN` there -- by a configuration of their own, which every build mounts a tree of, and whose variable's command can start the sandbox's inside; and with mounts of their own choosing by an unconfined tracer of theirs (below). That is the kernel's code Ubuntu's restriction keeps out of unprivileged reach -- the class of CVE-2023-0386, in overlayfs. Not `CAP_NET_ADMIN` in the sandbox, and no capability outside the sandbox's namespaces. One window besides, decided 2026-12-27 (the coordinator of train foldtraind, option B): the programs' loopback is raised by the build, under `atomos`, as the namespace's owner -- the part that makes the namespaces hands it a socket of their network, and the build sets `IFF_UP` on `lo` alone through it (`SIOCSIFFLAGS`, through atomos-syscall-process's one `netdevice::set_interface_flags`, the call the CI's driver raises its tests' loopback by too, decision 0125) and closes it before the sandbox is told to go on; for that while, code loaded into the command line, or a tracer of it, could administer that otherwise empty network through the socket by the interface ioctls, which ask only the caller for `CAP_NET_ADMIN` -- not by route netlink, which asks the socket's maker too, the sandbox's profile, which lends none | Three profiles (the atomos Manual, Requirements, "Ubuntu's restriction of user namespaces"; roadmap M15.117, REQ-SEC-11): the command line, `atomos`, has no `userns`; the sandbox, `atomos//sandbox`, is entered only by atomos starting itself again, by a transition the kernel marks `AT_SECURE`, so the C library drops `LD_PRELOAD`, `LD_AUDIT` and the rest of its unsafe environment; the build's programs are stacked under `atomos-sandboxed`, with no `userns`, no `mount` and narrowed capabilities. Attached only where root writes atomos. Whoever has the command line start atomos -- a variable's command -- chooses its arguments, so under the sandbox's profile atomos refuses anything but the inside of a sandbox, before anything else it does -- before it reads its arguments, so not even `--version` is answered, and before its timeline's file. Tested on a booted Ubuntu 26.04.1 under Secure Boot (`ubuntu::on_ubuntu_the_user_namespace_is_atomos_s_sandbox_s_and_no_code_s_a_person_brings_into_it`): the manual's first image builds, ending 0, AppArmor denying atomos nothing; the preloaded and the audit library are refused in the command line and never reach the sandbox; a copy in a home, `aa-exec` into the sandbox's profile, atomos started by a variable's command and atomos under the sandbox's profile asked for a timeline are refused. **Open, not accepted by the owner:** a tracer that is itself unconfined. One that traces the command line -- a person's own debugger -- follows it from the exec on into `atomos//sandbox`: AppArmor checks no profile's rules against an unconfined tracer (Linux 7.4, `security/apparmor/task.c`), and Yama's scope 1 lets an ancestor trace. Measured, it gets a user namespace and a tmpfs mount in it, and no network brought up (`EPERM`: `net_admin` is not lent). The `EPERM` an earlier measurement had for the mount was the tracer's own: stopped inside `execve(2)`, the first call it injected was overwritten by `execve`'s return, and the next ran in the machine's namespaces. One that attaches to a running sandbox is refused by the part that makes the namespace and by its warden, which make themselves undumpable once their ids are given (`PR_SET_DUMPABLE`); the three parts started inside the namespace -- the first process, the one in between, the programs' -- let it in. The cause: the kernel lets a tracer through an undumpable process that holds `CAP_SYS_PTRACE` in the user namespace its memory was made in (`mm->user_ns`), which an exec inside the namespace makes the sandbox's, and the person, its owner, holds every capability in it and in every namespace below it; Yama's scopes 1 and 2 accept the same capability, and AppArmor checks nothing against an unconfined tracer. What it gives there: the sandbox's capabilities in its namespaces under `atomos//sandbox` -- its mounts, with arguments of the tracer's choosing. What it does not, measured: in each of the three, another user namespace (`ENOSPC`, the sandbox withholds them) or a capability of the machine's own user namespace (`swapoff(2)`: `EPERM`); in the first process and the one in between, which stand where the machine's `/etc` and `/proc` are, a file made in that `/etc` (`EACCES`) or the memory of a process of root's (the journal's `environ`: `EACCES`); the programs' part sees neither, standing in the tree, whose `/etc` it writes as the sandbox does, with a `/proc` of its own (`ENOENT`). That a configuration alone reaches the same namespace and mounts is tested on its own (`ubuntu::on_ubuntu_a_person_s_configuration_alone_has_the_sandbox_make_its_namespace_and_mount_in_it`): a variable's command starts the inside, which makes its namespaces; a build's parts, watched, run in a user namespace of their own with an overlay, `/proc`, a tmpfs and devpts mounted; the tracer adds the choice of the mounts' arguments. Where it matters: only where unprivileged user namespaces are withheld, Ubuntu's restriction. On atomos's own images every account has user namespaces with every capability in them -- measured: the person's sound services run in their own (`PrivateUsers=yes`, `the_sound_services_run_confined`), and Yama's scope -- `2` on an image without a desktop session (measurement 0041), `1` on one with it (Q-577, as amended on 2026-12-23) -- is one the namespace's owner passes as well, either way ([who may trace a process](../modules/hardening.md#who-may-trace-a-process)) -- so there, as on the four other hosts, it gives nothing an account lacks. What would close it: the three parts as forks of the part that makes the namespace, without an exec, so that their memory stays the machine's namespace's and undumpable holds; a `fork(2)` in production code is a new unsafe exception, which only the owner grants. Open besides: where `kernel.apparmor_restrict_unprivileged_unconfined` is 0, against Ubuntu's setting, anybody changes to the sandbox's profile with `aa-exec`. **On the four other hosts** every user makes a user namespace as the machine comes, with its mounts and its network, and atomos carries no profile and no privilege there, so code preloaded into atomos gains nothing the person lacks: measured on Debian 13 (Linux 6.12), where the library preloaded into `/usr/bin/true` gets what it gets preloaded into atomos; Fedora 44 and 45 and Arch open as the hostupdate report measured them (2026-12-24, §2.2); openSUSE Leap 16.1 and Tumbleweed open by their defaults, not tried on a booted machine |
| R6 | Capabilities over the sandbox's own namespaces reach kernel code that unprivileged code cannot | Kernel attack surface, as with any rootless container | Reduced, by the kernel: `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_TIME`, `CAP_SYS_BOOT`, `CAP_BPF`, `CAP_PERFMON`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE`, `CAP_SYS_RESOURCE` and `CAP_SYS_PTRACE` leave the programs' bounding set and the sets of the process that starts them -- so no program opens that process's memory or descriptors under `/proc`, as it is not dumpable, and none would find one of them there -- so mounting, `pivot_root`, every namespace but the user one, `bpf`, `perf_event_open` and modules are `EPERM`; a user namespace, which takes no capability, is `ENOSPC`, the namespace's limit being 0; `no_new_privs` keeps a set-user-ID file from giving any back. What is still reachable is what owners and accounts need. Tested: `no_further_reach`, which reads the starting process's sets too, and `a_program_attaches_to_nothing_that_answers_for_it` |
| R7 | POSIX ACLs: the kernel keeps one a program sets; squashfs, the image's filesystem, has no place for one | An ACL a package's script sets is not in the image -- `systemd-tmpfiles` sets the journal's again at boot | Handled (Q-305): reading back says, for each file one is on, which kind and where, as a notice; the image carries none, and folding takes it off the kept tree, so the next run's programs see the image. Tested: an access ACL and a directory's default ACL, set by Debian's Perl in the apt test, and the fold in `sandbox_tree` |
| R11 | A program in the sandbox writes over a package in apt's archives, to change what another build installs | Another build, or another project, installs a package that is not the one its index names | Handled: apt's archives hold a copy of its own per build, never a second name of the pool's file -- a clone sharing blocks where the filesystem can, written out where it cannot -- so nothing written there reaches the pool; and every hand-over holds the pool's file to its hash first, fetching it again where it does not hold. A link would have left the time between apt checking a package and dpkg unpacking it open to a concurrent build. Tested: a handed-over file written over leaves the pool's as it was; a kept file gone bad is fetched again |
| R12 | An owner past the range: a program's `chown` to 65536 or above, or a module's file given one | The kernel has no id to keep it under | Refused: inside, `chown` is `EINVAL` and the step fails with it; a module's owner past the range stops the run before any program starts, naming the path. Owners within the range are held afterwards to the accounts the image defines (`Carries::Unowned`). Tested: `past_the_range` |
| R13 | A file of an id the namespace does not map would read as 65534, `nobody`, and be taken for `nobody`'s | A wrong owner, silently | Cannot arise: everything in a build's directory is written by the person building, who is 0 inside, or made inside the namespace under a mapped id; the mounts the sandbox makes (`/sys`, `/dev`) are no part of what is read back. A build's tree lives as long as the build, so a range changed in `/etc/subuid` meets no tree of the old one but a killed build's, which is cleared, not read |
| R14 | The kept tree holds files of the subordinate ids on the build machine's disk, set-user-ID ones among them | Another account of the machine that reached one could run it as that subordinate id, and with it reach what else that id owns | Handled: each build's directory is 0700, and so is the package cache the programs write in, shared between builds; both are the person building's alone, and nothing of the range is reachable through them. And the tree lasts no longer than the build, however it ends: a killed build's is taken away by its warden, in a namespace of the range, through descriptors that follow no link a program left -- and the programs end with the build, a moment after it, which the removal meets by removing again what was made meanwhile; only a kill that takes the warden too, or a program writing on past that, leaves one, which the next build, or a test's harness, takes away ([the sandbox](sandbox.md#it-takes-its-tree-away-again-killed-or-not)). Tested: `an_account_a_script_made`, `one_at_a_time`, `killed_leaves_nothing`, `its_warden_killed` |
| R15 | The range is the person building's, and their rootless containers use the same one | A program in the sandbox and a container of the same person share ids on the machine | Accepted, the builder's decision: neither reaches the other's files, each confined to a root of its own and the build's behind a 0700 directory, and both belong to one person, who can reach both anyway; a range of atomos's own would separate nothing that person cannot already reach |
| R16 | A package reads the build machine's devices through `/sys` -- its maker, model and firmware's version, its disks, its processors, its network's interfaces -- and writes them into an image | The image depends on the machine it was built on (§13), and a little of the builder's hardware is published with it | Closed: the sandbox's `/sys` is an empty read-only tmpfs, which holds nothing of any machine's; the images of four representative configurations are the same bytes with it as with a sysfs and with the machine's `/sys` ([measurement 0099](../measurements/0099-an-empty-sys-in-the-build-sandbox.md)). Tested: `devices_of_its_own`, and the oracle `a_sys_of_its_own_mounts_where_the_machine_s_cannot_be_bound_or_shown` |
| R17 | In a recipe's namespace the caller's supplementary groups cannot be dropped: the kernel denies `setgroups` there before an unprivileged map is written | A program keeps them for whatever it can reach of the machine | Accepted, as in every rootless sandbox without a set-user-ID helper (Bubblewrap without one, for instance): what the programs can reach is the root and the binds the build made, all the person building's own, and the sandbox's own `/dev` with six of the machine's devices, every one of which is any user's; the groups reach nothing more there. Tested: `a_recipe_under_no_new_privs` reads `setgroups` as `deny` |
| R18 | A program writes on and on -- a package's script in a loop, a compiler's objects without end | The build machine's disk, or its memory, fills, and with them whatever else the machine does | Closed for the run, by the kernel: what the programs write goes into a tmpfs bounded in bytes and in files to the room their step declares and a mebibyte and 32 files for the sandbox's own places (Q-308), and a write past it is `ENOSPC`, which fails the step with its name and what they held. A step that runs programs and declares no room is refused when the build is planned, and a grant without one when it would run; a room larger than the machine's memory and swap together is refused before the build fetches anything, and one larger than what is free as a run starts -- memory available and swap free, under the control group's `memory.max` -- before that run writes anything, so that the kernel's out-of-memory killer is not what ends a step that fills its room. What the bound does not reach is the memory the programs' processes take, which is the machine's to limit. Tested: `held_to_its_bytes`, `held_to_its_files`, `nothing_runs_without_a_room`, `past_its_room`, `more_than_is_free`, and in a guest under a control group of 96 MiB `room::a_run_s_room_is_held_to_what_its_control_group_lets_it_take` |
| R19 | Code atomos did not write gets the kernel's whole system-call surface, and no bound on what it takes (the study `foreignsoftware`'s S-1 and S-16) | A kernel bug reached through io_uring, the keyrings, `AF_ALG` or another call no build needs; a fork bomb, or a file that fills the disk | Reduced, for every program action (roadmap M15.93): the deny filter answers those calls as calls the kernel does not have, a socket or a pair of any family but `AF_UNIX`, `AF_INET`, `AF_INET6` and route netlink as a family or a netlink protocol it does not have, and ends a call of another ABI; every number Linux 6.6, the floor kernel (Q-308), has no call of -- 335 to 423, and every number past 453 below x32's bit -- it answers the same way, `ENOSYS`, before anything else, whatever the build machine's kernel has (roadmap M24.72), but `uretprobe` (335), which a kernel that has it runs before any filter sees it; each process holds at most 16 GiB of data and makes no file above 16 GiB, and each user of the sandbox has at most 8,192 processes, or the build machine's own hard limits where they are lower; and every program sees the same two pairs, whatever the machine's: open files 1,024 soft and 524,288 hard (systemd's), and a stack of 8 MiB soft and no hard limit (the kernel's) -- on a build machine whose hard limit is below a pair, a `ulimit -Hn 65536` say, or any hard stack limit, the pair is lowered to the machine's, soft and hard, and the sandbox's description says it: a machine is never refused for its settings (acts-r9, 2026-12-30 07:42). **What the Landlock domain holds:** it lets dpkg's scripts and a recipe's tools write the whole tree, as they write anywhere in it; each of the image's cache builders only beneath the directories its own cache is in, each the deepest directory of its way the tree holds through directories alone, no link followed -- in a programs' process of its own, as a domain only ever narrows -- and the tree is compared afterwards to what those that ran declare (`Cache::outputs`) and to what each builds from, which stays as it was; **residual:** a directory is the kernel's unit, so a builder may write any file beside its cache (`ldconfig` all of `/etc`), which the comparison alone refuses, and where its cache's directory is not there yet it is let write beneath the directory above, where the comparison cannot tell it from a builder that declares a path there; every program the sandbox's own `/dev`, which is taken away before the tree is read back; and it refuses a device, which the kernel refuses the sandbox already but for a whiteout (`0:0`). It narrows further when a project's command writes beneath the paths it claims (roadmap M3.147). **Time:** a program action has its step's limit (decision 0051), the build's watchdog ending its programs past it, named with the step and the limit; no processor-time limit (`RLIMIT_CPU`) is laid, as one sound for a program of many threads -- the limit times the processors it may run on -- is never reached before the step's limit, and a process's own counts no child's; what bounds the processor over the whole sandbox is its control group's rate (`cpu.max`, roadmap M15.129), which with the step's limit bounds the total. **Not bounded, residual:** the bounds are each process's and each user's, never the sandbox's in total -- the namespace's root keeps `CAP_SETUID`, so a fork bomb that changes its user across the subordinate range has 8,192 processes for each, each of them 16 GiB of data, bounded by the builder's own `RLIMIT_NPROC` alone, and a builder who is root on the machine is not bounded by `RLIMIT_NPROC` at all; a bound over the whole sandbox is a delegated cgroup scope with `pids.max` and `memory.max` (roadmap M15.129). The space and inodes of the tree are the upper layer's bound (Q-308, roadmap M15.11), not yet built. Tested: `program`'s breakers, each beside its control (atomos-confinement), `a_pair_above_the_machine_s_hard_limit_is_lowered_to_it`, `a_call_past_the_floor_kernel_is_answered_unsupported_and_the_floor_s_own_run`, and `confined_limited_and_fixed`, `answered_unsupported`, `no_device_made`, `each_cache_builder_writes_its_own_cache_alone`, `a_builder_refused_beyond_its_cache_stops_the_build_named`, `ended_past_its_limit`, `a_builder_past_its_limit_is_ended_named_and_none_after_it_runs` |
| R20 | In a recipe's build the programs' process writes into its programs' memory: the filter's listener answers `uname`, `sysinfo` and `sched_getaffinity` by writing through `/proc/<pid>/mem` (roadmap M24.72) | A write astray would change a program's memory, or another process's that took the caller's ID | Bounded by construction: only these three calls are handed to it, each writing a buffer its caller gave, of the call's own size (390, 112 and 8 bytes), at the address the caller passed; the memory is opened, then the notification found still waiting (`SECCOMP_IOCTL_NOTIF_ID_VALID`), so the file is the caller's and no later process's; a call the kernel would refuse (a mask of less than eight bytes) is let run. The thread that answers is in the programs' process, PID 1 of their PID namespace, and is not under the listener's filter, which would have it wait for itself; so it lays its own before it answers: `no_new_privs` and the programs' deny filter without a listener (`atomos_confinement::notify::Answering`). No program reaches that process: `ptrace`, `pidfd_getfd` and `process_vm_writev` are no calls a program has (the deny filter, R19), and its memory, descriptors and root under `/proc` take ptrace(2)'s access mode, which a process that is not dumpable grants only to `CAP_SYS_PTRACE` -- which leaves the programs' bounding set and its own sets before the first program starts (R6) -- so what it holds besides them, the build's descriptors into its work directory, the listener and a thread outside their Landlock domain, stays its own. The access AppArmor's profile lets it have among the sandbox's own processes (`packaging/apparmor/atomos`, `atomos//sandbox`) needs no capability: its programs are its user's, dumpable, and hold no capability it lacks. A program that makes itself undumpable, or becomes another account, is one it can no longer answer: its call is let run and said, and the build fails by name. **Open:** a recipe's build under that profile is not yet tried on a booted Ubuntu. Tested: `a_notified_call_answered_by_the_listener_returns_what_it_wrote` (atomos-syscall), `a_recipe_sees_the_description_s_machine`, `a_program_attaches_to_nothing_that_answers_for_it` |

## Related

- [The sandbox](sandbox.md): how it works
- [Decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md): dpkg under subordinate ids
- [Decision 0050](../decisions/0050-owners-as-data.md): owners as data, superseded
- CONTRIBUTING §14 "The build sandbox", §15
