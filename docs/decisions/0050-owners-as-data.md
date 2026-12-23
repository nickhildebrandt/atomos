# 0050 -- Owners as data: a build needs no newuidmap

**Date:** 2026-12-06 · **Status:** superseded by
[0055](0055-packages-extracted-and-installed-by-dpkg.md) (Q-375,
2026-12-12): dpkg runs in a user namespace of subordinate ids again, and the
emulation below goes. Accepted 2026-12-06, by voice (Q-302), on three
conditions, each built: a newer kernel's calls refused, a permanent check
against the owners Debian gives, and Ubuntu's restriction answered the
supported way · **Paragraphs:** §3, §12, §14 ("The build sandbox"), §15's
fourth exception · round 16 · **Superseded by:**
[0055](0055-packages-extracted-and-installed-by-dpkg.md) · **Amended by:**
[0325](0325-no-file-of-an-image-raises-a-privilege.md)

**Amended 2026-12-23** ([decision
0325](0325-no-file-of-an-image-raises-a-privilege.md), block setidclear):
no file of an image raises a privilege. The measured claims below that an
image carries Debian's set-user-ID bits (`su`, `mount`, `passwd`, `chage`,
`unix_chkpwd`), the launch helper as `root:messagebus 4754` and `fping`'s
`cap_net_raw+ep` describe the images of 2026-12-06: a build now lays every
file without its set-user-ID and set-group-ID bits and its capabilities,
leaves `su`, `passwd`, `chage` and the launch helper out, and the
networked apt test holds `fping` `0755` with no capability.

## Context

The build sandbox maps a range of subordinate ids into its user namespace
with `newuidmap` and `newgidmap` (§15, exception 4): Debian's packages give
files to `man`, `postgres`, `_apt` and a hundred others, and a namespace
that maps only the person building has nobody to give them to -- `chown`
to an id it does not map fails with `EINVAL`.

Those two helpers are set-user-ID programs, and a process with
`no_new_privs` set runs a set-user-ID program without its privilege. Since
2026-12 the Claude desktop app sets `no_new_privs` on itself, so every
process an agent starts inherits it: `newuidmap` runs, and is refused.
**No build is possible from an agent session**, which is what atomos is
for -- an operating system an AI builds and runs natively. Leaving
`no_new_privs` (a service started over D-Bus, `systemd-run`, `sudo`) is
escaping a safety control of the app, which is not an option, whatever the
owner allows.

The same wall stands elsewhere: a CI job in a container with
`no_new_privs` (Kubernetes' `allowPrivilegeEscalation: false`, Docker's
`--security-opt no-new-privileges`), a host without `/etc/subuid` entries,
a distribution without `uidmap` installed.

## Decision

**The sandbox maps exactly one id -- the person building, as root -- and
keeps every other owner as data.** No helper, no privilege, nothing
set-user-ID: exception 4 goes.

- **Where an owner is kept.** In the extended attribute `user.atomos.owner`
  (`uid:gid`, absent for root) on the file itself: it moves with a rename,
  is shared by a file's hard links, dies with the inode -- no inode reuse
  can give a new file an old owner -- and survives overlayfs's copy-up. A
  link, a pipe, a socket or a device node cannot carry a user attribute;
  theirs are kept in a table by path beside the tree. Three projects
  arrived at the same record independently: rootless containers'
  `user.rootlesscontainers`, containers/storage's
  `user.containers.override_stat` and QEMU's `user.virtfs.*`.
- **How a program sees it.** The programs' process loads a seccomp filter
  that hands the calls touching owners and identity to a thread of its own
  (seccomp user notification, Linux 5.0; `openat2` 5.6). The thread answers
  them from the record, as the kernel would have: `chown` and its
  relatives (with the kernel's own permission rules, and clearing
  set-user-ID and capabilities as `chown(2)` does), the `stat` family
  (`stat`, `statx`), the attribute calls (the record is hidden from them),
  and identity -- `setuid` and its relatives, `setgroups`, `capset` and
  `capget`, the `prctl` options that change capabilities or securebits,
  the `get*id` calls, and `execve` of a set-ID program or one with file
  capabilities.
  Static binaries are answered like any other: there is no library to
  preload.
- **Who a process is** is followed as capabilities(7) says the kernel
  follows it: four ids of each kind, supplementary groups, the five
  capability sets (effective, permitted, inheritable, ambient, bounding),
  the securebits and `no_new_privs`. Every switch applies the kernel's
  fix-up (`SECBIT_KEEP_CAPS`, `SECBIT_NO_SETUID_FIXUP`, and the file-system
  capabilities that go with a file-system id of 0); `execve` applies the
  whole transformation, root's rules, `security.capability` on the program
  (revisions 1 and 2, as setcap writes them), the refusal of a program that
  would not get the capabilities it must hold, and `no_new_privs`. `chown`
  asks `CAP_CHOWN`, a switch of users `CAP_SETUID`, of groups `CAP_SETGID`.
  Until an answer changes them, a process's capabilities are the kernel's
  own, read from `/proc`. A process inherits what its parent was when it
  started: a child is written down as soon as it is there, and so are a
  process's children before it switches, ends, or is sent a signal that
  may end it.
- **What a process that is somebody else makes is theirs**: `open` with
  `O_CREAT` (through a link that leads to nothing yet, the file it leads
  to; with `openat2`'s `RESOLVE_IN_ROOT`, where that leads), `mkdir`,
  `mknod`, `symlink` and their `*at` forms, a file made without a name
  (`O_TMPFILE`) when it is linked, and a set-group-ID directory's group for
  what is made in it. What is made is written down before any program is
  answered anything about it.
- **A path is looked up as the asking program would**: from its root, its
  working directory and its descriptors, `/proc/self` being the program's.
  The kernel does the lookup where that means the same -- the program
  stands in the sandbox's root and mounts, and the path passes no link of
  `/proc`'s own (`openat2` with `RESOLVE_NO_MAGICLINKS`) -- and the thread
  walks it a name at a time where it does not (a `chroot`, a mount namespace
  of its own, `/dev/stdin`).
- **What cannot be seen is refused, as a kernel without it would refuse**:
  `io_uring` (`ENOSYS`; Docker's default profile refuses it too) and
  programs of another architecture (`ENOSYS` for i386 and x32).
- **So is every call newer than the kernel the filter was reviewed
  against** (Linux 6.12; `mseal`, 462, is its newest on x86-64): `ENOSYS`
  for every number after it, which every program falls back from, since it
  may run on an older kernel -- Docker's default profile refuses unknown
  calls the same way. A newer kernel's call that touches owners or
  attributes cannot pass unseen (Linux 6.13's `getxattrat` and its three
  siblings are the first); reviewing a kernel is going through its new
  calls and moving the line. A call the machine's libseccomp cannot number
  refuses the build instead of going unwatched. The same holds for flags:
  a watched call with a flag that kernel does not have (Linux 6.14's
  `AT_EXECVE_CHECK` is the first) is answered `EINVAL`, as that kernel
  would, rather than taken for what its other flags mean.
- **Ubuntu** (24.04 on) takes every capability away inside a user namespace
  an unconfined program makes. atomos ships an AppArmor profile that allows
  it the namespace and nothing else (`packaging/apparmor/atomos`, for
  `/usr/bin/atomos` and `/usr/local/bin/atomos`), the way Ubuntu's own
  packages solve it, and a build on such a machine without it is refused
  before it starts, with the two commands that install it. The programs
  of a build do not keep that allowance: before they start, they change
  to a child profile, `atomos-sandboxed`, with no `userns`, no `mount`
  and fewer capabilities, so the profile is not a way into a namespace
  for anything but `atomos` itself.
- **A thread that stops answering fails the run**, loudly: the filter's
  thread never ends while the process lives, a question it could not
  answer marks the run as not to be trusted, and a thread that cannot read
  questions for seconds on end ends the programs' process. A run that
  fails leaves the owners kept by path as they were; the table is replaced
  whole, by a rename, only after a run that succeeded.
- apt is told to stay root for its downloads
  (`APT::Sandbox::User=root`): its own privilege drop to `_apt` is checked
  by apt against the kernel, which the record cannot answer -- and the
  downloads are atomos's, not apt's, in this sandbox anyway.

## What was measured

- **The same images.** The `ci` example built fresh: 13 287 paths in
  common with twelve reference images built the old way, **every owner and
  every mode the same**, set-user-ID bits included (`su`, `mount`,
  `passwd`, `chage`, `unix_chkpwd`). Booted: every claim held (139 of 139).
- **PostgreSQL**, whose packaging switches to `postgres` and runs
  `initdb` as it: the cluster is made, owned by `postgres`, every claim
  held (153 of 153).
- **Cost.** About 22 microseconds a question: a fresh `ci` build asks
  236 000 of them, 5.3 s of its 59 s. Most are `stat`, `rename`, `unlink`
  and a process's ending, which the filter cannot leave out by what is
  asked; answering those that need nothing done without reading anything
  is the next measurement's subject.
- **The sandbox's own tests**: 36 of 36, among them a program that becomes
  somebody else with `su` (what it makes, renames into place and leaves a
  process behind to make is the account's), a child started before its
  parent switched staying root, a link given away and renamed into place,
  a name that is no UTF-8, a pipe given away outside the tree,
  `/proc/self/fd/0` as the program's own, and a program in a `chroot`.
  Since the second review they also hold: a child whose parent was killed
  with `SIGKILL` staying the account, a file written through a link that
  led nowhere being the account's, a link renamed over another taking none
  of its owner, a link the image had given away being a change, a failed
  run leaving the links' owners as they were, a link that ends in a slash
  asking for a directory, and `getgroups` saying none of the build's
  groups. Each was seen to fail without its fix.
- **Held to what Debian says**, permanently: the networked apt test
  installs `dbus`, `chrony`, `man-db` and `fping` and checks the owners their
  packaging gives -- the launch helper `root:messagebus 4754` (a script's
  `dpkg-statoverride`, set-user-ID after the owner), the key file
  `root:_chrony 0640` (an account a script made), the 86 directories of
  `man`'s cache `man:man` (written by a process that became `man`), and
  `fping`'s `cap_net_raw+ep` (a capability `setcap` wrote, read back as
  the revision 2 a namespace's own root sees). Facts
  of Debian's packaging, the same in every image built the old way, and not
  a snapshot that moves with every point release.
- **Debian's packages through apt**, the networked test: 34 of 34, five
  runs in a row, as fast as before the exact capabilities and the watching
  of `fork` and signals (68 s against 70 s), among
  them a Rust program built by `cargo` -- whose threads, asking about
  descriptors they opened, found a bug a single-threaded busybox never
  would (a thread that is not its process's first has no pidfd of its own
  before Linux 6.9).
- **The commit tier, under `no_new_privs`**: every stage passes, coverage
  at 100% included; two oracle tests skip with their reasons (Podman, which
  cannot run rootless under `no_new_privs`, and SPDX's tools where they are
  not installed).
- **Other machines, in virtual machines of their own**: Ubuntu 24.04
  (Linux 6.8, AppArmor's restriction on) and Fedora 43 (Linux 6.17, SELinux
  enforcing) run the sandbox's 36 tests and the networked package test's 33
  claims green -- Ubuntu under the shipped profile, and without it refused
  with the profile named; Fedora with no SELinux denial. Fedora found a bug
  Debian could not: Linux 6.17 refuses a thread that is not its process's
  first a pidfd with ENOENT where 6.12 said EINVAL, so the fallback never
  ran and rustc's threads could not stat what they had opened. The answer
  now asks for the thread's own pidfd (`PIDFD_THREAD`, Linux 6.9) and falls
  back only where the flag is unknown; a unit test holds it.
- **An independent review** of the answering code found seven bugs and
  seven things worth a test; every one is fixed or written down below. A
  second one, of the whole design, found six more and a dozen ways the
  answers differed from the kernel's (`setuid(-1)`, `fstat(AT_FDCWD)`,
  `fchown` of a descriptor that only points, a path of exactly
  `PATH_MAX`, `chown(-1, -1)` by somebody else, namespaces told apart by
  inode alone); all are fixed, and what it found that cannot be is in the
  list of what is followed only in part.

## Alternatives

| | Why not |
| --- | --- |
| Keep `newuidmap`, run builds from a service outside the agent's process tree | Works, and is escaping `no_new_privs` by another door; one more moving part (a unit, a queue) between asking for a build and getting one; and still needs `/etc/subuid` |
| One id, every owner root (mkosi's `--suppress-chown`) | Images whose files are not their packages': PostgreSQL's data owned by root, `man` unable to write its cache; a silent difference from Debian's own install |
| `fakeroot` (`LD_PRELOAD`) | Does not see static binaries or anything that makes system calls itself; owners in a daemon keyed by inode, which inode reuse corrupts (documented by fakeroot and pseudo) |
| ptrace (PRoot, fakeroot-ng) | Every system call stops the program, not only the few that matter; one tracer per process tree, so a program that traces (`strace`, a debugger, a sanitizer) breaks |
| A virtual machine (debos) | Needs `/dev/kvm`, often absent in CI and agent sandboxes, and is an external command on the build path (§3) |
| FUSE or an idmapped mount | Neither can show an id the namespace does not map: what is unmapped reads as the overflow id |

## Consequences

- **Exception 4 goes**: §14's "The build sandbox" says the sandbox maps
  one id and keeps the rest as data, and §15 has one exception fewer. A
  build needs neither `uidmap` nor `/etc/subuid`; the sandbox tests no
  longer skip without them.
- **One more C library**, Debian's `libseccomp` (as `libdbus`, decision
  0041, through the `libseccomp` crate), at runtime -- and `libseccomp-dev`
  to build. `atomos`'s list of linked libraries says so. Where the CLI is
  linked statically (the release decision of 2026-12-05), `libseccomp` is
  linked statically with it. No `unsafe` outside `atomos-init`: the
  listener is taken through `pidfd_getfd`, memory through
  `process_vm_readv` and `process_vm_writev`.
- **One more dependency, `nix`** (features `uio`, `process`, `socket`):
  what a program asks about is read with `process_vm_readv` and answered
  with `process_vm_writev`, which keep to its pages' protection as the
  kernel's `copy_from_user` and `copy_to_user` do -- `/proc/<pid>/mem`
  reaches past it -- so a buffer the program cannot read or write is
  `EFAULT`, as the kernel's (Q-304); and a socket's peer is asked through
  its `getsockopt`, whose `ucred` takes the pid 0 of a socket with no peer,
  which `rustix`'s, a `NonZero`, cannot. Why `nix`: the safe wrapper the
  Rust ecosystem uses for these calls, maintained and in wide use;
  `rustix` has neither call, and calling `libc` ourselves would be
  `unsafe` outside `atomos-init`. Besides crates the tree has, it brings
  `memoffset` and, to build, `cfg_aliases`. Measured on the ci image, three
  builds each way: the answers took 5.5 s instead of 13.3 s, as no request
  opens `/proc/<pid>/mem` any longer. Dropping it would mean the `unsafe`
  calls, or the protection given up again.
- **§3's check learns one path**: `owners.rs` names `execve` -- a system
  call its filter hands over -- and starts nothing; it keeps every ban about
  starting a program and loses only the system calls' names.
- **x86-64 only** for `stat`'s layout and the system calls' numbers, which
  is every machine atomos builds on: ARM is out of scope, as a build machine
  and as a target (the owner, 2026-12-06). Another architecture fails to
  compile rather than answer wrong.
- **What is permissive, knowingly**: a process that believes it is
  somebody else is still root to the kernel for reading and writing files
  -- what it could not open as that account it can. A build is the
  maintainer scripts Debian ships, not an adversary; the image is checked
  afterwards, not by the sandbox. A `chmod` by such a process is not
  refused either.
- **What is followed only in part, knowingly** (each a residual of
  [the security analysis](../build/sandbox-security.md), with its test):
  the `Uid` lines of `/proc/<pid>/status` and `NoNewPrivs` are the
  kernel's, as the kernel tells them without a system call the filter sees
  (R1). A process killed by a signal the kernel sends itself
  (`SIGSEGV`) as it starts a child is not followed: the run is refused
  instead, naming provenance R3, since who the child is cannot be known.
- **Emulated since 2026-12-06**: a socket's peer credentials
  (`SO_PEERCRED`) are who the other end became; a child started with
  `clone`'s `CLONE_PARENT` is who its starter was; a file made without a
  name (`O_TMPFILE`) in a set-group-ID directory gets the directory's
  group (where the build machine's overlayfs makes such a file at all:
  Linux 6.8's does not, and answers `EOPNOTSUPP` itself); `PR_GET_KEEPCAPS` and `PR_GET_SECUREBITS` read back what was set,
  and a securebit newer than the eight capabilities(7) names is refused
  (`EPERM`), as Linux 6.12 refuses it.
- **POSIX ACLs are answered as the image's filesystem answers them**:
  squashfs keeps only `user.`, `trusted.` and `security.` attributes, so
  no ACL can reach an image. Setting or reading one is answered
  `EOPNOTSUPP`, as on any filesystem without ACLs, rather than the
  `EINVAL` the kernel gives an ACL whose account is not in the namespace:
  `setfacl` falls back to `chmod` where the mode says the same, and
  `systemd-tmpfiles` leaves the journal's ACL to the boot, which applies
  it on every start. Nothing is dropped quietly: the program is told, as
  Q-023 has it, and Q-305 decides it so. And the build is told: each ACL
  refused that says more than the file's mode -- a named user or group,
  the mask, any default ACL -- is a notice naming the path and who wanted
  it, the package whose maintainer script it was where dpkg's
  `DPKG_MAINTSCRIPT_PACKAGE` says so, else the program. An ACL that says
  only the mode, as coreutils' `install` and `cp` set on every file they
  write before `chmod`, loses nothing and is said in the debug log only:
  a build of `tcpdump` alone would otherwise say one per file.
- **What a maintainer script never needs is refused** (`EPERM`), as
  Docker's default profile refuses it: mounting, a new namespace,
  `setns`, `bpf`, `perf_event_open`, `userfaultfd`, the keyrings, kernel
  modules, `kexec`, swap, accounting and quotas. `clone3` is answered
  `ENOSYS`, so every C library starts its threads through `clone`, which
  the filter can read.
- **Where it cannot work**: a kernel older than 5.6; `kernel.yama.ptrace_scope
  = 3` (no process may read another's memory); a sandbox that already has a
  seccomp listener above it (the kernel answers `EBUSY`). Each is said at
  the start of a build, by name.
- **Podman's oracle test** ran the host's Podman, which needs `/etc/subuid`
  of its own -- a test of Podman, not of the build. It is removed
  (2026-12-06): the virtual machine that runs its containers from the store
  a build writes shows the same, and k3s replaces Podman.
