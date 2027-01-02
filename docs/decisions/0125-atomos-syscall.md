# 0125 -- atomos-syscall: rustix adopted, and every `unsafe` of the kernel's interface in one module

**Date:** 2026-12-20 · **Status:** amended; accepted (the owner's decision
A-2 of 2026-12-18; roadmap M4.77) · **Paragraphs:** §3, §4, §5, §7, §15 ·
**Supersedes in part:** the choice of `rustix` in
[0011](0011-rustix-for-the-sandbox.md), [0012](0012-the-vault-format.md),
[0028](0028-one-way-of-speaking.md), [0033](0033-the-runtime-vault.md),
[0038](0038-the-dyndns-program.md),
[0092](0092-ip-reputation-and-country-narrowing.md),
[0110](0110-the-clocks-clock-is-the-kernel-s-timers.md) and
[0114](0114-the-archive-manager-reads-archives-in-rust.md), and
atomos-init's own syscall module, whose `execv`
[0009](0009-exec-is-not-an-invocation.md) grants; the same choice in
[0121](0121-the-network-manager-speaks-route-netlink-itself.md) · **Amended
by:** [decision 0157](0157-kernel-mode-setting-through-atomos-syscall.md),
the `drm` module, and by its amendment of 2026-12-21, atomic alone, with a
socket's filter and its sender's credentials;
[0139](0139-the-desktop-s-helpers-confine-themselves.md);
[0149](0149-the-event-loop-adopted-from-calloop.md);
[0205](0205-the-central-search-s-names-index.md); §6 changed 2026-12-22
by the coordinator (roadmap M0.123), the watch made a work item; by
roadmap M21.7 (2026-12-23), the Network Manager's calls; and 2026-12-23,
udev's events read beside their socket (below); and §6 amended
2026-12-24 (block originmanifest, roadmap M0.377): the record declared in
the manifest; and 2026-12-26 (block onewatch2, roadmap M24.9): the watch in
the CI's driver, every kind of upstream; and 2026-12-27 by
[0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md): the watch reads every part
of the seven kinds, by three triggers, and publishes its items; and
2026-12-28 (block suitesout, roadmap M24.91): the owner's
D-20261225-0414-8, whose record this is -- adopted code tested in full, a
foreign project's own suite never run; and 2026-12-28 (roadmap M3.341): the
work item says where a change lands, and a crates.io upstream is read on
its branch too; and 2026-12-27 (block syscallcommands, roadmap M24.31): the
file-system calls atomos's own commands make; and 2026-12-29 by
[0422](0422-one-standard-for-binding-a-c-library.md): a hand declaration's
oracle is the header probe, and glibc's `vsnprintf` a generated row; and
2026-12-30 (block fastlane, roadmap M4.2; the coordinator's ruling
attack-r23 D2): a line that speaks of security is the project's own word,
its item urgent, to be read within 2 days and said read, and its release
held its week; and 2027-01-01 (block syscallbounds, archreview-r55
R55-12): `atomos-syscall-process` beneath this crate, where decision 0200
placed it, and the owner's D-20261224-1413-9 with the word that replaced
it ·
**Supersedes:**
[0090](0090-socket2-for-a-socket-bound-to-its-device.md) (`socket2` leaves
the workspace, atomos-syscall binding a socket to its device, roadmap
M21.7)

> **Amended 2026-12-29** by
> [decision 0422](0422-one-standard-for-binding-a-c-library.md) (the
> owner's D-20261227-1953-5; block bindingstandard, roadmap M0.620),
> section 5. The C library stays bound by the `libc` crate, the one foreign
> declarations crate atomos keeps (D-20261227-1953), under this crate and
> `atomos-syscall-process`, both rows of the table of binding crates
> (`atomos_conformance::bindings`). A glibc function `libc` does not
> declare is a row of this crate's generated binding over glibc's headers
> (`src/raw/ffi.rs`, `cargo xtask build binding atomos-syscall`), never a
> hand declaration: the first is `vsnprintf`, taking its list as
> `core::ffi::VaList`, which the bindings' log handlers format a library's
> message with, exposed as one `unsafe fn` over a `&CStr` format. The
> oracle of what is still declared by hand here -- a constant or a
> structure handed to the kernel -- is the header probe (0422 section
> 7.2), compiled against the headers with clang at test time;
> `linux-raw-sys` stays the tests' second oracle until
> 06-declarationsproof moves the kernel's rows onto the probe and
> 03-owntestparts takes it out.

## Context

Twenty of atomos's crates reach the kernel beyond what the standard library
offers: the build sandbox's namespaces and mounts, PID 1's mounts, module
loading and change of root, the keyring's peer credentials, the netlink
sockets of the DynDNS watch and the connection tracker, the Clocks' timers,
the terminal's size and echo, a file's attributes, `openat2` for the
Archive Manager's extraction. Nineteen of them did it through `rustix` 1.1,
and PID 1 through a module of its own (`atomos-init/src/sys.rs`) with
nineteen `unsafe` blocks over `libc`.

`rustix` was right for the start (0011): one crate, safe functions, no
`unsafe` of atomos's. It has costs that grew with the workspace:

- Its default backend, `linux_raw`, makes system calls by inline assembly
  and parses the vDSO itself: code atomos's own tests never reached, beneath
  every crate that `forbid`s `unsafe`.
- It is far wider than what atomos calls -- 72,389 lines in 1.1.6, of which
  atomos calls about 120 functions -- and a wide surface is a wide review.
- Some of its shapes invite mistakes atomos made: a size query of an
  extended attribute is a read into an empty buffer, which 1.1.6 began to
  answer with nothing, so every attribute read back came back empty without
  an error; `unshare` is deprecated as a whole because one flag (`FILES`) is
  unsound, so the sandbox carried `#[expect(deprecated)]` three times;
  `CWD` is a borrowed descriptor of a made-up number, and an owned
  descriptor passed as a directory is dropped before the call.
- And PID 1 kept a second set of `unsafe` code, tested apart, for the same
  kind of call.

The owner decided on 2026-12-18 (A-2): rustix is taken into the repository
as atomos's own crate, restructured to atomos's standards and trimmed to
what atomos uses; the libc backend only; all of the project's unsafe code
in it, PID 1's included (the graphics exception crate,
[0113](0113-the-graphics-exception-crate.md), stays apart); the full test
standard; and an automatic check that flags security fixes in new upstream
releases. On 2026-12-20: such code is *adopted* -- internal, held to the
whole standard, compatible with nothing upstream, and watched.

## Decision

**`atomos-syscall` is the kernel's interface as atomos calls it: every
system call atomos makes beyond the standard library's, safe to call, and
the one crate whose unsafe code makes them.** It depends on `libc`,
`bitflags` and `thiserror`, and on nothing of this project; every crate
that makes a system call depends on it, PID 1 among them.

1. **The surface measured first, and nothing beyond it.** Every use of
   `rustix` in both workspaces was listed before a line was written; the
   crate has 143 public functions and methods and 85 raw calls (each
   `pub fn` outside `raw/`, each `pub(crate) fn` inside it, the tests'
   helpers apart), and a call nothing uses is not there. Function names stay the system calls' (and
   rustix's where it named them so), so that a reader finds the manual
   page.
2. **One module of `unsafe`.** The crate root says `#![deny(unsafe_code)]`;
   `src/raw/mod.rs` lifts it once with `#![allow(unsafe_code)]` for the
   files under it, and the `unsafe` stage counts that one attribute on that
   one path and refuses `unsafe` anywhere else (§3). A raw function makes
   one call through the C library -- never inline assembly, never a vDSO
   of its own, never a structure the kernel writes read before the call
   succeeded -- and turns its result into a value or an `Errno`; a call
   the kernel answers with an error is that error, never a value made up in
   its place (`setsid`, `getrlimit` and `clock_gettime` among them). Its 88
   `unsafe` blocks (and the 6 of its tests' helpers: a fork, a
   pseudo-terminal, the standard streams closed) each carry a `// SAFETY:`
   comment naming the preconditions it rests on, defined once in
   `raw/mod.rs`, and the promise a type makes to them is an `unsafe trait`
   implemented there alone (`Zeroable`, `OptionValue`), each `unsafe impl`
   under its own `// SAFETY:` comment:
   - SC-1, a string the kernel reads is a C string borrowed for the call;
   - SC-2, a descriptor handed over is borrowed for the call, and one the
     kernel closes or replaces is owned by the call -- or is a standard
     stream, replaced only by `io::as_standard_streams`, which keeps the
     file open where it is itself one of them *(amended 2026-12-24,
     D-20261224-1352: `io::as_standard_streams` removed with the boot
     image's rescue shell, its one caller, and this clause with it; the
     reason it was written stands for any later call that replaces a
     standard stream)*;
   - SC-3, a buffer the kernel writes is borrowed for the call with its
     length, and a count returned is at most that length;
   - SC-4, a structure is the C type the call is declared with, one the
     kernel only writes starts all zero (`Zeroable`, integers and arrays of
     them alone) and is read only after success;
   - SC-5, a descriptor the kernel returns is owned from the moment it is
     checked, by one `OwnedFd`;
   - SC-6, an address is a byte slice in its wire form, read by safe code,
     never as a C structure;
   - SC-7, an `ioctl` takes only a request the crate names, with the
     argument that request is defined with, a buffer bounded by its header
     checked first -- and, for a structure that carries arrays by their
     address and count (DRM's, added by decision 0157), each address and
     count set from one slice borrowed for the call;
   - SC-8, no argument can ask a call to invalidate another thread's
     memory or descriptors (`unshare` cannot be told `CLONE_FILES`, and a
     flag set holding a bit the crate does not name -- `from_bits_retain` --
     is refused with `EINVAL` before any call, never masked);
   - SC-9, `execv`'s vector ends with a null pointer, each entry before it
     a string of SC-1;
   - SC-10, a message header points only at buffers borrowed for the call
     -- its parts, and a control buffer laid out as the `CMSG_*` macros lay
     one out, told its length (added 2026-12-21 with `SCM_RIGHTS`, for the
     central search's change feed, decision 0205).
3. **Safer shapes than rustix's, where rustix's invited mistakes.**
   - A directory argument is a sealed trait, `Directory`: a borrowed
     descriptor, `&File`, `&OwnedFd`, or `CWD`, a value of its own type --
     never an owned descriptor dropped before the call.
   - `unshare` is safe: `UnshareFlags` has no `FILES`, and `unshare`,
     `mount` and `mount_change` refuse a bit their flags do not name.
   - An extended attribute or the list of a file's attributes is read
     whole: asked its length, read, and asked again where it grew in
     between (`ERANGE`, at most eight times). No caller passes a buffer.
   - Every socket and every accepted connection is close-on-exec; there is
     no other way to make one. Whether a socket's calls wait is said by
     what it is for, not by flags: a netlink socket is made by
     `net::netlink::socket` with `Waiting::Blocks` or `Waiting::Returns`
     (`SOCK_NONBLOCK`), the Network Manager's announcements the one that
     does not wait.
   - An address is encoded and decoded as the bytes the kernel reads, in
     safe code; `SocketAddress` is sealed.
   - A device-mapper request is refused before the call where its header
     says a length shorter than itself or longer than its buffer: the kernel
     would read and write that far.
   - `copy_file_range` takes both offsets and leaves the descriptors' own
     where they were; `capabilities` and `set_capabilities` speak of the
     calling thread alone.
   - A socket's timeout is rounded up to the microseconds the kernel is
     told, and a timeout of zero refused: neither becomes the zero the
     kernel reads as no bound. A child's ID that is no process's is no
     `Pid` (`from_child` answers `None`), never `-1`, which `kill` reads as
     every process.
   - `setgroups` says what the C library does: every thread's groups, not
     the calling thread's alone, so that a sandbox leaves them whole.
   - `Termios` keeps its fields private; what is changed is changed by a
     method.
   - `Errno` is a type of its own (§5d rule 22) whose text is the C
     library's, and becomes an `io::Error` by `From`.
4. **PID 1 is a crate like every other.** atomos-init's syscall module is
   now its system calls through atomos-syscall, with no `unsafe`; its root
   `forbid`s `unsafe` and it no longer depends on `libc`. The handover --
   `execv` of the absolute path PID 1 names -- stays the one exec the `contract` stage
   admits, now on three named files: init's `sys.rs` and atomos-syscall's
   `process.rs` and `raw/process.rs`.
5. **Held to the kernel.** Every call has a test that makes it against the
   running kernel (Linux 6.12): the success path, and one test per
   precondition violated with the error the kernel answers. Calls that need
   privilege run in a user and mount namespace of the test's own made in a
   forked child (`unshare`, `mount`, `pivot_root`, `chroot`, `sethostname`,
   a packet socket in a network namespace of its own, and `reboot` as the
   first process of a PID namespace, which the kernel answers by killing it
   with `SIGHUP` or `SIGINT`). Every constant and structure layout handed to
   the kernel is asserted against `linux-raw-sys` 0.12.1 -- bindgen of the
   kernel's UAPI headers -- in the tests alone, and the one constant it lacks
   (`MODULE_INIT_COMPRESSED_FILE`) against `/usr/include/linux/module.h`.
   What only a booted machine can do -- `finit_module` of a real module, the
   device-mapper, the machine's `reboot` -- PID 1's QEMU tests exercise as
   before. The parsers of what the kernel writes -- directory entries
   (`DirEntry::read`) and addresses (`SocketAddrAny::read`) -- are fuzz
   targets, `read_directory_entries` and `read_socket_address`, and with the
   conversion of every argument to a C string held by property tests over
   arbitrary bytes.
6. **Adopted, and watched.** The crate's `ATTRIBUTION.md` names rustix
   1.1.6 and its licence (taken under Apache-2.0) and, module by module, the
   78 upstream files the code follows (80 since decision 0149 adopted
   rustix's epoll); each source file says so in its header. `ci/adopted.tsv` records the version taken and the version
   followed, `ci/adopted/rustix.sha256` the followed files' digests, and the
   `deps` stage judges them: it fails a record that disagrees with
   itself or with `ATTRIBUTION.md`, and an advisory against the version
   followed. A newer rustix release is a dated work item of a scheduled
   job, not a failure of the tree -- read, what matters taken over, and the
   version followed moved on by its deadline.

   **Changed 2026-12-22** (the coordinator; roadmap M0.123). As first
   decided, the `deps` stage asked crates.io for every release after the
   version followed and failed on one that changed a followed file. On
   2026-12-22 rustix 1.1.7 was released and every tree failed, `develop`
   among them, with no commit: the same tree had another verdict on another
   day. A gate whose verdict an upstream's release date decides judges the
   calendar, not the tree; it stopped every lane at once on work none of
   them had made, and it made the stage depend on crates.io answering. The
   owner's demand behind the watch is that no security fix upstream makes is
   missed, which needs the advisory to fail at once and every release to be
   read in good time -- not every release to stop every tree. So:
   - **The stage judges the tree as recorded, offline.** `cargo xtask
     adopted check`, a job of the CI driver (`atomos-ci`, decision 0200:
     a new check is written in Rust), holds `ci/adopted.tsv`,
     `ci/adopted/<upstream>.sha256` and each crate's `ATTRIBUTION.md` to one
     another; the driver has no network client, and nothing the stage runs
     for adopted code asks the network: the same tree, read against the
     same advisory database, has the same verdict on any day.
   - **An advisory fails at once.** `cargo audit` judges the versions
     followed against the run's advisory snapshot -- the RustSec database
     this machine keeps, refreshed by a timer at least daily, which stages
     1 and 2 never fetch (Q-625) -- with `--no-fetch`, and `cargo xtask
     adopted advisories` names each advisory with the crate that follows the
     version: a fact about the recorded version, judged as an advisory
     against any dependency is. The stage names the snapshot's revision it
     read, and fails one that holds no advisory, which judges nothing. A
     version followed that upstream withdrew fails too, read offline from
     crates.io's index entries the snapshot's refresh keeps for the crates
     adopted code follows (the coordinator, 2026-12-22, laneuids: "the
     advisory refresh also refreshes the yanked index entries"); no row
     clears it, and the watch makes it an urgent item besides.
   - **What the snapshot cannot judge is said, never passed** (the
     coordinator, 2026-12-23). Where no advisory snapshot is current,
     nothing is judged, and where the snapshot keeps no index entry of a
     crate followed, whether upstream yanked its version is not known:
     `cargo xtask adopted unjudged` names each such crate, and the stage
     skips -- a skip `ci/skips-allowed.tsv` judges and a strict run
     refuses, never a pass. **Weighed and not taken, 2026-12-23:** the later
     form of the block adoptedwatch dropped the stage's yanked check and the
     snapshot's index entries, leaving a yanked release to the watch alone.
     A withdrawn release is a reason to stop, and it is judged as
     reproducibly as an advisory, from the same snapshot; the lane's reason
     -- the lookup passed silently where the snapshot kept no entry of a
     crate, as it did on some build VMs until 2026-12-22 -- is met by naming
     such a crate unjudged instead. The watch keeps its urgent item for a
     yanked version followed: it tells early, the gate decides.
   - **What an advisory asks of adopted code** (the coordinator,
     2026-12-22). A vulnerability or an unsound advisory fails until the
     version followed moves past it, or until a row of
     `ci/adopted-advisories.tsv` says how it was read, and the check finds
     that the row holds. A row says one of two things, with the day and a
     line of reason. Either the fix was taken over (the upstream release or
     commit of the fix, and atomos's commit), which holds where that
     commit is in the history up to `HEAD` and changes the adopting crate.
     Or its code is not in the trimmed copy (the upstream file it is in),
     which holds where the crate does not follow that file. There is no
     free-text exception, and one file, one path. An `unmaintained`
     advisory or a notice is said, not failed: adopted code is atomos's own
     and maintained here (2026-12-20), so its upstream's upkeep says nothing
     of it. A row that clears no advisory of the snapshot is said, to be
     removed.
   - **A new release is a dated work item.** `ci/adopted.py watch`, a
     scheduled job on the router's VM beside fuzzing and mutation and in
     none of the stages, asks crates.io once a day for every release after
     the version followed, reads each against the release before it, and
     keeps the open items in a file: the day first found, a deadline 14
     days later, or 2 where a line the release changes in a followed file
     or in its changelog speaks of security -- "security", "soundness",
     "unsound", "undefined behaviour", "vulnerability", the names of memory
     errors, "CVE", a RustSec or GitHub advisory's identifier -- or is a
     comment that justifies unsafe code (`// SAFETY:`, `// Safety:`, a
     `# Safety` section). It is 2 days too where the version followed is
     yanked or no longer the file recorded, or where the files recorded as
     followed are not that version's, which the offline check cannot see.
     [Measurement 0178](../measurements/0178-which-upstream-releases-of-adopted-code-are-urgent.md):
     over rustix's 15 releases after 1.0.0 the words alone mark one, a line
     of documentation, and miss both of its soundness fixes (1.0.8's
     `setns`, 1.1.6's extended attributes, RUSTSEC-2026-0486); the changed
     safety comments mark both, and 7 of the four upstreams' 29 releases
     are urgent in all. An item closes when `develop` follows its release,
     is withdrawn when upstream yanks the release, and stays as it was while
     its crate's releases cannot be read. Each item opened, raised to
     urgent, overdue, closed or withdrawn is said once, as a line the job
     writes for the coordination's attention log and dashboard.

## Alternatives

| Alternative | Why not |
| --- | --- |
| **Keep `rustix` as a dependency** | Inline assembly and a vDSO parser under every crate, a surface 600 times what atomos calls, and the shapes above. The owner decided otherwise (A-2) |
| **`rustix` with its libc backend, as a dependency** | Removes the assembly, keeps the surface and the shapes, and keeps PID 1's own module |
| **`nix`** | As wide again, and the same kind of review; decision 0011 weighed it already |
| **A fork of `rustix`, kept as published** (`ci/forks.py`, decision 0112; no such kind since decision 0149) | A fork stays upstream's code with a recorded change; atomos's standards -- 100 % coverage, every call held to the kernel, SAFETY comments that name preconditions -- cannot be held over 72,000 lines kept as they were |
| **Raw system calls of atomos's own** | Inline assembly per architecture is exactly what the owner ruled out; the C library is linked anyway (decision 0039) |
| **The `deps` stage failing on a newer release that changes a followed file** (§6 as first decided) | The verdict of a tree changes with upstream's release dates and with crates.io answering; on 2026-12-22 it turned every tree red at once with no commit (§6, changed) |
| **The same, failing only after a grace period** | Still a verdict decided by the calendar: the same tree passes on one day and fails on the next |
| **A pinned advisory database, moved on by a work item** | Hermetic, but an advisory would wait for its item; an advisory gates at once, as it does for any dependency |

## Consequences

- `rustix` leaves atomos's manifests, not its locks: polling, tempfile,
  wayland-backend, wayland-client, wayland-server, xattr and the calloop
  fork still pull rustix 1 into `Cargo.lock`, and the same without
  wayland-client into `fuzz/Cargo.lock` (drm and drm-ffi did too, until
  decision 0157; polling and calloop, until [decision
  0149](0149-the-event-loop-adopted-from-calloop.md)). That code is theirs,
  audited as every dependency is.
- *Amended by decision 0157*: the crate gains `drm`, kernel mode
  setting -- 25 public functions and methods more, seven raw calls, seven
  `unsafe` blocks in them, and two more for the tests' dumb buffers behind
  the `kms` feature. Its structures are the kernel's, declared by hand
  (SC-4 says so now) and held to `drm/drm_mode.h`; its parser of DRM
  events is the fuzz target `read_drm_events`.
- *Amended by decision 0157's amendment of 2026-12-21* (roadmap M22.9):
  `drm` is atomic alone. `SETCRTC` and `PAGE_FLIP` leave it, and nine
  requests of the atomic interface come -- 51 public functions and methods
  over sixteen raw calls and sixteen `unsafe` blocks, the tests' two
  unchanged. `net::sockopt` gains `set_socket_passcred` and
  `attach_socket_filter`, whose program is of `SocketFilter`s -- a classic
  BPF instruction made only by its three constructors, load a word, jump
  if equal and return, so that no other instruction can be asked for --
  one raw call and one `unsafe` block more; and a message received carries
  its sender's `SCM_CREDENTIALS` (`Received::credentials`), read from the
  control data as a descriptor passed is. The compositor hears hot plugs
  through them on udev's group of `net::netlink::KOBJECT_UEVENT` (decision
  0112's amendment of that day).
- *Amended 2026-12-23* (roadmap M21.3, block netcardevents): beside the
  calls, `net::netlink::udev` reads the one message a netlink socket of
  atomos's hears that is no kernel's: udev's event on its group of
  `KOBJECT_UEVENT`, in libudev's form -- the socket, its filter, the
  reading and the sender's check, which the compositor and the Network
  Manager both need. It sits beside the socket it is read from, in the
  lowest crate both reach (§5d rule 28), parses with no `unsafe` and no
  call of its own, and is fuzzed as `read_udev_event`.
- `bitflags` 2 becomes a direct dependency: the flag sets the calls take,
  as rustix declares them, already in the build under rustix and gtk-rs.
- `linux-raw-sys` 0.12.1 becomes a development dependency: the kernel's
  constants and layouts the tests hold libc's to, already in the build
  under rustix.
- CONTRIBUTING §3 and §15.1 name atomos-syscall's `raw` module in place of
  atomos-init's; the `unsafe` stage learned an allowlisted directory, whose
  `mod.rs` alone may lift the lint.
- A call atomos needs later is added here, with its tests -- the socket
  options of roadmap M21.7 among them -- never by a crate's own `unsafe`
  and never by a second crate of system calls.
- *Amended by roadmap M21.7 (2026-12-23)*: the Network Manager's calls,
  which take NetworkManager, wpa_supplicant and pppd off root.
  `net::sockopt` gains `SO_BINDTODEVICE` -- a name the kernel would cut
  to fifteen bytes, and so read as another card's, refused before the call
  -- the one call of it, which decision 0284's reflector, that had one of
  its own, now uses too -- and `SO_BROADCAST`; `net::filter` a socket's classic BPF filter, made
  only of the instructions its `Instruction` makes and refused by
  `Filter::new` where the kernel would refuse it, attached only together
  with `SO_LOCK_FILTER`; `net::packet_socket` a packet socket made
  hearing nothing, its filter locked, then bound to one card, so that no
  frame of another card is ever queued on it; `net::send`; `AF_PPPOX`
  and PPPoE's `sockaddr_pppox`; and `ppp`, the kernel's PPP -- the
  channel's index, `/dev/ppp` attached to it and made a unit, each a type
  of its own, the channel connected to the unit, its MRU, each network
  protocol's mode and its idle times. Their raw calls are in `raw::net`
  and `raw::ppp` under SC-2, SC-4 and SC-7. `socket2` leaves the
  workspace with it (decision 0090 superseded). There is one attach:
  `net::sockopt::attach_socket_filter` and its `SocketFilter`, which 0157's
  amendment brought, leave, and the compositor's udev socket is given its
  filter through `net::filter`, locked; the raw call of `SO_ATTACH_FILTER`
  stays the one it had (the standing review, R33-20).
- *Amended by roadmap M24.31 (2026-12-27, block syscallcommands)*: the
  file-system calls atomos's own commands make, so that no command crate
  says `unsafe` (the study corecommands, safety §1.4 and §7). `fs` gains
  `fchmodat2` -- made through `syscall(2)`, since glibc's `fchmodat`
  emulates a link not followed through `/proc` where the kernel lacks the
  call; here a kernel older than 6.6 answers `ENOSYS`, handed on, and the
  image's commands, its callers, run on the image's kernel: nothing else
  calls it, as `ci/owners.tsv` holds it (no crate is granted it yet, and
  the commands' crate is when it is made) -- and `fchownat`, an ID left
  as it is said by `None`, never by `(uid_t) -1`, which `Uid::new` and
  `Gid::new` refuse with `EINVAL`; `statx` answers every field of
  the kernel's `struct statx`, its mask and attributes as typed sets, its
  times as `Timespec`, its IDs as `Uid` and `Gid`; the extended
  attributes gain their descriptor forms (`fgetxattr`, `flistxattr`,
  `fsetxattr`, `fremovexattr`), read whole as the others; `io` gains
  `splice`, `tee` and `sendfile`, their offsets taken and moved on as
  `copy_file_range`'s; and `Dir` reads every batch into the one buffer it
  is made with, reads through a descriptor it is handed
  (`Dir::from_owned`), and lends it (`AsFd`): a walk read through the
  descriptor it opened each directory by is 10 to 17 % faster than one
  that opens each again, and the buffer kept uncleared buys nothing
  measurable ([measurement 0470](../measurements/0470-a-directory-read-into-one-buffer-or-through-its-descriptor.md)). Nine raw calls, nine `unsafe`
  blocks, under SC-1, SC-2, SC-3, SC-4, SC-16 and SC-18. `fchmod(2)` is
  the standard library's (`File::set_permissions`) and is not repeated
  here.
  The exchange of two names, `RENAME_EXCHANGE`, is
  `atomos_syscall_process::replacement::exchanged`, beside the one move
  (CONTRIBUTING §5d rule 52).

## Amended 2026-12-23: what a process inherits, recorded at its start, and the crate read again

The syscallsound block read the crate adversarially (architecture reviews
r20 R20-3, r26 R26-5, r28 R28-7), and its fix round answered the
independent review of the block and archreview r37.

1. **What a process is handed, taken once and only as handed.**
   `io::take_inherited` replaces `take_inherited_number` and systemd's
   own taking: one call, on the process's one thread, takes systemd's
   `LISTEN_FDS` for this process and the sockets the variables a caller
   names give by their numbers, each owned as a close-on-exec copy, the
   number handed closed and its variable removed (SC-20: the environment
   changed on the one thread). A second take, a second thread, a number
   not open, close-on-exec or named twice is refused and nothing taken.
   And a number is taken only where the record of the program's start
   holds it, open on the same file (SC-21): the new `raw::start` is an
   executable's `.preinit_array` initialiser, which glibc calls before any
   library's constructor with the `envp` it hands `main`; it walks the
   environment with system calls alone -- no allocation, no panic -- and
   records, in 64 fixed entries, each number a variable names that is
   open and not close-on-exec, with the device and inode `fstat(2)` gives.
   So a descriptor made after the start at a number the environment names
   -- by a library's constructor, or in `main` -- is refused wherever the
   program calls it, where before the convention "first in `main`" was
   all that kept it out (SC-11 says so now). A shared object's
   initialiser array is never called; in one the record stays empty and
   nothing is taken.
2. **Every descriptor the crate makes is closed on exec.** `fs::open`,
   `openat`, `openat2` (and `atomos-syscall-process`'s beneath it),
   `event::eventfd`, `fs::memfd_create`, `time::timerfd_create`,
   `inotify::init` and `fanotify::init` always add their `*_CLOEXEC`, as
   `socket`, `accept` and `epoll` already did; the flag sets lose their
   `CLOEXEC` constants, so no caller can ask for a descriptor a program
   it starts inherits -- which `spawn::pidfd_spawn`'s map hands it alone.
3. **What a receive says.** Every receive reports a message cut short
   and its whole length (`Received::data_cut`, `full_length`); the
   control buffer holds 253 descriptors, the sender's credentials and
   the moment of receipt. `Received` says the sender's address and, where
   the socket asked for it, that moment (`from`, `time`), all read from
   the control data by one walk, `ControlMessages::of`; `received_at` is
   gone (folded 2026-12-24 beside M21.7's timestamps). A
   user the reader's namespace does not map is the kernel's overflow ids
   (`/proc/sys/kernel/overflowuid`, `overflowgid`), which the tests read
   and no public function does. A record of a directory, a fanotify
   event, a DRM event or an address the kernel wrote that is no record is
   one `Malformed`; a directory's reading yields it once and ends.
   `fanotify::init` always asks for file identifiers.
4. **Errors and integers.** `Errno` is made only of 1 to 4095
   (`Errno::new`), held over every `i32`, and debugs as `EACCES (13):
   Permission denied`. `prctl` takes one of five integer options; SC-16
   names a call that hands the kernel no argument it reads as an address,
   its safe function typed so that no other value reaches it.
5. **Fewer public items.** `usb::claim_interface` (its errors are
   `disconnect_claim`'s), `Resource::RealtimeTime` and the multicast
   getters are gone; `SocketAddrAlg`
   and `AddressFamily::ALG` are the crate's own, which `net::alg::sha256`
   alone opens, and it answers an `Errno`.
6. **Tests.** Section 5's "forked child" is gone with the helper `forked`
   and its three `unsafe` sites, a fork of the multithreaded test binary:
   what needs a process of its own runs in a child the `processes` test
   program (libtest-mimic on its main thread, decision 0104) starts anew
   through `pidfd_spawn`, with the descriptors it maps and nothing else,
   archreview-r37's adversarial cases among its tests, and roadmap
   M21.7's packet sockets, a socket bound to a card and the time
   service's refused clock among them (folded 2026-12-24); C-UNSAFE-2 reads
   such a program's tests by their `Test` entries. A message's control
   data is walked by the fuzz target `walk_control_messages`; the offsets
   of `linux_dirent64`, the fanotify structures and `cmsghdr` are held to
   the kernel's headers, and `space(n)` to `CMSG_SPACE(n)`.

## Amendment of 2026-12-24 (block originmanifest; roadmap M0.377, M3.88; archreview-r20 R20-1)

§6's record is no list kept beside the crates any more. Two adopted crates
(atomos-jinja and atomos-wayland) were on no row of `ci/adopted.tsv`, and
every check read from the list's rows to the crates, never from the crates
to the list, so an adopted crate not on it passed every gate. The root
cause was that nothing declared what a crate is. So:

- **Every crate declares its origin in its manifest**,
  `[package.metadata.atomos.origin]`: `own`, `adopted`, `ported`,
  `studied` or `generated` (CONTRIBUTING §5d rule 47 defines each), and for
  every kind but `own` each upstream -- its name, source, the version taken,
  the version followed, its licence and, for an adopted crates.io release,
  its `.crate`'s SHA-256, which `ci/adopted.tsv` held. One typed reader in
  `atomos-conformance` reads it.
- **`ci/adopted.tsv` is deleted**: the register is derived from the
  manifests (`cargo xtask adopted register`), and the advisories' lock with
  it. `ci/adopted/<upstream>.sha256` stays: a set an upstream, over every
  crate that adopts it (atomos-syscall and atomos-syscall-process share
  rustix's: each crate lists its own files, the lists disjoint, their union
  the set).
- **`cargo xtask adopted check` is replaced** by stage 1's conformance rule
  C-ORIGIN-1, which holds the manifest, the `ATTRIBUTION.md` head of the one
  template and an adopted crate's file list -- total over its `src/` --
  equal both ways. A Git upstream (Smithay, at commit c1328901) is declared
  in the same form as a crates.io one.
- `ci/adopted.py`'s `record` is deleted (decision 0200); its `watch` reads
  the derived register until 01-onewatch moves it into the CI's driver,
  each crates.io release followed on one line however many crates follow
  it.
- **An upstream followed at a Git commit is judged by its release.** No
  advisory database names a commit, so an adopted Git upstream that
  publishes its crate on crates.io too names the release `published`
  nearest below the commit followed, with that release's `.crate` SHA-256:
  the lock carries it, an advisory against it fails as against any release
  followed, and a fix the commit already has is cleared by a row of
  `ci/adopted-advisories.tsv` (Smithay: 0.7.0 below c1328901). Whether that
  release is yanked is not asked, nor a yank failed: it withdraws the
  release, not the commit. The stage's note on Git upstreams stays.
- **A kept file is any path from the upstream's root**, none outside it, so
  that an origin that is no crate is expressed in the same form: quirc's
  `lib/` files as atomos-qr's second upstream, libwayland's `src/scanner.c`
  and `protocol/wayland.dtd` as atomos-wayland-scanner's, each by its
  SHA-256; `cargo xtask adopted compare` holds the kept files to a
  release's and fails each one changed or gone.

## Amendment of 2026-12-26 (block onewatch2; roadmap M24.9; archreview-r57 R57-10, archreview-r58 R58-9)

§6's watch moved into the CI's driver (decision 0200: a check is written
in Rust), and every kind of upstream a manifest declares is watched:

- **One watcher, `upstream-watch`.** `ci/adopted.py` is deleted, and with
  it `cargo xtask adopted register`, whose only reader it was. The
  scheduled job `upstream-watch` (`crates/atomos-watch/src/`,
  `ci/jobs/atomos-upstream-watch.{service,timer}`) runs daily on the
  router's VM, in the checkout of `develop` the technology choices' job
  keeps, and reads what that checkout's manifests declare -- each upstream
  once, however many crates follow it.
- **By its kind.** A crates.io release, as before, with a file followed
  from the repository beside the crate read at the commit its release was
  packaged from; a Git tag, by the repository's tags read as versions; a
  Git commit, by the commits after it on the default branch that change a
  file followed or whose subject names the upstream (`hayro-syntax: ...`,
  the commit subjects hayro writes), taken as one step to the newest of
  them; and a generated crate's upstream, by its newest tag, a work item
  to generate the crate anew by the commands `ci/generated.tsv` names for
  its files (for the Wayland protocols' pins, `cargo xtask wayland
  update`). A repository that answers from another
  place than the one declared is a work item to declare its source anew.
- **The records held both ways at the version followed.** Each file
  `ci/adopted/<upstream>.sha256` keeps is the upstream's there, byte for
  byte, and each unit `ci/adopted/<upstream>.units` records is there; and
  of an upstream that is a crate (found by its manifest, at the
  repository's root or a member of a workspace), each file of its `src/`
  is beneath a unit recorded, kept or said not taken -- a file in neither
  list is upstream code no record accounts for, urgent as a record not
  read is. A unit holds a file kept or is said not taken (CONTRIBUTING's
  adopted records), so a file not kept beneath a unit kept in part is no
  finding; a project that is no crate records the units its code is cut
  from, not all it has.
- **Due by the intake's rule.** A release's item is due as roadmap M24.9's
  intake rule makes it (`atomos_intake::rule::due`): a week after it came
  out, by the day crates.io's index (`pubtime`), the tag's commit or the
  first relevant commit says; at once where a line it changes in a file
  followed or in its changelog speaks of security or is a safety comment
  -- the watch's own predicate of a severe fix, rule 2's. Its deadline is
  14 days, or 2 where urgent, after the later of the due day and the day
  it is first found: §6's deadline counts from the day first found, as the
  owner set it on 2026-12-22, and a release still in the intake's grace is
  not due before the rule makes it so -- so an item of a release long out
  is told before it is overdue, and one found in its week keeps that week
  (the coordinator's ruling on the review of 2026-12-26). A version
  followed that is yanked, unlisted, not the file recorded or recorded
  with files not its own is urgent and due the day it is found.
  *Amended 2026-12-30 (below): a line that speaks of security makes the
  item urgent, opened the day it is first found, and its release due a
  week after it came out as every release; it is to be read within 2 days
  of the day it is found, a person saying it read, and its deadline is 2
  days after the later of that due day and the day first found.*
- **Both locks too.** Each crates.io crate `Cargo.lock` or
  `fuzz/Cargo.lock` pins is an item once its newest stable release is past
  the intake's week, said with its age (D-20261223-0713: the newest stable
  version for everything atomos builds).
- **A source not read is said.** The day each source was last read is
  kept beside the items; one not read is said each run with that day,
  stale past two days (decision 0147), its items kept as they were, and
  the run fails -- never a silent pass.

## Amendment of 2026-12-28 (block suitesout; roadmap M24.91; the owner, D-20261225-0414-8)

The owner's words of 2026-12-25 04:14, of which this record is the
register's record: "Foreign projects' source test suites are not run
(whoever releases has tested); tests of the finished system are our own,
theirs at most read as a model; code adopted into our repository is
tested in full" (replacing D-20261224-1413-9). For this decision's own
subject that confirms what it asks: rustix, adopted as `atomos-syscall`,
is atomos's code, and its tests are atomos's, run in full. For what atomos
only builds -- a release of the base line built from its pinned source by
its recipe, which no `ci/adopted.tsv` row or crate manifest declares
adopted -- the project's own suite is not run: the recipe format has no
key for one ([the recipes](../build/recipes.md), "The plan and its key"),
no plan has a step that runs one, and what will hold the result is
atomos's own tests of the finished system -- roadmap M24.92, which lands
before the base line is laid into any image; until it is built, no test
holds the base line's libraries' behaviour beyond the toolchain's probe,
which proves that a C and a C++ program link and run. A project's suite
is at most read as a model for them. (2026-12-29, M24.92, baselibtests:
built -- the libraries' proofs, glibc's, MPFR's and OpenSSL's, and the
proof of the line's Clang, each run by the line's run in the system the
library ships in ([the
recipes](../build/recipes.md), "The proofs of the libraries").)

## Amendment of 2026-12-27 ([decision 0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md), roadmap M0.526)

§6's watch, `upstream-watch`, stays the one watch of atomos and is
extended, never doubled (0412 point 3):

- **Every part.** It reads every part of the seven kinds through the
  register of records beside the parts -- the recipes' `watch:`, the
  toolchains of the base, the data sets, the firmware sources, and every
  credential, departure, release, platform and service for its dates --
  not only adopted and generated code and the locks.
- **Three triggers, one item.** A newer version (the intake rule decides),
  a known weakness (the one OSV-based matcher, roadmap M24.10) and a date
  each become an item of `atomos_intake::item`; the technology register's
  look and the module pages' recheck are date items of it.
- **Published and watched.** Its items are published beside its state for
  the dashboard and `cargo xtask component show` to pull, an advisory's
  withheld while it is embargoed; a job whose last good run is old is a
  date item, and the release gate refuses on an item table older than two
  of its periods.

What is done with each item is [the maintainers' part](../upkeep/README.md)'s
runbooks; the extension is built by the blocks upkeepregister and watchall.

## Amendment of 2026-12-28 (roadmap M3.341; CONTRIBUTING section 5d rule 47)

The watch's work item says where a change lands, and no upstream ahead of
its last release goes unread:

- **The diff and its landing.** An item of a release, a tag or commits
  that change a file followed quotes the lines upstream's diff removes
  and adds in each such file, and names the atomos files that follow it
  and the items its record's `## Names` gives them, so that the item is
  read without fetching the upstream. A name the record gives an item of
  the upstream file that the file at the version followed does not
  declare is urgent: the record speaks of code upstream no longer has.
- **A crates.io upstream on its branch too.** Beside its releases, the
  default branch of the repository a crates.io release names is read
  after the commit the release followed was packaged from: commits that
  change a file followed and are in no release yet are an item, so a fix
  upstream makes after its last release is known before a release
  carries it.
- **No place beside a release.** The files of s3s's generator are paths
  of s3s's repository at the commit followed, as decision 0348's
  amendment of this day records; the reading of `../` paths at the commit
  a release was packaged from is gone, and a kept file or unit is a path
  beneath its upstream's root, nothing else.

## Amendment of 2026-12-30 (block originreader; roadmap M0.658; the owner's D-20261230-0003)

The one typed reader of the declaration (the amendment of 2026-12-24) is
no part of the repository's rules any more: it is `atomos-cargo-workspace`'s
`origin`, beside the workspace's reader of a manifest, read on that crate's
reading of TOML, the `toml` crate's document. C-ORIGIN-1, the register of
adopted code and §6's watch read every member's origin with it, and so
does whatever reads the adoption records next -- the register of every
part kept up (decision 0412) among them -- without linking the rules. The
record's other half, `ATTRIBUTION.md` in its one template, stays read by
C-ORIGIN-1's reader of it.

## Amendment of 2026-12-30 (block sharedlicence; roadmap M24.98; the owner, D-20261230-0011)

§6's "taken under Apache-2.0" is amended: rustix is taken under its MIT
licence and its Apache License 2.0, both of which its terms (`Apache-2.0
WITH LLVM-exception OR Apache-2.0 OR MIT`) offer, and `atomos-syscall` and
`atomos-syscall-process` are offered under `MIT OR Apache-2.0`, shared parts
the atomos Shell, conveyed under GPL-2.0-only, links (CONTRIBUTING §11, "A
shared part offered under MIT as well"). Every file of both was read for its
origin before the offer; rustix's `COPYRIGHT` and `LICENSE-MIT` and the Rust
standard library's statement for the three passages that follow it travel
word for word in each crate's `ATTRIBUTION.md`, and every adopted file's
header says both licences. Nothing else of this decision changes.

## Amendment of 2026-12-30 (block fastlane; roadmap M4.2; the coordinator's ruling attack-r23 D2)

The watch's own predicate of a severe fix -- a line a release changes in a
file followed or in its changelog that speaks of security or is a safety
comment -- is the releasing project's own word about its release. The
intake's rule 2 now takes a release at once only where a source other than
the project rates a fix of it severe (the owner's D-20261230-0003; the
study intakecare, finding 10; [decision
0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)'s
amendment of the same day), so the watch's evidence names the project as
its source and opens no fast lane. As the coordinator ruled on attack-r23
D2 (2026-12-30: "the owner's two days are for reading;
no word of a project's own makes a release due to be taken without its
hold"), such an item is still urgent: it is opened and said the day it
is first found, so that no security fix upstream makes is missed, and its
due day is the intake rule's, a week after the release came out. Its
deadline stays 2 days, and every other item's 14, after the later of its
due day and the day first found. As the coordinator ruled on the review
of the block (2026-12-30 20:55, its finding 2, choice (a)), the two days
to read are a second deadline of their own: an urgent item records the
day it is to be read by, 2 days after the day it is found or raised
urgent, and the day a person said it read (`cargo xtask component
confirm --directory DIRECTORY --upstream NAME --release VERSION`, the items file's columns
`read-by` and `read`); one unread past its read-by day is said once,
`READ-OVERDUE`, and its deadline is said overdue as before.

## Amendment of 2027-01-01 (block restorewalkbound; roadmap M10.65; archreview-r169 R169-2)

A directory's reading is made anew at a position a reading of the same
directory gave: each entry keeps the position after it, the record's
`d_off` (`DirEntry::position_after`, a `DirPosition` no caller reads a
number from), and `Dir::from_position` moves the descriptor it is handed
there by lseek(2) before it reads, as telldir(3) and seekdir(3) do
without the C library's stream. The restore's check walks a read-only
snapshot depth first, going back up by `..`: with the position of each
directory above, it holds neither their descriptors nor the names it has
not read yet, so a directory however wide costs its walk nothing held.
A position is good while its directory is unchanged, which a snapshot
is; a walk of a live tree keeps its names, or reads each directory
whole. No `unsafe` is added: the call is the raw module's `lseek`.

## Amendment of 2027-01-01 (block syscallbounds; archreview-r55 R55-12)

This decision's words "the one crate whose unsafe code makes them" and
"never by a second crate of system calls" were written before
[decision 0200](0200-the-ci-in-rust.md) placed `atomos-syscall-process`
beneath this crate (its section on what both sides need, and its
amendment of 2026-12-24): the CI's driver and `atomos-output` make a
process's own calls -- the error number, signals, `waitid`, the terminal,
limits, secret memory -- and the dependencies atomos-ci ships may not
reach `atomos-syscall`, a reason that still holds. The kernel's interface
is therefore the two crates together, one interface in two layers: every
system call atomos makes beyond the standard library's is made in the
`raw` module of one of them, under this decision's rules -- SAFETY
comments, the one `unsafe` count, the checksum list of the upstream files
followed -- and atomos-syscall re-exports or calls what lies beneath it.
A third crate of system calls stays refused, and a call is added beneath
only where a crate below atomos-syscall needs it. Both crates are built
for `x86_64-unknown-linux-gnu` alone, refused otherwise as the program is
compiled (Q-405, each crate's `lib.rs`), and both are held free of panics
a byte can reach by the clippy stage's table of such crates.

The owner's D-20261224-1413-9 (2026-12-24 14:13: foreign projects' own
suites run in CI) was recorded against this decision and replaced the
next day by D-20261225-0414-8, whose record is the amendment of
2026-12-28 above: adopted code, as rustix is here, tested in full; a
foreign project's own suite never run. Both are named in the list of
amendments above so that the register and the decision say the same.

And the calls no other crate makes leave the crate (CONTRIBUTING section
5d rule 47, the leftovers-r11 list): `io::tee`, planned by nothing, is
gone, and REQ-SYSCALL-112 no longer names it. `io::splice` and
`io::sendfile` stay: the whole-file copy's fallback in `fs::descriptor`
calls them (the copywhole block, its item 5). `net::netdevice`'s list of
every card stays too, which atomos-interface-name's test `kernel` reads
back its names by. `net::datagrams::sendmmsg` -- item 7 of
[decision 0381](0381-atomos-reactor-the-one-i-o-engine.md), which no
protocol of the reactor's sends by yet -- is kept as a patch that
restores it whole, tests included, for the change that first calls it.
`Uid::new` and `Gid::new`, which refused `(uid_t) -1` with `EINVAL` (the
amendment of 2026-12-27), are gone as well: no member makes an ID from a
file's or an account's number -- the accounts' crate keeps its IDs as
numbers and refuses 65535 and `(uid_t) -1` itself -- so every `Uid` and
`Gid` is one the kernel said, and `fchownat` is told an ID left as it is
by `None` alone.
