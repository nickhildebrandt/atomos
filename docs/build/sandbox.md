# The build sandbox

Where somebody else's program is allowed to run.

## Why there is one at all

[§3](../../CONTRIBUTING.md) forbids a build depending on a program being
installed on the operator's machine, and the [package module](../QUESTIONS.md)
is the one thing that cannot obey it: installing Debian packages means running
`dpkg` and the maintainer scripts the packages carry, and there is no
version of that which does not run somebody else's program.

§15.5 grants exactly that, under four conditions — **in the sandbox, from the
image being built, no network beyond the mirror — none at all, in fact: the
build fetches from the mirror for the programs — and an environment the module
fixes**. This is the first of them, and the one the others hang on. The
environment includes what is not in the environment: the programs run under
Debian's umask, 022, whatever the shell the build was started from had — an
image built under 002 once differed from one built under 022 in the modes of
the directories maintainer scripts made — and the tree's root, which is no path
of the image, is 0755 rather than whatever the builder's umask made it: under
077, a script that dropped to its own account could not enter it.

## What changed

Decided on 2026-12-12 and built
([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md),
roadmap M15.21-M15.22 and M15.28):

- **No apt.** atomos's own extractor resolves, fetches in parallel,
  verifies, caches by content and orders every package the lock list names;
  dpkg installs it, for real. No image starts from a base image: the root is
  laid from Debian's essential and required packages like every other
  ([the packages](packages.md#5-the-root-and-the-order-dpkg-installs-in)).
- **No shared directory in the tree.** A build is handed its own copy of
  what it installs -- a clone where the filesystem can, a copy where it
  cannot, never a hard link ([the cache](cache.md)); no build waits for
  another's programs.

What stayed: the overlay, the namespaces and their range of subordinate ids,
no network, the `/dev`, `/sys` and `/proc` rules, one directory per build,
and a program that fails changing nothing.

## What it does

The tree a build writes into is [data](../decisions/0010-the-tree-is-data.md),
and `dpkg` needs a filesystem. So the boundary is explicit — and since Q-117 it
costs what the programs change, not what the image is:

1. **Written out once, and kept.** At a build's first package step the image is
   written out as files. The build runs unprivileged, so every file belongs to
   whoever is building; who each path *should* belong to goes into a manifest
   beside it. The tree stays on disk until the build ends. At every later step
   only what modules changed in memory since the last run is written — beside
   the tree, with a manifest of its own and a list of what is gone and which
   files have second names — and moved into it. Which paths that is, the image
   says itself: it keeps a [mark](../../crates/atomos-modulekit/src/rootfs.rs)
   of where it was when the tree on disk was last the image, and answers what
   changed since. A mark of another image answers nothing, and the tree is
   written whole again; so does a run that failed, whose tree is not known to
   be anything.
2. **Run, on an overlay.** Inside a namespace where the build is `root`, the
   manifest is applied — ownership and extended attributes, the two things a
   build cannot put on a file any other way, each on the path itself rather
   than through a link; the attributes are only those that come back out
   (below). Then the tree is laid under the programs as the lower layer of an
   **overlay**, read-only, with a fresh, empty upper layer: everything they
   change lands up there and nowhere else, and they see a root filesystem
   because it is one. The upper layer is on a **tmpfs of the run's own,
   bounded by the kernel** to the room the step declares (below). The
   machine has the name the image's own `/etc/hostname` gives it, or
   `localhost`: a maintainer script that asks for the machine's name writes
   what it hears into the image, and it must not hear the build machine's.
3. **Read back what changed.** The upper layer comes back as entries: what the
   programs wrote, the directories above it the overlay copied up on the way,
   a *whiteout* where they took something away, and an *opaque* directory
   where they took a directory away and made it again — which hides everything
   the tree had below it, all the way down. It is the kernel's record of their
   work, not a comparison of ours, and the image undergoes it: where a path is
   what it was, nothing changes. A file with two names that a program changed
   through one of them is two files afterwards, as the overlay showed it — it
   copies a file up to change it — and the names nobody changed keep what it
   held. Of the extended attributes only the ones an image carries come back —
   a file's capabilities and the `user.` namespace, without overlayfs's own
   marks in it; an `SELinux` label or an ACL the build machine gave a file it
   saw made is the build machine's, not the image's.
4. **Let the layer go.** The upper layer goes with its tmpfs, at once. The
   tree on disk stays the image as it was before the programs ran, and what
   they changed reaches it as what modules change does: staged from the image
   before the next run, if there is one (step 1) -- one way for both, so that
   the next run starts from the image again whoever changed it, and the last
   run's changes are never written to disk at all. When the build ends, the
   tree goes, from inside a namespace: its files belong to ids that exist
   only in one -- and when the build is killed, it goes all the same (below).

The overlay is mounted **`volatile`**: nothing in it is ever synced, neither
when it is taken down nor when a program asks — dpkg's syncs of its database
included. A sync of a layer that is read back through the page cache moments
later buys nothing, and on the machine it was measured on it was most of what
a package step cost
([measurement 0030](../measurements/0030-the-tree-kept-from-run-to-run.md)).

## The room a run's programs write in

Every step that runs a program declares **how much its programs may write**:
its room, so many bytes in so many files (Q-308, `atomos_modulekit::room`),
as it declares how long it may take (decision 0051). There is no default: a
step that installs packages, or one of a module that builds from source, is
refused at planning without one -- by `atomos validate` as by a build --
and a program any other step runs without one is refused by the sandbox
before it starts. A room of a gibibyte or more carries the reason it is
that large where it is set. Each is sized as the limits are, five times the
most a real build's programs wrote, rounded up ([measurement
0382](../measurements/0382-what-a-step-s-programs-write.md)). A step that installs
packages is given more for what they weigh, as its limit is: a page and a
file for each kibibyte Debian's `Installed-Size` says they unpack to -- which
`dpkg-gencontrol` counts as each file rounded up to a kibibyte and every
other object a kibibyte, so no package holds more files than kibibytes, nor a
file more pages than kibibytes. The first step that installs is given the
root's packages besides.

Each run gets a **tmpfs of its own** for the upper layer and overlayfs's work
directory, mounted once with its bound as `size=` and `nr_inodes=`: the
room, and a mebibyte and 32 files besides for the sandbox's own places --
the places it mounts on, the marks overlayfs keeps. The tmpfs is never
mounted again with another size: a remount is no mount the sandbox's
`AppArmor` profile allows (`packaging/apparmor/atomos`), so the sandbox's
places are given before it lays them, and what it leaves of them the
programs may write too. What the bound guards is the build machine's
memory, which a mebibyte more does not change. A program that writes past
the bound is refused by the kernel, `ENOSPC`, and a run that fails says
what its programs held of the bound -- the room and the sandbox's own
places together -- and, where they filled it, that they did and that a
step that needs more declares a larger room; the step's error names the
step. A tmpfs counts an
extended attribute against its files, a file's worth for each kibibyte. Every
run starts with its whole room; the last one's went with it.

**What a build machine needs.** The overlay is mounted in the user
namespace, which Linux allows from 5.11 on, over a tmpfs that keeps extended
attributes in the `user.` namespace, which overlayfs marks an upper layer
with there -- which Linux's tmpfs does **from 6.6 on**. The build's first
stage refuses an older kernel, naming its release. What the programs write
is held in memory, and in swap where the kernel moves it: the build machine
needs **memory and swap together of at least the largest room** of a step
that runs, which a build checks before it fetches anything for one, naming
the room and what the machine has. And it needs **that much free as each
run starts**: before anything is written out, the run's room is held to the
memory the kernel says it could give programs without swapping
(`MemAvailable`) and the swap unused (`SwapFree`), no more than the control
group the build runs in, or one it is in, lets it take below its
`memory.max` -- so that what `atomos` itself holds, another build beside it
and a service's or a scope's limit all count. A room past it is refused,
and the build names the step, the room and what there was. A step served
from the cache writes nothing and needs none. The
largest rooms today are OpenZFS's build, 4,152 MiB with the packages its
step installs, and a desktop's step that installs the atomos Desktop,
3,092 MiB with its 741 MiB unpacked; what the programs actually wrote was
at most a quarter of their room ([measurement
0382](../measurements/0382-what-a-step-s-programs-write.md)). The image
programs' compile in an environment of their own may write 8 GiB, which no
build runs yet. The room is
besides what `atomos` itself holds, which for a desktop's build was 4.9 GB,
and which the check at each run counts.

## Two processes, and a range of ids

The programs run in a user namespace that maps **a range of ids**: 0 is the
person building, and 1 to 65535 are the first 65,535 of the subordinate ids
given them by the one source `/etc/nsswitch.conf` names for `subid:` --
`/etc/subuid` and `/etc/subgid`, by name or by number, where it names none
or `files`; SSSD, which serves a directory's accounts and FreeIPA's ranges,
where it names `sss` -- the first range `newuidmap` maps 65,535 ids from
(decision 0055, §15's exception 4). atomos reads the files and asks SSSD as
shadow's `newuidmap` and SSSD's `libsubid_sss.so` do (`atomos_accounts::subid`
and `atomos_accounts::sssd`, roadmap M15.115), with no command and no
library of theirs. A range that holds root's id 0 or the person's own id,
which is root inside, is passed over. Where SSSD gives no such range or does
not answer, or `subid:` names a library atomos does not ask, the files are
read, as the programs read them where that library is not installed; where
no source gives a range, the conventional one from 100,000 is asked for, and
a refusal says what was read and both ways to a range (the manual's *Give accounts their subordinate ids*). A package gives files
to `man`, `postgres`, `_apt`, and a maintainer script that becomes one of
them is that id: dpkg and the scripts meet real ids, and the kernel answers
for them -- every `chown`, `stat`, `setuid`, `SO_PEERCRED` and file
capability as on the machine the image boots on. Nothing is intercepted.

Mapping a range needs `CAP_SETUID` in the parent namespace, which only the
set-user-ID `newuidmap` and `newgidmap` have. They are called at the paths
the distribution installs them, `/usr/bin/newuidmap` and
`/usr/bin/newgidmap`, never through `PATH`, and with an empty environment.
Since subordinate group ids are mapped, `newgidmap` leaves `setgroups`
allowed, and the sandbox drops the supplementary groups it inherited from the
person building before anything else runs: what a program can reach through
a group is what an account of the image could, not the builder's `docker` or
`sudo`.

**Where they cannot run, no package step does.** `no_new_privs` -- set by an
agent's session, and by many CI containers through `no-new-privileges` --
takes `CAP_SETUID` from a set-user-ID program; a machine without the
helpers or without a range has nothing to map. A build there runs on: every
step whose result is in the cache needs no sandbox. A step that would run a
program is refused before the tree is written out, naming the cause and the
fix -- `no-new-privileges` to take off, Debian's `uidmap` or Fedora's
`shadow-utils` to install, the `usermod --add-subuids` line to run. There is
no fallback that runs the programs another way.

The build maps the sandbox's process from outside, so there are two:

```
  the build                          the sandbox
  ---------                          -----------
  write the tree out, or what
  changed since the last run
  start the sandbox  ───────────▶    unshare(user, mount, uts, pid, ipc, net)
  wait                    ◀───────   "I am in a namespace of my own"
  newuidmap, newgidmap:
  0 is us, 1-65535 our range
  "you are root now" ────────────▶   drop the supplementary groups,
                                     start the first process of the
                                     PID namespace, which:
                                       takes ownership of what was written
                                       lays the overlay over a tmpfs held
                                       to the step's room, mounts /sys, /dev
                                       starts the programs' own process,
                                       first of a PID namespace of its own,
                                       which mounts /proc, makes the
                                       overlay the root, withholds what
                                       the programs never need and runs them
                                       reads the upper layer back
  take in what changed    ◀───────   writes it into a named pipe, which the
  while it is written                build reads as it arrives
                                       lets the tmpfs go
```

One byte each way is the whole protocol; everything else is a file or a
named pipe in a directory both sides know. "I am in a namespace of my own" is
a byte through a named pipe, and the build waits on it and on the sandbox's
process at once (`poll(2)` on the pipe and a `pidfd_open(2)` descriptor): a
sandbox slow to start on a loaded machine is waited for, and one that ends
first is heard of as it ends, with how it ended -- no wait is a guess
against a clock. The result is a named pipe too, so that what comes back is
read while it is written rather than written to the disk and read again
([measurement 0021](../measurements/0021-the-tree-through-a-pipe.md)).
The first process never makes the overlay its root: it stays where the tree
is a directory, so that it can read the upper layer back once the programs
are gone. Their PID namespace is made by a process in between, because a
process that has made one for its children can start no thread, and the
first process reads on every core. The inside is **this binary under another name**,
because only our own code may run between `unshare` and the programs. Each
part starts the next from `/proc/self/exe`, the file the kernel started the
build from, never from its path: an upgrade of atomos replaces that file
while a build may run, and the path then names another version, or, as
the process's own link reads it, `<path> (deleted)`, which nothing can
start (proc(5)). Every part of a run is the program that began it. Each
part carries the program's own name as the first word of its command line,
and calls itself `atomos-sandbox`, the name a list of processes, the
journal and the audit log show, rather than the link's `exe`. The commands
reach each part of it on its standard input, never on its command line, which
every account of the machine reads in `/proc` and a command may carry a
secret in: the parts' command lines hold the sentinel, the directory and the
marks (`;;`) they are told apart by, and nothing else -- so an argument that
*is* `;;` is carried as any other word.

Reading the tree back, each file's owner is its owner on disk as the
namespace sees it: the id the image means, whichever subordinate id the
build machine keeps it under. An id the namespace does not map cannot be
given to a file inside it -- `chown` past 65535 is `EINVAL`, and the step
with it -- so every owner read back is one the range holds.

### What a maintainer script never needs

A namespace's root reaches kernel code an unprivileged program cannot. Just
before the programs start, their process withholds from them what a
maintainer script never uses, each kept by the kernel and none of it
undoable from inside:
- **Another user namespace:** the namespace's own
  `user.max_user_namespaces` is set to 0, so `unshare -U` and `clone` with
  `CLONE_NEWUSER` are `ENOSPC`; a namespace's limit is checked at every
  level above too, and the programs, owning none of them, cannot raise it.
- **The capabilities that reach the kernel's own code** leave the bounding
  set: `CAP_SYS_ADMIN` -- mounting, `pivot_root`, every other namespace,
  swap, quotas -- `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_MODULE`,
  `CAP_SYS_RAWIO`, `CAP_SYS_TIME`, `CAP_SYS_BOOT`, `CAP_BPF`,
  `CAP_PERFMON`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE` and
  `CAP_SYS_RESOURCE`, the set the AppArmor profile below denies, and
  `CAP_SYS_PTRACE`, so that no program opens the memory, the descriptors or
  the root of the process that starts them through `/proc`: it is not
  dumpable. `ptrace` itself is no call a program has (the deny filter),
  so no program traces another, its own children neither. What owners
  and accounts need stays: `chown`, the set-ID calls, `CAP_DAC_OVERRIDE`,
  `CAP_FOWNER`, `CAP_SETFCAP`.
- **`no_new_privs`:** neither comes back through a set-user-ID file or a
  file's capabilities.

The sandbox makes its own mounts before. On Ubuntu, the programs run under an
AppArmor profile of their own besides ([the security analysis](sandbox-security.md),
R5 and R6).

### Access control lists

The kernel keeps a POSIX ACL a program sets, as on any filesystem. The
image's filesystem, squashfs, keeps none, so none is carried: reading the
tree back says, for each file one is on, which kind and where -- `systemd`'s
tmpfiles sets one on the journal's directory, which the boot that applies
it sets again -- and the kept tree, brought up to date from the image, has
none, so the next run's programs see the image (Q-305).

### What holds it to the truth

The owners are checked against what Debian says, not against what an
earlier build happened to make. The networked apt test installs packages that
each set an owner a different way and checks the result: `ssl-cert`'s key
is `root:ssl-cert 0640` (a group a script made), every directory of
`man-db`'s cache is `man:man` (written by a process that became `man`),
`dbus` installs without its launch helper, which its script's
`dpkg-statoverride` names, and `fping` is `0755` without the capability its
script set with `setcap` ([no privilege raised](#no-privilege-raised)). The
sandbox's own tests make
an account the way a `postinst` does, give it a directory and write there as
it, and find each owner in the image and, under the range, on the build
machine.

### Ubuntu

Ubuntu, from 24.04 on, takes every capability away inside a user namespace an
unconfined program makes. atomos ships the AppArmor profile that allows it the
namespace and nothing else, and refuses to start a build without it, saying so
([the manual's requirements](../../manual/src/overview/requirements.md#ubuntus-restriction-of-user-namespaces)).

## A recipe's sandbox: one id, a read-only root, one output

The build facility builds a recipe -- a project's own build system over its
official release, OpenZFS's module and the XDP program today -- in a
sandbox of another shape (roadmap M24.6; decision 0055 as
amended 2026-12-23). A recipe builds; it gives nothing away. What it runs
is a grant like any other program the build sandbox runs: the facility's
`build` door makes the build facility's grant of the recipe's commands and
variables (CONTRIBUTING §15.11), and the recipe itself
(`atomos_modulekit::facility::Recipe`) holds only what they run over -- its
root, its sources, its declared owners and modes -- so the build's log names
the holder of every command a recipe ran. So:

```text
  the build                            the recipe's sandbox
  ---------                            --------------------
  refuse a kernel below 6.6, and a
  room more than the machine has
  free
  write the root (the toolchain),
  its modes, the sources beside it:
  all its own
  start the sandbox  ───────────▶      unshare(user, mount, uts, pid, ipc, net)
  wait                    ◀───────     "I am in a namespace of my own"
  write its maps: setgroups deny,
  "0 <own uid> 1", "0 <own gid> 1"
  "go on" ───────────────────────▶     bind the root read-only, nosuid, nodev;
                                       /source, /build, /destination, /tmp:
                                       one tmpfs held to the step's room; the
                                       sources copied in, /tmp/home made;
                                       its own /sys and /dev; the programs'
                                       process, /proc, the machine's files
                                       bound, pivot_root, its names; the
                                       filter and its listener; describe
                                       what a program sees; run them
                                       read destination/ back, every path
                                       root's
  take in what came back  ◀───────     write it where the build reads it
  hold it to the recipe's declared
  owners and modes; take recipe/ away
```

- **One id.** The namespace maps the person building, as root, and no other
  id; the build writes the map itself, which the kernel lets any process do
  for a namespace it owns (`user_namespaces(7)`). No set-user-ID program is
  asked, so a recipe builds where `no_new_privs` is set, on a machine
  without `/etc/subuid` or `uidmap`, in a rootless container and in a unit
  with `NoNewPrivileges=yes`. A program's `chown` to another id is refused
  by the kernel with `EINVAL`: it cannot give anything away.
- **Owners and modes as data.** What the programs make is root's. A path that
  is to be otherwise -- another owner, a set-ID bit -- is declared by the
  recipe (`atomos_modulekit::facility::Declared`), the way Buildroot's
  `_PERMISSIONS` tables and Nix's normalised outputs say it; a set-ID bit
  nobody declared, or a file capability, refuses the build, and so does a
  declaration of a path the programs did not make.
- **A read-only root and one output directory.** The root is a bind of the
  tree the build wrote, read-only: nothing a program does changes it, so
  there is no overlay to read back and no lower layer to fingerprint. What
  comes back is `/destination` alone -- `make install
  DESTDIR=/destination` -- read by the namespace's first process once every
  program has ended; `/source`, `/build` and `/tmp` are taken away with the
  rest.
- **Taken away by the warden.** Every file the build laid out or the
  programs made is the person building's on disk, and the sandbox's warden
  takes it away after each build, and when the build is killed, as it takes
  the package path's tree (below): from a namespace where the builder is
  root, so a directory a program closed to its owner is no obstacle. Where
  the subordinate ids cannot be mapped, that warden maps the builder's own
  id alone.

### A recipe of the line: its plan carried out

A recipe of the base line is no module's fixed commands: its plan
(`atomos_recipe::plan::Plan`) names every variable and every step. The
sandbox carries a plan out through a second door on the same shape,
`Sandbox::realise` (roadmap M24.4) -- one id, the root read-only, the same
warden -- and lays what the plan builds from where the plan names it:

```text
  /                 the build environment, read-only; for a part of the
                    line, laid over it its link inputs and theirs, each at
                    the paths it was built for, with their programs and
                    ELF files noexec
  /releases         the recipe's release and those beside it:
                    read-only and noexec, each by its file's name; a
                    kernel's configuration and module certificate by
                    their SHA-256
  /crates           the crates a cargo build compiles, unpacked as
                    cargo's directory source reads them: read-only
  /inputs/<recipe>  each run input's artefact, read-only, executable
  /opt/llvm         the official LLVM, read-only
  /sysroot          for an image's recipe, the toolchain's root it is
                    compiled and linked against: read-only, noexec, and
                    laid over it the recipe's link inputs and theirs
  /tools /sysroot   a toolchain pass's places, as the pass before left them:
                    writable, read back
  /source /build /tmp                   writable, empty
  /destination /debug /effective        writable, empty, read back
```

A tree may also be laid *over* another rather than at a place of its own
(`Access::Over`): written out beside the build environment at `/`, or
beside the tree laid at its place (the last, which is mounted over any
other there), into the same directory -- so a proof's system, the
toolchain's root with the recipes it proves laid over it as an image lays
them under one `/usr`, and a recipe's root, the toolchain's root or a
part's build environment with its link inputs and theirs laid over it
([the recipes](recipes.md#its-inputs)), are put together on disk and never as a
copy of the root ([the recipes](recipes.md#the-proofs-of-the-libraries)).
A path two of them hold is refused, naming it, but where both hold a
directory, which keeps the mode of the tree beneath, or the same entry,
which is one; a tree laid over nothing is refused. A tree laid over
another with nothing of it run (`Access::OverLinked`, a `link` input's)
has each of its files a program or the loader could take -- one with an
execute bit, an ELF file -- mounted on itself `noexec` once the root is
mounted, unless a tree laid there that runs, or the tree beneath, holds
it too: its programs do not run and its libraries do not load
(`mmap(2)`, `EPERM` for `PROT_EXEC` of a file on a `noexec` mount), as a
place laid `noexec` whole.

Each read-only tree is written to disk once and stands, by its tree's
mark, for every plan of the sandbox that lays it as it is; one changed is
written anew and its old directory taken away. The root is the lower layer
of an overlay whose upper layer is the plan's own, in memory. A tree is let
go (`Sandbox::let_go`) once no plan still to come lays it: the line's run
lets each node's tree go as the last node that reads it ends, and a proof's
programs once its run has ended, so what stands is what is still to be
read, never the sum of every tree a line made.

A plan's steps see the machine files a recipe's build sees (below): the
kernel's settings, procfs's files, the account's, laid as the recipe's
sandbox lays them, and the description the key holds is the one these
steps read (`Sandbox::describe_plans`). The filter's listener and the
environment over the plan's own variables are the recipe sandbox's alone
until 04-imagerepeat. `/sysroot` is noexec: a check a build runs of what
it compiled (meson's, CMake's and autoconf's run-checks) is 01-buildpath3's,
run through `/sysroot`'s own loader (roadmap M24.4).

The steps are taken inside, by the namespace's programs' process once the
root is its own, with the code of `atomos-recipe-runner`: a program --
`Run`, `Capture` -- started by its path, no shell, with the plan's variables
and the facility's (`PATH`, `HOME`, `LC_ALL=C.UTF-8`, `TZ=UTC`), with the
run's job server in `MAKEFLAGS` over them all from the sandbox (below), and
no other; every other step in Rust -- the release unpacked
with its one top directory stripped and every member's time kept -- and
held to unpacking to no more than 4 GiB (`LARGEST_UNPACKED`, the bound its
signature is checked within: a pinned digest proves whose release it is,
not that it is small), refused by name past it -- a file
made, written, installed or linked, a configuring script held to taking
every option, the build's record of its switches held and kept, the debug
information split off, a kernel's configuration and module certificate
held to the SHA-256 each is handed by and written where its plan says.
That crate is the one thing a recipe's key names
of how it was built (its `protocol` part): it holds no recipe, so a recipe
changed rebuilds no other. The first step that fails ends the build, named
by its place in the plan.

The range of ids below is the package path's alone, and leaves with dpkg at
the exit's stage B5 (M24.29).

### The machine a recipe's build sees

A recipe's build sees one machine, the same on every build machine, made by
construction (roadmap M24.72; [decision 0056](../decisions/0056-the-build-sandbox-a-central-facility.md)
as amended 2026-12-24: one build environment for atomos itself, the same on
every host, with only the host's kernel used and no virtualisation). What a
program could read of the machine it runs on, and what it reads instead
(`atomos_engine::sandbox::hermetic`):

| What | What a program sees | How |
| --- | --- | --- |
| The kernel's names | Linux, release `6.6.0`, version `#1 SMP PREEMPT_DYNAMIC Mon Oct 30 00:00:00 UTC 2023`, `x86_64`, host name `localhost`, domain `(none)` | `uname(2)` waits in the filter's listener, which writes the names into the caller's buffer and answers `0`; the host and domain names are the UTS namespace's own |
| The kernel's calls | Linux 6.6's table and no later call -- not 454 to 462 (`futex_wake`, `futex_wait`, `futex_requeue`, `statmount`, `listmount`, the three `lsm_` calls, `mseal`) | the program actions' filter answers every number past the floor's table `ENOSYS` ([decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md) as amended 2026-12-26); the floor is Q-308's, the oldest kernel a build machine runs, and one constant (`atomos_syscall::seccomp::FLOOR`) gives the filter its calls and the build its release. A build machine whose kernel is older is refused by name before anything is laid. `uretprobe` (335) the filter never sees (below) |
| The processors | one, of x86-64's third level | `sched_getaffinity(2)` answered by the listener; `/proc/cpuinfo` and `/proc/stat` files of the sandbox's own. Parallelism is the job server's, never a count of processors (below) |
| The job server | the run's one GNU make jobserver, a named pipe at `/run/jobserver`, and `MAKEFLAGS=--jobserver-auth=fifo:/run/jobserver` over whatever the build gives, with no count | the pipe bound into the root by the programs' process before the root is changed; every recipe's build holds one token of it from its start to its end, and make, ninja from 1.13, cargo and rustc take every further job from it (roadmap M15.122, below) |
| The memory | 32 GiB, half of it free, no swap | `sysinfo(2)` answered by the listener; `/proc/meminfo` a file of the sandbox's own |
| procfs's other files | `version`, `cmdline`, `loadavg`, `uptime`, and the kernel's settings a build reads under `sys/` (the release, the boot's ID, `pid_max`, the limits of files and maps, inotify's; where the kernel lays memory out and how many bits of it are random, and what it refuses of links, named pipes and files in a directory others may write -- acts-r9, 2026-12-30 07:42) | files of the sandbox's own, bound read-only over the kernel's where the build machine has them |
| The account | id 0, `root`, of a passwd(5) and group(5) of that one account, its home `/tmp/home`, empty | the account's files bound over the root's; the home made empty in the build's own `/tmp` before the first program |
| The environment | the build's own variables with `TZ=UTC`, `LANG` and `LC_ALL` `C.UTF-8`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR` and the hash seeds `PYTHONHASHSEED`, `PERL_HASH_SEED`, `PERL_PERTURB_KEYS` 0 over them, and `PATH` `/tools/bin:/opt/llvm/bin:/usr/bin` where the build names none -- the executor's rule and its search path; in the order of their names' bytes; the mask 022 | the programs' process starts each program with them; a `PATH` a recipe names is data its key holds |
| The places | `/source` (the sources, mode 0644 and time 0), `/build`, `/destination` and `/tmp` -- the plan executor's names (`atomos_recipe::plan`), one layout whichever way a recipe builds -- directories of one file system in memory, bound at each; `/dev/shm` the sandbox's own | the file system is held to the room of the step the recipe is built for, as a run's upper layer is (Q-308, above): its bytes and its files, besides what the recipe's sources take -- each its bytes in whole pages, and a file -- and a mebibyte and 32 files for the sandbox's own places, never the build machine's disk; a room more than the build machine has free as the build starts is refused before anything is laid, and a build that writes past its room fails, saying it filled it |
| The limits | open files 1024, raisable to 524288, the pair systemd gives every service; a stack of 8 MiB, raisable without bound, the kernel's pair; beside the program actions' others | a build machine whose hard limit of either is lower lowers the pair to its own, soft and hard, which the description says: a machine is never refused for its settings (acts-r9, 2026-12-30 07:42) |

**The job server.** A run's recipes take their jobs from one pool
(`atomos_engine::jobs`; roadmap M15.122; basebuildplan §2.1 as amended
2026-12-24): where the run is handed a GNU make jobserver by a named pipe
(make 4.4's `fifo:` form, in `CARGO_MAKEFLAGS`, `MAKEFLAGS` or `MFLAGS`),
the engine is its client, as cargo is, so that no second admission
stands beside the one that handed it (cioneworld §4.3 item 5); where it
is handed none, it makes its own in a directory of its own in the
engine's work directory, beside its sandboxes' directories -- held by its
lock as theirs are, and made under the lock beside them all, so that no
sandbox clears it while it lives, and bound into none of them but by its
pipe; a killed run's is cleared with what a killed build left --, of a
token for each core the machine gives the run as the CI's
driver counts them (`atomos_syscall_process::machine`), and removes it
once no recipe holds it. A jobserver handed by a pipe's two descriptors has no path a build
could be shown, and is refused by name. The CI's driver serves such a
pipe today, and its runner hands it to no test program, so a build a
test starts makes its own pool (roadmap M15.122, what is left).
Every client runs one job without a token: the engine's own is the first
recipe's, and it takes a token for each further recipe it starts, holding
it until the build ends, so that `n` tokens run `n` jobs at most, the
builds' first jobs among them. A recipe's build is told the pool by one
path and one `MAKEFLAGS`, the same on every machine, so that a machine of
64 processors and one of 4 give it the same command lines and differ only
in how many tokens come; the one processor it is shown keeps whatever
counts processors from running more than its token. Every meson recipe
runs the line's ninja 1.13.2, a `run` input of each, which its plan names
to meson by `NINJA` (`atomos_recipe::plan::NINJA`; the coordinator,
2026-12-30 16:50): from 1.13 ninja takes its jobs from the pool, where the
build environment's 1.12.1 takes none and runs two jobs at the one
processor. The sandbox's test of a meson build on that ninja lays the
line's own and comes with the line's first production run (roadmap
M24.105); until then measurement 0556 is its evidence. A tool that asks no job server and counts for itself -- go,
pahole, Chromium's GN and its bundled ninja 1.12.1 -- runs one job; it is
to be given a fixed number of its plan, keyed with it (a recipe's
`parallelism: <n>`, the coordinator's ruling of 2026-12-30 16:50; roadmap
M15.122, a block of its own once Linux's BTF bytes at `-jN` are
compared), never a count of the build machine's.

**The description.** What a build sees is read back by the sandbox itself,
from inside, where the programs run, as a program would read it -- the
kernel's answers, the machine's files, the environment over the build's and
the default under it, the mounts (each by its place, type and options), the
limits, the process's status (a field this kernel lacks said `absent`),
the security modules' context of it and the one set for the program it
starts next, the build's (`/proc/self/attr/current` and `attr/exec`,
`AppArmor`'s `attr/apparmor/current` and `attr/apparmor/exec`), the
kernel's settings it cannot fix (`kernel/randomize_va_space`,
`vm/mmap_rnd_bits`, `vm/mmap_rnd_compat_bits`, `fs/protected_fifos`,
`fs/protected_hardlinks`, `fs/protected_regular`, `fs/protected_symlinks`),
the filter's instructions, the ids, the places' `statfs` and the devices --
into one canonical record, whose SHA-256 is its digest
(`Sandbox::describe`, `Sandbox::described`). A part that could not be read
is said as its error, never left empty. It is never written by hand: a
change of the sandbox that changes the view changes the digest, and one
that does not, does not. Every build of a sandbox is held to its first
description; a build that saw otherwise is refused, naming the first line
that differs. A step's room is not in it -- the places' sizes and counts of
files are left out of their `statfs` -- for it is the step's data, as its
commands are. The digest is to be the environment's part of every key a
recipe's result is kept under, which the plan executor adds: no key holds
it yet, and the description is asked only by the tests (roadmap M24.72,
its waits).

**What is not hidden** -- named, never pretended (the owner ruled out a
virtual machine):

- the processor's own answer to `CPUID`, so every recipe names its target
  and native processor options stay refused;
- the vDSO's clock, `getcpu` and `getrandom`, which no filter sees: a
  thread's `getcpu`, and the processor `rseq` writes into its `cpu_id`,
  are the build machine's -- processor 37 where the build sees one
  processor --, and so are `Cpus_allowed` and `Cpus_allowed_list` of
  `/proc/self/status`. A program that indexes an array it sized by the
  processors it was told of, by the processor it runs on, reads past it;
- `uretprobe` (335, Linux 6.11): a kernel that has it runs it before any
  filter sees it, and called outside a uprobe it ends its caller by
  `SIGILL` (measured on 6.12.122), where a kernel of 6.6 answers `ENOSYS`.
  No program of a build calls it; a probe that did would see the build
  machine's kernel;
- a newer flag of a floor call, those in a structure (`clone3`'s,
  `openat2`'s) and `statx`'s mask;
- procfs's files beyond those bound, `mountinfo`'s sources and file
  systems' options (a tmpfs's `uid=` is the builder's own ID outside) and
  the outer side of the id maps, which the description leaves out;
- the root's file system -- a read-only bind of the build machine's
  directory, whose `statfs(2)`, and whose directories' order, are that
  disk's;
- the limits the sandbox does not set (pending signals, locked memory,
  message queues, priorities), and a filter laid on atomos from outside (a
  unit's `SystemCallFilter=`), which `Seccomp_filters` counts;
- the times of `/source` and of the sources' inode changes, which are the
  build's;
- a lowered limit: a build machine whose hard limit of open files or of
  the stack, of processes, data or a file's size is below the sandbox's
  shows the build its own, and the description says it, so the key moves
  (acts-r9, 2026-12-30 07:42: never refused);
- what the kernel does beneath the settings the sandbox shows as its own
  (`randomize_va_space`, `mmap_rnd_bits`, `mmap_rnd_compat_bits`, the
  four `protected_*`): a program's addresses are laid out, and a link,
  a named pipe or a file in a directory others may write is refused, as
  the build machine's kernel is set; a build machine whose kernel lacks
  one of those files shows the build none, and the description says it.
  A build whose bytes follow its addresses is not repeatable on any one
  machine either;
- a kernel's behaviour beneath what a file says of it. Q-308's floor makes
  a kernel of 6.6 to 6.12 look alike in its calls; whether each of the
  four distributions' kernels shows the one description is proven by the
  same recipe described on each (roadmap M24.72's waits).

**In a container.** A sandbox inside another -- a CI runner's container,
`podman`, a `toolbox` -- mounts a `proc` of its own for its PID namespace,
which the kernel allows only where a `proc` it could have mounted is
already fully visible in the mount namespace (`mnt_already_visible`,
`fs/namespace.c`): a runtime that masks files of `/proc` with mounts over
them (`/proc/kcore`, `/proc/sys`, as Docker's and `podman`'s defaults do)
has none, and the mount is refused, `EPERM`. The sandbox then fails before
any program runs, saying the `proc` could not be mounted -- never a build
that sees the outer container's `/proc`. A container run with an unmasked
`/proc` (`podman`'s `--security-opt unmask=ALL`, Docker's
`systempaths=unconfined`), or a user namespace of the build's own on the
host, builds.

**The listener.** The listener writes as `/proc/<pid>/mem` does, past a
read-only mapping's protection, where the kernel's `uname` would answer
`EFAULT`; a buffer not mapped at all is let run, and the kernel answers
`EFAULT` as anywhere. `sched_getaffinity` is answered alike for any
process asked of. A filter that already has a listener -- a container
runtime's that intercepts calls -- leaves the sandbox none (`EBUSY`), and a
recipe's build there fails, saying so. Where the listener
cannot write a caller's memory -- Yama's `ptrace_scope` 3, a security
module that refuses the trace, or a program that made itself undumpable
under AppArmor's profile, which grants no `sys_ptrace` -- the call is let
run and the build fails, naming the call: the build machine's answer is
never taken silently. The thread that answers runs in the programs'
process under the programs' own filter, without the listener, and
`no_new_privs` (`atomos_confinement::notify::Answering`).

## What a program inside can reach

The tree, and nothing of the build machine's beyond what is listed here — the
sandbox is a boundary, not a directory (§15.5). A maintainer script runs as the
person building or one of their subordinate ids, from the kernel's point of
view, so anything it could reach would be theirs to lose.

- **No network but its own loopback.** The programs run in a network
  namespace of their own with nothing in it but its loopback, which the
  sandbox brings up before they start: a program that serves and asks
  itself -- a test suite, a build tool's own server -- reaches itself, and
  nothing else: not the mirror, not the build machine, not anything the
  build machine can reach. What they install from, the build fetches for
  them before they run (below), so nothing a maintainer script does can
  reach out — or be reached.
- **Confined as a program action** (roadmap M15.93): each process holds at
  most 16 GiB of data and makes no file above 16 GiB, a user of the sandbox
  has at most 8,192 processes, and none leaves a dump -- each process's
  and each user's bounds, not the sandbox's in total
  ([residual R19](sandbox-security.md)); a Landlock domain lets the
  programs read, run and write the tree and make no device in it, which
  the kernel refuses them already but for a whiteout; a seccomp filter
  answers the calls that reach past the sandbox -- io_uring, the kernel's
  keyrings, `bpf`, another process's memory -- as calls the kernel does not
  have, and a socket of a family the loopback does not need as one of a
  family or a protocol the kernel does not have.
  Their environment holds `TZ=UTC`, `LANG=C.UTF-8` and `LC_ALL=C.UTF-8`
  whatever a step gives, and what a program leaves running ends with it,
  before the next one starts, said as the finding
  [`command-left-a-process`](../warnings/command-left-a-process.md)
  ([the boundaries](sandbox-security.md)).
- **Processes of its own.** The programs run in a PID namespace of their own,
  under a `/proc` mounted for it: none of the machine's processes is in it to
  be read — the build's own included, and the sandbox's first process too,
  whose `/proc/<pid>/root` would be the machine's whole filesystem. When the
  programs' own process ends, the kernel ends everything a script left running
  and waits for it, so nothing writes to the upper layer while it is read
  back.
- **A root it cannot leave.** The tree becomes the root with `pivot_root`, and
  the machine's root is detached rather than merely out of sight. A `chroot`,
  which this used to be, is one a process that is root in its namespace climbs
  out of by making a second one below where it stands.
- **A `/dev` of its own:** a few devices bound from the machine's one by one —
  `null`, `zero`, `full`, `random`, `urandom`, `tty` — terminals and shared
  memory of its own, and the six consoles the image's machine will have, as
  names: Debian's `console-setup` writes a script for every `/dev/tty[1-6]` it
  finds, and finding the build machine's made an image depend on the machine
  it was built on.
- **An empty `/sys` of its own, read-only** — a tmpfs with nothing in it
  and room for nothing, mounted without set-user-ID programs, devices or
  programs. Nothing of the build machine's is there: not the cgroups the
  build runs in, which a script could otherwise freeze or kill, not debugfs
  or tracefs, not its devices -- its maker, model and firmware's version,
  its disks and processors, which a script could write into an image -- and
  not its network's interfaces. It once was the machine's `/sys`, bound in
  and made read-only a mount at a time; a mount below a directory the person
  building may not enter cannot be, and tracefs under a debugfs of mode
  0700 — wherever debugging tools are in use — stopped every build there
  (2026-12-17). A sysfs of the sandbox's own network namespace, as an OCI
  runtime mounts one, was the step between: the kernel mounts one in a user
  namespace only where the machine's own is in sight whole, which a
  container's masks of `/sys/firmware` refuse, and it still shows the
  machine's devices. An empty one depends on nothing of the machine's: the
  images of four representative configurations are the same bytes built
  with it, with a sysfs of the sandbox's own and with the machine's bound in
  ([measurement 0099](../measurements/0099-an-empty-sys-in-the-build-sandbox.md)),
  so no package's script reads `/sys` for anything that goes into an image.
- **No terminal.** The programs' process is a session of its own, so
  `/dev/tty` is nobody's: the terminal the build was started from is not one
  a script can write escape sequences to or read a person's keys from.
- **Nothing the sandbox does after them follows a link they left.** The first
  process does not stand in the tree, so a link there would be the build
  machine's path: every path into the kept tree is checked a directory at a
  time without following one — nothing runs while it is, so the answer holds —
  a directory the programs replaced a link with hides nothing below the link,
  and what is removed or put back in the tree is resolved inside it.
- **Every place something is mounted is checked a part at a time.** The tree is
  the image's, and a link in it — `var/cache/atomos` pointing at a directory
  of the build machine's, say — would put a mount wherever it pointed; a mount
  point that is not a directory all the way stops the build, naming it. The
  machine's name is read once the tree is the root, so an `/etc/hostname` that
  is a link leads somewhere in the image.

Tests run a shell inside and assert each of these: that the one network
interface it sees is the loopback, how many processes it sees
and that none of their roots leads out, what `/dev` holds, that `/sys` is
one read-only filesystem with nothing in it -- and, in namespaces of a test's
own, that the sandbox's own code mounts it where a mount below the machine's
`/sys` cannot be entered and `/sys/firmware` is masked, which the machine's
bound in and a sysfs of the sandbox's own both fail on --
that no terminal is reachable, that a link
where `/proc` goes is refused, and that a link to a directory outside the
tree — replaced by a directory, by a program or by a module between two runs,
or left where the package cache was bound — leaves a setuid file there as it
was.

## What is not the image

`/proc`, `/sys` and `/dev` are mounts, and a mount is no change to the tree it
is mounted on: nothing of them is in the upper layer, so the machine the build
ran on is not part of what was built. `/sys` and `/dev` are unmounted before
the overlay is taken down, `/proc` goes with the programs' own process. A test
asserts exactly that, because it is the kind of thing that would go unnoticed
for a long time.

**And `/etc/resolv.conf`** is the image's, as it is: the programs reach no
network, so they are given no resolver. It once was the build machine's, bound
over the image's for the run, because apt resolved the mirror from in here;
before even that, `debian:trixie-slim`'s own file named Cloudflare, so every
build resolved through a third party nobody had asked, and every image shipped
that third party as its resolver. No package ships one now, and a test
asserts that what comes back out of a real package install has none, or an
empty one.

## The mode goes on after the ownership

The builder writes the tree without modes -- a directory the image keeps
read-only would refuse what goes into it -- and the sandbox gives **every**
file away, because a tree written by an unprivileged builder has to become
root's somewhere. The manifest therefore carries the mode as well as the
owner, and the inside applies it after the `chown`, and then the extended
attributes of the `user.` namespace, the only ones an image carries.

## No privilege raised

No file of an image raises the privilege of whoever runs it ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)): what the
programs leave is read back without a file's set-user-ID and set-group-ID
bits and without its capabilities (`security.capability`), and the kept
tree is brought up to date from the image before the next run -- the upper
layer is a tmpfs gone with the run (Q-308) -- for the next run's programs to
see the image. dpkg unpacks
`mount` `4755` as its package says and pam's `unix_chkpwd` `2755`; a
maintainer script runs `setcap` or `chmod u+s`; whatever they set, the image
is given the file without it, and the build says so, path by path. A
directory keeps its set-group-ID bit, which hands its group to what is made
in it and raises nothing. Layer zero, laid as data before dpkg first runs,
is laid by the same rule. The programs nothing calls are not
unpacked at all ([what dpkg leaves out](../modules/apt.md#what-dpkg-leaves-out)),
and the finished image's audit refuses a file that carries either, whoever
put it there ([what the finished image may not
carry](modules.md#what-the-finished-image-may-not-carry)).

Three tests say so: one in the sandbox itself, where a program makes a copy
of a binary set-ID and the image is given it without, one of the read-back
and of the kept tree brought up to date from it, and one over a real package install, where no file of the root
or of what was installed raises a privilege and the programs that have a
caller -- `mount`, `umount`, `unix_chkpwd` -- are there.

## What an action left, lifted

What a program action changed -- a project's command (roadmap M3.147),
whose layer the upper layer above is -- is not taken into the tree as
bytes. It is **lifted** (`atomos_engine::lifting`, roadmap M15.95,
[decision 0326](../decisions/0326-a-project-s-build-time-commands.md)
points 13, 14 and 18) into what the rest of atomos reasons about, in one
pass over the layer and by one table. Every name of a file is read with
the file's bytes -- the reader gives them to the first name alone, and a
key under a second name of a dropped log is a key all the same:

| Found in the layer | Lifted as | Then |
| --- | --- | --- |
| a copy-up that changed nothing -- the same content, mode, owner and attributes as below | nothing | the overlay copies up every directory above a path written |
| logs, caches (the image's own among them), a machine's identity, Python's bytecode in a `__pycache__` stamped with a time, what `/run`, `/tmp`, `/dev`, `/proc` and `/sys` hold | nothing | dropped by its class and counted in the summary; bytecode based on its source's hash, and bytecode beside the sources, is kept; a granted secret's bytes in one still fail the action (decision 0326 point 9) |
| a private key, a keystore, an SSH host key, a granted secret's bytes (raw, base64, hexadecimal) | -- | refused: [generated-secret](../warnings/generated-secret.md); a granted secret's bytes are looked for first, so a dropped log or a path naming the build machine that holds them fails as the secret |
| a path naming the build machine's kernel release, but for the image's own kernel | -- | refused: [build-host-leaked](../warnings/build-host-leaked.md) |
| cron's tables and periodic directories, init scripts and their run-level links, `/etc/rc.local` | -- | held, not kept: [cron-or-init-script](../warnings/cron-or-init-script.md) |
| an activation point or a trust anchor of the closed list | `File` or `Link`, as anything else below | held until acknowledged for its path and bytes -- a link's for its target and the bytes of the file it leads to, the layer's or the tree's, and refused where it leads to no file, or through a link --: [activation-point-laid](../warnings/activation-point-laid.md), and laid only as anything else is -- within the claim, by an owner the accounts know; a kernel parameter naming a program the kernel runs as root (`core_pattern`, `modprobe`, `poweroff_cmd`, `hotplug`, by a glob over them too) and the service manager's own configuration, which have typed forms, refused, the refusal saying how a project declares what it meant |
| dpkg's database, apt's sources and keyrings | -- | refused: an action never installs a package |
| a link that starts, names or masks a unit | -- | taken back (Q-398): [enablement-taken-back](../warnings/enablement-taken-back.md) |
| `/etc/passwd` and `/etc/group` changed | each account and group made or changed, a contribution to the accounts' aggregate, its identifier the owner's to give | each taken away a claim on it; the shadow files and the tools' backups are the accounts' owner's to write |
| a unit, a unit's, a daemon's or a udev link's drop-in -- in `/etc`, `/usr/local/lib` or `/usr/lib` | `Unit`, `DropIn` | rendered again by the unit writer; a program run, a directory of `ExecSearchPath=` or a library of `Environment=` in a place a booted machine writes refused, however spelt or quoted |
| `sysctl.d`, `modules-load.d`, `modprobe.d`'s `options` and `blacklist`, `tmpfiles.d`'s `d` lines -- each in `/etc`, `/usr/local/lib` or `/usr/lib` | `Sysctl`, `KernelModule`, `Tmpfiles` | rendered again by their writers; a directory made at boot every account may write held: [world-writable-laid](../warnings/world-writable-laid.md); a file there not in its kind's form, or a link where such a file or its directory lives, refused |
| anything else, within what the action claims (or anywhere, granted the tree) | `File` (its bytes by digest), `Directory`, `Link`, owned by name -- a link too | kept as laid; a path every account may write held: [world-writable-laid](../warnings/world-writable-laid.md); outside the claim, an owner no account is, a link at or above a place of the closed list or back out of a name by `..`, or a link, a search path, the loader's search path or a user's unit reaching into `/var`, `/home`, `/srv`, `/tmp`, `/run` or a pool -- by a specifier of systemd's too --, refused: [landed-out-of-place](../warnings/landed-out-of-place.md), [owner-not-allocated](../warnings/owner-not-allocated.md) |
| a whiteout of a path the tree held | a claim on the path | nothing is deleted at random (Q-519); outside what the action claims, refused like bytes laid there, naming the path and the command: [landed-out-of-place](../warnings/landed-out-of-place.md); of what the package step owns, refused; of what the image never keeps, nothing |

Every resource lifted carries the action's provenance and is an observed
one (`atomos_composition::Observed`): it takes part in claims, one writer,
the expectations and the bill of materials as a declaration does, and is
never realised again. Every refusal is said at once, with what was found
beside it, and what was lifted is
said in one line -- `made 1 account, 2 units and 41 files under
/opt/example; took back 1 enablement; dropped 3 logs` -- the action's entry
in the build record and the risk analysis.

The closed list is `atomos_engine::lifting::places::Point`, kept there
alone: systemd's generators, a drop-in for every unit of a type
(`service.d/`), systemd-tmpfiles' configuration beyond a directory made, a
udev rule that runs a program or starts a unit (`RUN`, `PROGRAM`,
`IMPORT{program}`, each of which runs one, udev(7), the units
`SYSTEMD_WANTS` names, systemd.device(5), and `IMPORT{file}`, whose file
may name them), modprobe's `install` and `remove` (both run a
command, modprobe.d(5)), a bus's activation files, the kernel parameters
that name a program the kernel runs as root (`core_pattern`, `modprobe`,
`poweroff_cmd`, `hotplug`), the service manager's own configuration
(`system.conf`, `user.conf` and their drop-ins, whose
`DefaultEnvironment=` reaches every service), the binary formats of
binfmt.d(5), the loader's preload list and search path, PAM, the name service switch with
its modules, sudo's configuration, polkit's actions and rules, the stores
of trusted certificate authorities, and dpkg's and apt's configuration
(decision 0326 point 13, amended 2026-12-29). Lifting reads a command's
layer; a recipe's outputs pass the same classifier with M24.3.
Set-user-ID and set-group-ID bits and file capabilities never reach the
layer lifting reads: the reader takes them off, path by path
([no privilege raised](#no-privilege-raised)).

## It takes its tree away again, killed or not

The tree is kept from one run to the next, and when the build ends the sandbox
**removes it** — from inside a namespace, where it is `root` and can.
Everything in it belongs to ids that exist only in such a namespace, so a
build that left it behind would leave something only another sandbox could
remove, as well as a root filesystem per build on somebody's disk.

A build that is killed runs none of its own clean-up: a gate stopped by
`timeout(1)`, Ctrl-C at a terminal, a service manager's stop, `SIGKILL`. So the
removal is not the build's to do. Before its first run writes anything, the
sandbox starts a **warden** -- the same binary again, in a user namespace of
its own given the sandbox's ids, and nothing else -- which waits on the end of
a pipe only the build holds:

```text
  the build                          the warden
  ---------                          ----------
  start it  ─────────────────────▶   notes SIGINT, SIGTERM, SIGHUP
                                     unshare(user)
  wait                    ◀───────   "u": a namespace of its own
  newuidmap, newgidmap
  "g"  ──────────────────────────▶   waits for its standard input to end
  ... the build runs ...
  dropped, or killed: the pipe ends ▶ takes the sandbox's directory away
                                     and ends
```

The pipe ends when the sandbox is dropped, and when the kernel closes the
build's descriptors as it ends, however it ends -- the one event no way of
dying skips. The warden is a process group of its own, so what ends the
build's group -- a terminal's Ctrl-C, `timeout(1)`, a test harness's deadline
-- does not reach it, and it notes the interrupt, the hang-up and the
termination rather than ending on them where they reach it all the same; it
ends by itself once its one job is done. The build's runs end with it: the
sandbox's outermost part and the first process of its PID namespace are each
sent `SIGKILL` as their parent ends (`PR_SET_PDEATHSIG`), and that first
process takes everything in its namespace with it -- the programs' process
and the programs. The kernel closes the build's pipe a moment before it sends
those signals, so a program may still make a name while the warden removes;
a directory found not empty is removed again, a few passes at most, each
after the last ended.

A signal asked for as a parent ends is asked for by the child, once it runs:
a part killed between starting the first process and that process asking
would leave it running on, a build's programs to their end for no build. The
pipe its commands come on closes that moment. Each part of a run writes the
next one's commands as their length and then them, and holds the pipe open for
as long as the next part runs; the kernel closes it as the writer ends,
however it ends. So a part that has read its commands and asked for its
signal looks at the pipe once more: hung up, the part above is gone -- before
it could be signalled -- and it ends before it runs anything. One moment
stays open: a program still writing after the last pass leaves what it
wrote, a directory whose lock nobody holds, which the next build clears
(below).

The removal never follows a link, and it is on every core. Each directory is
opened beneath the tree's own descriptor with no link and no mount anywhere
on the way (`openat2`, `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_XDEV`) and emptied through that descriptor, so a link a program
put where a directory was is a name removed, never a way out of the tree,
and a file system mounted in it is refused, never emptied; a tree deeper
than a path the kernel takes at once is walked a name at a time. A level at
a time, each level's directories on every core, and the directories
themselves after, deepest first. On a tree of
a finished image's size it takes what the removal path by path on every core
took, and a fifth to a quarter of the time one path after another takes:
about 0.15 s against 0.7 s on a build machine's XFS
([measurement 0206](../measurements/0206-the-tree-taken-away-through-descriptors.md)).

The same warden, let go as soon as it has its ids, is **the one way** a tree
only a namespace can remove is removed: the tree written anew after a run that
failed, a killed build's directory the next build finds (below), and a test's
directory an earlier run left -- what a run killed together with its warden
leaves, a gate stopped by `SIGKILL` to its whole group or a build machine taken
away -- which the test harness asks `atomos` to take away
(`atomos __sandbox <path> take-away`).

Where the subordinate ids cannot be mapped -- under `no_new_privs`, where a
recipe still builds (above) -- the warden is given the builder's own id
alone, as a recipe's sandbox is, with no `newuidmap`. That takes a recipe's
tree away, killed or not, since every file in it is the builder's. A tree of
the package path's subordinate ids is beyond it: a killed package build's
directory the next build finds there is left where it is, the build goes on,
and says so as the warning
[`sandbox-leftover`](../warnings/sandbox-leftover.md), with the directory and
how to take it away (roadmap M24.6).

## One directory per build

Every build works in a directory of its own under `<cache>/sandbox`, which
only the person building can enter — its tree, its manifest, its result and
its status — so that builds of **different
configurations can run on one machine at once** ([Q-077](../QUESTIONS.md)). When
they shared one directory, the second to start cleared it and took the first's
tree away.

A build holds a lock on a file in its directory for as long as it lives. That is
the whole rule for what a crashed build leaves behind: **a directory whose lock
nobody holds belongs to a build that no longer exists**, and the next build to
start clears it, through a warden when the tree holds files only a namespace
can remove -- a directory the killed build's own warden may be taking away at
the same moment, which both count as taken away as they go. One whose lock
cannot even be opened is left alone: not knowing is no reason to delete
somebody's tree. Only a kill that takes the warden with the build leaves one,
because a build's directory goes with it when it ends, by its own hand or its
warden's. Making a directory and locking it happen under one more
lock, beside them all, so no build ever sees another's directory in between and
mistakes it for left behind.

Nothing else is per build. The downloads — Debian's packages, in the pool —
are what builds are meant to share.

## Debian's packages are kept between builds

A directory beside the step cache — `<cache>/packages` — holds the archive's
indexes as tables and, in its pool, the packages by their hash, and every
build on the machine shares it (§13, [the packages](packages.md)). **No
program sees it.** Before a run, the build hands what the step installs to a
directory of its own beside its tree — each file a copy of its own, cloned
where the filesystem can and never a second name of the pool's — and binds
that at `/var/cache/atomos/packages` for as long as the programs run; it is
taken away before the upper layer is read back, so nothing of it is in any
image.

It cannot be stale. **The indexes are the build's** (§15.5): the build
fetches and verifies the release files itself — against Debian's archive
keyring, which atomos carries, held to their dates — and each index they
name in the xz form they name, checked against its hash, and reads them into
the table the extractor resolves from: each step installs from exactly the
state of the archive the build established, which is the state its cache
key is built on (Q-082, Q-117). Every `.deb` is checked against the hash the
signed index names, cached or not, and a file of the pool is kept while a
record uses it ([the cache](cache.md#it-does-not-grow-without-bound)).

Details that were decided rather than found:

- **No build waits for another.** Nothing two builds share is in any tree,
  so no lock is held while the programs run: two builds' package steps run
  at once ([Q-077](../QUESTIONS.md)). A test runs two at once and finds
  neither waited (`each_its_own`, `crates/atomos-engine/tests/sandbox.rs`).
- **A failed unmount stops the sandbox.** The overlay is taken down with
  everything still mounted in it, and what is read back then would be read
  through a bind of the build machine's. So no unmount is best effort: one that
  fails stops the step before anything is read back, and leaves the tree as it
  is.
- **A program that fails changes nothing.** What it changed is in the upper
  layer, which is taken away; the image is as it was, and the next run, if
  there is one, writes the tree out whole rather than trusting what is on
  disk. A test runs a program that fails and finds the image unchanged and the
  next run starting from it. The tree goes when the build does, from inside a
  namespace: its files belong to ids that exist only inside one, and a failed
  package step once left such a tree in every test's cache, there until
  somebody entered a namespace to delete it.
- **A mount point the sandbox had to make is taken away again** once nothing
  is mounted on it, so whether a cache was used shows nowhere in the image
  (Q-103, [measurement 0022](../measurements/0022-what-changes-the-image.md)).

`--fresh` builds from the shared pool too: a fresh build runs every step
again and nothing more (Q-307), and every package is held to the SHA-256 its
signed index names whenever it is handed over, fresh or not, and fetched
again where it does not hold. A sandbox is made with the pool it keeps its
packages in, outside the directory of sandboxes -- there is no sandbox
without one, and so no build that quietly fetches past the shared pool. What
the pool is worth is
[measurement 0009](../measurements/0009-the-package-cache.md): the downloads,
about nine seconds of a fifty-second rebuild there, and a byte-identical image.

## The image's caches, built last

Every cache an install builds -- fontconfig's, each icon theme's, the
compiled GSettings schemas, GIO's index of its modules, the MIME
database, gdk-pixbuf's index of its loaders, the dynamic linker's -- is
written by a package's trigger when that package is installed. It then
names the tree as it stood at that moment, before later packages and
before atomos's own files. fontconfig's was never shipped at all:
`fc-cache` ran under the build's `SOURCE_DATE_EPOCH`, recorded it as each
directory's checksum, and its own cleaning pass deleted every cache as
invalid against the build tree's real times (fontconfig 2.15.0,
`FcCacheTimeValid`). So every process that draws text scanned the image's
fonts at its start.

§15.18 grants the build's end the image's own six builders, and no other
program ([`Cache`](../../crates/atomos-modulekit/src/sandbox.rs), its
door `caches`, the module kit's own, which its one step `Cache::made`
alone calls, given the finished tree and naming no program). They run
once, after every step, after atomos's own files are laid and once the
package tooling is out, first in the stage that
makes [the image's caches](image-caches.md), in this sandbox, each only
where the image holds its program and what it builds from:

| Builder | Command | Writes |
| --- | --- | --- |
| `ldconfig` | `-X`: no library's links changed | `/etc/ld.so.cache`; its auxiliary cache, taken out again |
| `fc-cache` | `--system-only --really-force` | `/var/cache/fontconfig/` |
| `gtk4-update-icon-cache` | `--force --quiet` each theme with its `index.theme` | each theme's `icon-theme.cache` |
| `glib-compile-schemas` | `/usr/share/glib-2.0/schemas` | its `gschemas.compiled` |
| `gio-querymodules` | GIO's modules directory | its `giomodule.cache` |
| `gdk-pixbuf-query-loaders` | `--update-cache` | its `loaders.cache` |

The shared MIME database is no builder's: after the six, the build
compiles `/usr/share/mime/packages/*.xml` itself, by `atomos-mime`, the
one reader and writer of its cache (decision 0393), and writes
`mime.cache`, each type's document, the volumes' `treemagic` and the
list of `types` in place of everything else below `/usr/share/mime`, as
`update-mime-database` would; its other text files, which GLib reads
only where there is no cache, it does not write. It does so where the
image holds shared-mime-info's own `freedesktop.org.xml`, the base types
every other package's definitions build on, as `update-mime-database`
ran only where its package was; an image without it has no database. A
definition it cannot compile stops the build, naming its package. The cache is the
one GLib's reader in the image's foreign programs reads, judged against
`update-mime-database`'s by every lookup in `atomos-mime`'s oracle test.

Their programs see the tree **at the times it ships with**: before they
run, the inside of the sandbox sets every path's access and modification
time to 0, a link's own too, as the packer stamps them. Every other grant
sees the times the files were laid out. fontconfig records a directory's
time in its cache and takes a cache only where it matches; built over the
tree at 0, the cache is the one a reader of the booted image finds valid.
The tree is compared before and after: a path changed that none of the
builders that ran declares stops the build, naming it. The linker's
auxiliary cache records the inode numbers of this sandbox's tree, which
will not exist again, so it is taken out, as the package module empties
`/var/cache/ldconfig` after an install; a file or a link in the place of
that directory stops the build, naming it.

## Related

- [What it protects, and from what](sandbox-security.md) — the security analysis: boundaries, residuals, and how each is handled
- [decision 0034](../decisions/0034-apt-reaches-no-network.md) — why the programs reach no network, and what it costs (its apt half superseded by 0055)
- [decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) — the extractor, dpkg under subordinate ids, and the end of the owners emulation
- [What a module is](modules.md) — what runs outside the sandbox, which is everything else
- [decision 0010](../decisions/0010-the-tree-is-data.md) — why the tree has to be materialised at all
- [measurement 0030](../measurements/0030-the-tree-kept-from-run-to-run.md) — what keeping it from run to run saves
- [decision 0011](../decisions/0011-rustix-for-the-sandbox.md) — how the syscalls are made without `unsafe`, and [decision 0125](../decisions/0125-atomos-syscall.md) — the crate they are made through now, `atomos-syscall`
- [The image programs](programs.md) — where atomos's own programs are built today, and the recipe that is to build them in the sandbox
