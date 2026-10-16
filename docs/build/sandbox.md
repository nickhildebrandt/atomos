# The build sandbox

Where somebody else's program is allowed to run.

## Why there is one at all

[§3](../../CONTRIBUTING.md) forbids a build depending on a program being
installed on the operator's machine, and the [package module](../QUESTIONS.md)
is the one thing that cannot obey it: installing Debian packages means running
`apt`, `dpkg` and the maintainer scripts the packages carry, and there is no
version of that which does not run somebody else's program.

§15.5 grants exactly that, under four conditions — **in the sandbox, from the
image being built, no network beyond the mirror, and an environment the module
fixes**. This is the first of them, and the one the others hang on. The
environment includes what is not in the environment: the programs run under
Debian's umask, 022, whatever the shell the build was started from had — an
image built under 002 once differed from one built under 022 in the modes of
the directories maintainer scripts made — and the tree's root, which is no path
of the image, is 0755 rather than whatever the builder's umask made it: under
077, a script that dropped to its own account could not enter it.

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
   because it is one. The machine has the name the image's own `/etc/hostname`
   gives it, or `localhost`: a maintainer script that asks for the machine's
   name writes what it hears into the image, and it must not hear the build
   machine's.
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
4. **Fold it in.** What came back is folded into the tree on disk, the way the
   overlay showed it to the programs — what they took away goes, everything
   else is moved in from the upper layer by renaming it — so that the next run
   starts from the image again. When the build ends, the tree goes, from inside
   a namespace: its files belong to ids that exist only in one.

The overlay is mounted **`volatile`**: nothing in it is ever synced, neither
when it is taken down nor when a program asks — dpkg's syncs of its database
included. A sync of a layer that is read back through the page cache moments
later, into a tree that is a build's scratch copy, buys nothing, and on the
machine it was measured on it was most of what a package step cost
([measurement 0030](../measurements/0030-the-tree-kept-from-run-to-run.md)).

The overlay is mounted in the user namespace, which Linux allows from 5.11 on,
on a filesystem that keeps extended attributes in the `user.` namespace — the
one the build cache is on. A machine where it cannot be mounted says so at the
first package step, naming both.

## Two processes, because one cannot map itself

Being `root` inside a user namespace is free. Having **more than one id** in
there is not: mapping a range needs `CAP_SETUID` in the parent namespace, and
on Linux that right is only exercised through a setuid binary — `newuidmap` and
`newgidmap`, which §15.4 grants and which rootless Podman, Docker and Buildah
all depend on for the same reason.

Those two map somebody *else's* process, so there have to be two:

```
  the build                          the sandbox
  ---------                          -----------
  write the tree out, or what
  changed since the last run
  start the sandbox  ───────────▶    unshare(user, mount, uts, pid, ipc)
  wait                    ◀───────   "I am in a namespace of my own"
  newuidmap, newgidmap
  "you are root now" ────────────▶   start the first process of the
                                     PID namespace, which:
                                       takes ownership of what was written
                                       lays the overlay, mounts /sys, /dev
                                       starts the programs' own process,
                                       first of a PID namespace of its own,
                                       which mounts /proc, makes the
                                       overlay the root and runs them
                                       reads the upper layer back
  take in what changed    ◀───────   writes it into a named pipe, which the
  while it is written                build reads as it arrives
                                       folds it into the tree
```

One byte each way is the whole protocol; everything else is a file in a
directory both sides know — the result a named pipe among them, so that what
comes back is read while it is written rather than written to the disk and
read again ([measurement 0021](../measurements/0021-the-tree-through-a-pipe.md)).
The first process never makes the overlay its root: it stays where the tree
is a directory, so that it can read the upper layer and fold it in once the
programs are gone. Their PID namespace is made by a process in between,
because a process that has made one for its children can start no thread, and
the first process reads and folds on every core. The inside is **this binary under another name**,
because only our own code may run between `unshare` and the programs. The commands
reach it on its command line, one argument each, with `;;` between one command
and the next — so a command with an argument that *is* `;;` is refused, naming
its program, before the tree is written out, rather than split in two inside.

The person building is `root` inside, which is what lets the build read the
result back afterwards: every file the image says is root's belongs to them on
the host. Everything else lands in the range `/etc/subuid` set aside.

## What a program inside can reach

The tree, and nothing of the build machine's beyond what is listed here — the
sandbox is a boundary, not a directory (§15.5). A maintainer script runs as the
person building, from the kernel's point of view, so anything it could reach
would be theirs to lose.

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
- **The machine's `/sys`, read-only all the way down** — every filesystem
  mounted inside it too, the cgroups the build runs in among them, which a
  script could otherwise freeze or kill — for the packages that look at the
  machine.
- **No terminal.** The programs' process is a session of its own, so
  `/dev/tty` is nobody's: the terminal the build was started from is not one
  a script can write escape sequences to or read a person's keys from.
- **Nothing the sandbox does after them follows a link they left.** The first
  process does not stand in the tree, so a link there would be the build
  machine's path: every path into the kept tree is checked a directory at a
  time without following one — nothing runs while it is, so the answer holds —
  a directory the programs replaced a link with hides nothing below the link,
  the package cache is handed back where it is rather than where it was bound,
  and what is removed or put back in the tree is resolved inside it.
- **Every place something is mounted is checked a part at a time.** The tree is
  the image's, and a link in it — `var/cache/apt` pointing at a directory of
  the build machine's, say — would put a mount wherever it pointed; a mount
  point that is not a directory all the way stops the build, naming it. The
  machine's name is read once the tree is the root, so an `/etc/hostname` that
  is a link leads somewhere in the image.

Tests run a shell inside and assert each of these: how many processes it sees
and that none of their roots leads out, what `/dev` holds, that everything
under `/sys` is mounted read-only and no terminal is reachable, that a link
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

**And `/etc/resolv.conf`**, for the same reason in both directions. The program
inside has to resolve the mirror, and it should do that through the resolver the
build machine uses: that may be the only one that can see an internal mirror,
and where a machine asks is the operator's contract rather than ours (Q-035).
The builder's file is bound over the image's for as long as the sandbox lasts
and unmounted before the upper layer is read, so what the image carries is not
what the build used.

Never through a link. A machine that only joins networks has its
`/etc/resolv.conf` point into `/run`, where NetworkManager writes it on the
running machine (Q-091) — and a link followed from outside the sandbox could
lead onto the build machine. So the link is set aside for the run, an empty
file put in its place to bind onto, and the link put back afterwards, pointing
where it pointed. Before that, a package step after the link resolved nothing
and failed with "Temporary failure resolving"; a test now installs through a
tree whose resolver is such a link and finds it as it was.

Until that existed, both halves were wrong at once: `debian:trixie-slim` ships a
`resolv.conf` naming Cloudflare, so every build resolved through a third party
nobody had asked, and every image shipped that third party as its resolver. The
file is emptied when the base image [becomes a tree](base-image.md), and a test
asserts that what comes back out of a real package install is still empty.

## The mode goes on after the ownership

`chown(2)` clears the set-user-ID and set-group-ID bits of every file it
touches. The kernel asks for that unconditionally for anything that is not a
directory, whatever privilege the caller has — and the sandbox gives **every**
file away, because a tree written by an unprivileged builder has to become
root's somewhere.

So a tree that went in with `su`, `mount` and `passwd` setuid came back with all
three at 0755, on every build that installed a package, and nothing said so.
The manifest therefore carries the mode as well as the owner, and the inside
applies it again after the `chown` — and then the extended attributes, so a
binary's capabilities are set last.

Two tests say so: one in the sandbox itself, where a fixture file goes in setuid
and has to come back setuid, and one over a real package install, where every
setuid and setgid file the base image ships — eleven in Debian's slim image
today — has to still be what it was.

## It takes its tree away again

The tree is kept from one run to the next, and when the build ends the sandbox
**removes it** — from inside a namespace, where it is `root` and can, on every
core. Everything in it belongs to ids that exist only in such a namespace, so a
build that left it behind would leave something only another sandbox could
remove, as well as a root filesystem per build on somebody's disk.

A build that was killed halfway leaves exactly that, and the answer is the same
thing again: the next build tries to take the old tree away, and if it cannot,
it starts a sandbox with nothing to run and lets that do it.

## One directory per build

Every build works in a directory of its own under `<cache>/sandbox` — its tree,
its manifest, its result and its status — so that builds of **different
configurations can run on one machine at once** ([Q-077](../QUESTIONS.md)). When
they shared one directory, the second to start cleared it and took the first's
tree away.

A build holds a lock on a file in its directory for as long as it lives. That is
the whole rule for what a crashed build leaves behind: **a directory whose lock
nobody holds belongs to a build that no longer exists**, and the next build to
start clears it, entering a namespace when the tree holds files only one can
remove. One whose lock cannot even be opened is left alone: not knowing is no
reason to delete somebody's tree. A kill is the only way to leave one, because a build takes its directory
with it when it ends. Making a directory and locking it happen under one more
lock, beside them all, so no build ever sees another's directory in between and
mistakes it for left behind.

Nothing else is per build. The downloads — the base image's layers and Debian's
packages — are what builds are meant to share.

## Debian's packages are kept between builds

A directory beside the step cache — `<cache>/packages` — holds the packages and
the archive's indexes, and every build on the machine shares it (§13). It is
bound over `/var/cache/apt/archives` and `/var/lib/apt/lists` for as long as apt
runs, and taken away before the upper layer is read back, so nothing of it is in
any image.

It cannot be stale. **The indexes are the build's, not apt's** (§15.5): before
any step runs, the build puts there the release files it fetched and verified
itself — against the keys the base image trusts, held to their dates — and each
index they name in the xz form they name, checked against its hash, under the
names apt gives them; another form of the same index, one apt kept, is taken
away. apt trusts what it finds there as it would trust what it had fetched and
verified, and never refreshes it: each step finds the indexes of exactly the
state of the archive the build established, which is the state its cache key
is built on (Q-082, Q-117). An index there already with the bytes named is not
fetched again. A newer version of a package is a new file name, and every
`.deb` is checked against the hash the signed index names, cached or not.
`apt-get autoclean` after each install removes what no mirror serves any more,
which is what keeps the directory bounded. A build without the shared cache —
`--fresh` — still has apt refresh its own indexes, in a directory emptied at
every run.

Three details that were decided rather than found:

- **It is handed back.** apt downloads as its own `_apt` account, which on the
  host is a subordinate id the person building cannot delete files as. Before
  the cache is unmounted, everything in it is given to root inside the
  namespace — who is that person outside — so the directory stays theirs.
- **One build's programs at a time.** apt keeps locks of its own in the cache,
  and what two apts from two builds do when they meet there is not something to
  leave to them (Q-077). So the sandbox holds
  a lock at the top of the cache while the programs run, and only then: the tree
  going in and out, which takes longest, is each build's own and does not wait.
  A build that waits says so, as a warning — the one line a person sees
  without asking for more — rather than standing silent for as long as the
  other build's package step takes.
- **A failed unmount stops the sandbox.** The overlay is taken down with
  everything still mounted in it, and a resolver link put back through a bind
  still there would be put back on the build machine. So no unmount is best
  effort: one that fails stops the step before anything is read back, and
  leaves the tree as it is.
- **A program that fails changes nothing.** What it changed is in the upper
  layer, which is taken away; the image is as it was, and the next run, if
  there is one, writes the tree out whole rather than trusting what is on
  disk. A test runs a program that fails and finds the image unchanged and the
  next run starting from it. The tree goes when the build does, from inside a
  namespace: its files belong to ids that exist only inside one, and a failed
  package step once left such a tree in every test's cache, there until
  somebody entered a namespace to delete it.

- **Bound without a cache too.** A build without one binds an empty directory
  of its own in the same places, so apt's download directories are never the
  image's, cached or not; and a mount point the sandbox had to make — the base
  image has no `var/cache/apt/archives` — is taken away again once nothing is
  mounted on it. The image is then the same whether a cache was used: before
  this, a fresh build kept the directories apt made and a cached one did not
  (Q-103, [measurement 0022](../measurements/0022-what-changes-the-image.md)).

`--fresh` builds without it, as it builds without the cached base image: a fresh
build is one that distrusts what is stored. What it is worth is
[measurement 0009](../measurements/0009-the-package-cache.md): the downloads,
about nine seconds of a fifty-second rebuild here, and a byte-identical image.

## What is not built yet

**The network is the host's.** §15.5 says "no network beyond the configured
mirror" and today that is enforced by what the module writes into
`sources.list` rather than by the sandbox. The honest form is the download split
from the install: the indexes are the build's already (above); what is left is
apt fetching the packages themselves, which the build can fetch for it, checked
against the hashes of the indexes it verified — and then a sandbox with no
network at all. It is written down here rather than assumed away.

## Related

- [What a module is](modules.md) — what runs outside the sandbox, which is everything else
- [decision 0010](../decisions/0010-the-tree-is-data.md) — why the tree has to be materialised at all
- [measurement 0030](../measurements/0030-the-tree-kept-from-run-to-run.md) — what keeping it from run to run saves
- [decision 0011](../decisions/0011-rustix-for-the-sandbox.md) — how the four syscalls are made without `unsafe`
