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
and `dpkg` needs a filesystem. So the boundary is explicit and costs what it
costs:

1. **Materialise.** The image is written out as files. The build runs
   unprivileged, so every file belongs to whoever is building; who each path
   *should* belong to goes into a manifest beside it.
2. **Run.** Inside a namespace where the build is `root`, the manifest is
   applied — ownership and extended attributes, the two things a build cannot
   put on a file any other way, each on the path itself rather than through a
   link, since this happens before the root is changed and a link could name
   the build machine's own file; the attributes are only those that come back
   out (below) — and the program runs against a tree that looks
   like a root filesystem because it is one. The machine has the name the
   image's own `/etc/hostname` gives it, or `localhost`: a maintainer script
   that asks for the machine's name writes what it hears into the image, and it
   must not hear the build machine's.
3. **Read back.** The whole tree comes back as entries. The whole tree, not
   what changed: after a package installs, the tree is the new truth, and a
   diff would be a second opinion about it. It is read in path order, so that
   of two names for one file the first is the file. Of the extended attributes
   only the ones an image carries come back — a file's capabilities and the
   `user.` namespace; an `SELinux` label or an ACL the build machine gave a file
   it saw made is the build machine's, not the image's.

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
  write the tree out
  start the sandbox  ───────────▶    unshare(user, mount, uts, pid, ipc)
  wait                    ◀───────   "I am in a namespace of my own"
  newuidmap, newgidmap
  "you are root now" ────────────▶   start the first process of the
                                     PID namespace, which:
                                       takes ownership of the tree
                                       mounts /proc, /sys, /dev
                                       makes the tree the root
                                       runs the programs
                                       reads the tree back
  read the result         ◀───────   writes it into a named pipe, which the
  while it is written                build reads as it arrives
```

One byte each way is the whole protocol; everything else is a file in a
directory both sides know — the result a named pipe among them, so that the tree
coming back is applied while it is written rather than written to the disk and
read again ([measurement 0021](../measurements/0021-the-tree-through-a-pipe.md)). The inside is **this binary under another name**,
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
  be read — the build's own included, whose `/proc/<pid>/root` would otherwise
  be the machine's whole filesystem. When the first process ends, so does
  everything a script left running.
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
- **The machine's `/sys`, read-only**, for the packages that look at the
  machine.
- **Every place something is mounted is checked a part at a time.** The tree is
  the image's, and a link in it — `var/cache/apt` pointing at a directory of
  the build machine's, say — would put a mount wherever it pointed; a mount
  point that is not a directory all the way stops the build, naming it. The
  machine's name is read once the tree is the root, so an `/etc/hostname` that
  is a link leads somewhere in the image.

Tests run a shell inside and assert each of these: how many processes it sees
and that none of their roots leads out, what `/dev` holds, that `/sys` is
mounted read-only, and that a link where `/proc` goes is refused.

## What is not the image

`/proc`, `/sys` and `/dev` are unmounted before the tree is read, so the machine
the build ran on is not part of what was built. A test asserts exactly that,
because it is the kind of thing that would go unnoticed for a long time.

**And `/etc/resolv.conf`**, for the same reason in both directions. The program
inside has to resolve the mirror, and it should do that through the resolver the
build machine uses: that may be the only one that can see an internal mirror,
and where a machine asks is the operator's contract rather than ours (Q-035).
The builder's file is bound over the image's for as long as the sandbox lasts
and unmounted before the tree is read, so what the image carries is not what the
build used.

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

When the program is done and the tree has been read, the sandbox **removes it**
— from inside, where it is `root` and can. Everything in it belongs to ids that
exist only in that namespace, so a build that left it behind would leave
something only another sandbox could remove, as well as a root filesystem per
build on somebody's disk.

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
the indexes apt fetched, and every build on the machine shares it (§13). It is
bound over `/var/cache/apt/archives` and `/var/lib/apt/lists` for as long as apt
runs, and taken away before the tree is read back, so nothing of it is in any
image.

It cannot be stale, and that is apt's doing rather than ours: `apt-get update`
runs every build and asks the mirror what changed since the indexes it already
has, a newer version of a package is a new file name, and every file is checked
against the hash the signed index names, cached or not. `apt-get autoclean`
after each install removes what no mirror serves any more, which is what keeps
the directory bounded.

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
- **A failed unmount stops the sandbox.** The tree is emptied at the end, and
  emptying it through a bind that is still there would empty the cache every
  build shares — or, for `/dev` and `/sys`, delete the build machine's own
  files, and for the resolver read the build machine's back as the image's. So
  no unmount is best effort: one that fails stops the step before anything is
  read back, and leaves the tree as it is.
- **A program that fails leaves no tree behind.** Its files belong to ids that
  exist only inside the sandbox's user namespace, and nobody outside it can
  remove them — a failed package step once left such a tree in every test's
  cache, there until somebody entered a namespace to delete it. So once the
  system is unmounted, the tree is emptied from inside, and the program's
  failure is what the step reports. A test runs a program that fails and finds
  nothing left.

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
`sources.list` rather than by the sandbox. A network namespace with only the
mirror reachable is the honest form of it, and it needs either a proxy in the
middle or the download split from the install. It is written down here rather
than assumed away.

## Related

- [What a module is](modules.md) — what runs outside the sandbox, which is everything else
- [decision 0010](../decisions/0010-the-tree-is-data.md) — why the tree has to be materialised at all
- [decision 0011](../decisions/0011-rustix-for-the-sandbox.md) — how the four syscalls are made without `unsafe`
