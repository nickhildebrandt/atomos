# 0034 — apt reaches no network

**Date:** 2026-10-17 · **Status:** superseded in part; accepted, built;
**superseded in part by
[0055](0055-packages-extracted-and-installed-by-dpkg.md)** (2026-12-12): no
apt will run in a build -- atomos's extractor fetches every package the lock
list names, and dpkg installs -- so the indexes put where apt reads them and
the `--print-uris` question go once M15.21 lands; until then this is what
runs. The programs' network namespace with nothing in it, and each host
looked up once per HTTP client, stand · **Paragraphs:** §15.5, §13, §14 ·
[decision 0010](0010-the-tree-is-data.md), [decision
0011](0011-rustix-for-the-sandbox.md) · **Superseded in part by:**
[0055](0055-packages-extracted-and-installed-by-dpkg.md)

## Context

§15.5 lets the package module run `apt` and `dpkg` in the build sandbox "with
no network beyond the configured mirror". Until now that was kept by what the
module wrote into `sources.list`, not by the sandbox: the programs had the
build machine's network, apt refreshed the archive's indexes itself in the
first package step of every build, and fetched every package itself — with the
build machine's resolver bound into the tree so that it could. The sandbox's
own page said so under "What is not built yet".

The build already fetched the archive's signed release files, verified them
against the keys the base image trusts, and read the indexes they name by hash
(Q-079, Q-082, Q-084): everything apt fetches except the packages, checked by
the build first.

## Decision

**The programs have a network of their own with nothing in it.** The sandbox's
first process unshares the network namespace with the others: a loopback that
is down, and nothing else. The build machine's resolver is no longer bound into
the tree; the image's `/etc/resolv.conf` is left as it is.

**The indexes are the build's.** Before any step runs, the build puts the
release files it verified, and each index they name in the xz form they name —
held to its hash — where apt reads them, under apt's own names; another form of
an index that apt kept is taken away, and a file there as it is is not written
again. apt trusts what it finds there as it would trust its own verified fetch
— measured first, without root: an index placed by hand resolves an install,
and the source is trusted only while its release file is there. The build then
reads the release files back from there and requires them to say the state it
verified. No step refreshes the indexes.

**So are the packages.** A package step asks apt first, with the install's own
arguments and `--print-uris`, which files the install would download. The
answer comes back through a file the sandbox's own code opens before the root
changes, as the status does — no program of the image's runs to carry it. The
build fetches each file into the package cache: only one an index it verified
names, by its address, held to the SHA-256 that index names and to the size
apt said, and not again when it is there with that hash. Then apt installs,
from what is there; a file the build did not fetch is one apt cannot have.

**A build without the shared cache** (`--fresh`) has a package directory of
its own beside its tree, for as long as it lasts, where the build puts the same
things; it goes with the build.

**Each host is looked up once per HTTP client.** The client the build fetches
with asks for a name at every request, kept connection or not, and a resolver
that loses a question is waited out for five seconds by the C library before it
asks again. On the machine this was measured on, whose resolver lost about
every other question, a fresh build fetching its packages one after another
took 137 s against 53 s; remembering each host's addresses for the client's
life brought it to 63 s, and the archive's indexes from 26 s to 6 s. And a
name the C library says it could not ask now -- `Temporary failure in name
resolution` -- is asked again, three times at most, a second and then two
apart (`atomos_https::Patient`): on the same machine four of one night's gate
runs failed on a name that answered when it was asked again. A name that is
not there is said at once. It uses `ureq`'s resolver interface, which `ureq`
marks unversioned: a minor release may change it, and the lock file holds the
version this is written against.

## Alternatives

- **A proxy in the middle**: the sandbox on a network of its own that reaches
  only an HTTP proxy of the build's, which lets the mirror through. apt keeps
  fetching, pipelining as it does; but a proxy is a server of ours inside every
  build, a socket into the sandbox, and what apt fetches would still be checked
  by apt alone.
- **A `file:` mirror** in `sources.list`, filled by the build: the same split,
  and a sources file in the tree that says something other than where the
  image's packages come from.
- **The dependency closure worked out by the build** instead of asking apt:
  apt's resolver, written again.

## What checks it

The sandbox's own tests: the one network interface a program inside sees is
the loopback (and without the namespace, it sees the machine's); an asked
program's answer comes back word for word, a space, a quote and a `$` in it; a
build without the cache keeps its package directory from run to run, and it is
gone when the build is. Engine tests: the release file and each index put
under apt's names, another form taken away, nothing fetched when it is there,
other bytes refused; a file is fetched only when a verified index names its
address, held to its hash and size, and not twice. The apt module's tests: the
question asked with the install's own arguments, each line apt says read as a
file to fetch, and one that is not refused before anything is fetched; no
command refreshes the indexes. And builds: a cached build fetches only the
packages it lacks, a fresh one all 76 of its own, apt none.

## Consequences

**What it costs.** A package step is two runs of the sandbox where it was one:
about 1 s each, 7.7 s of a fresh three-package build's 63 s, against 53 s when
apt fetched for itself with the same resolver fix. A warm build is unchanged.
Folding the question and the install into one run, the inside waiting between
them while the build fetches, is in the [performance
log](../planning/performance.md).

**What it changes.** A mirror the build cannot reach stops the build where the
build reads the archive, or at the file it could not fetch, naming it — never
inside apt. A step whose result is in the cache runs no program and fetches
nothing, so a warm build installs nothing from anywhere.
