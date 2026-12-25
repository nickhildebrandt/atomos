# mirror-passed-over

**A mirror of Debian's archive gave an answer the build did not take.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded and
shown, never acknowledged: it is about one mirror on one day, not about the
configuration.

## What it says

The build machine reaches Debian's archive through the mirror a race chose for
it ([the mirror](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)),
and that mirror gave an answer for a release file, an index or a package the
build did not take, or none at all. The warning names
each place and why: a release file of another suite than its path names,
one older than the newest this build machine verified or than the lock list
names, one that is not signed by Debian's keys or past its own
`Valid-Until`; an index or a package other than the hash that names it; or
no file. Debian's own network,
deb.debian.org, was asked in its place, and every byte the build took is held
to what Debian signed, as always.

## Why it warns

A mirror that serves an older release file than Debian publishes **withholds**
what came after it -- a point release, an update -- and one that stopped
following the archive has **frozen**: both look like a working mirror to
anything that only checks signatures, since every file it serves was signed by
Debian once. A mirror that serves another suite's file in a suite's place is
worse: Debian's keys sign every suite. None of them can put a byte into an
image that Debian did not sign for that place, but a build that quietly took
their word would build an older system than the one it was asked for. The
warning says which mirror did it, so that its operator, or the person who
named it, can be told.

## What to do

Nothing: the build already took the file from Debian's network, and the next
build races again rather than ask that mirror first. A mirror the build
machine names in `ATOMOS_MIRROR` stands alone -- a builder that may reach
nothing else -- so its refused answer is no warning of this kind: the build has
no other place to ask, and says so with
[`archive-not-asked`](archive-not-asked.md) or
[`archive-never-answered`](archive-never-answered.md), naming the file and
why; the build's summary names the mirror it was asked of. One that fell
behind is [`mirror-behind`](mirror-behind.md).
