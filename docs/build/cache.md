# The cache

What a build has already done, kept so it does not have to do it again.

## What is stored

**One layer per step**: the paths that step touched, and what it left at each
of them. Not the whole image — a step that writes `/etc/hostname` stores one
file, not a root filesystem — and not a diff computed by comparing before and
after, which would mean holding two copies of a Debian tree to find out that
one file changed. The image records where it was written, and that record is
the layer.

A layer says what a tar cannot: **a path that is not there any more**. Container
images answer that with whiteout files, a convention layered on a format with
no word for removal; this format has one, because it is read and written by one
program and can afford to say what it means.

Every field is length-prefixed and every entry is in path order, so the same
change is the same bytes ([§13](../../CONTRIBUTING.md)).

## What it is stored under

The step's [key](plan.md#the-cache-key), which covers the key before it, the
module's epoch, the step's inputs and what the step read. So an entry is only
ever served to a step that would have produced it.

That chain is what makes a hit safe in the middle of a build: whether the image
reached this state by being restored or by doing the work, it is the same
state. Hits and misses interleave without ceremony.

## A cache never fails a build

Every way of not having something is the same answer — **a miss**:

| | |
| --- | --- |
| A key that was never stored | The normal case |
| An entry a crash left behind | Entries are written to a temporary file and renamed, so this should not exist; if it does, it is a miss |
| An entry from a version that wrote layers differently | The magic at the front says which version wrote it |
| An entry whose length does not match what is there | A promise about what follows that the file does not keep |
| A layer that cannot be applied to this image | Whatever it managed to put back, the step runs afterwards and does what it would have done |

Doing the work is always correct. Serving the wrong bytes never is.

The one thing that is **not** a miss is an entry that cannot be *written*. That
is reported — in the build's output, not as a failure — because a build that
silently caches nothing looks exactly like a build that caches everything and
is slow for a reason nobody can see.

## Where it is

`$XDG_CACHE_HOME/atomos/steps`, or `~/.cache/atomos/steps`. A cache belongs
where the operating system expects one, because that is what makes "the system
may clear it" true rather than a claim.

`atomos build --cache <dir>` puts it somewhere else; `--fresh` does every step
again. Neither changes what the build produces: a build from a full cache and a
build from an empty one produce the same image, and that is the property the
tests are about.

## What is not built yet

**Nothing is ever removed.** A cache that grows without bound is a cache
somebody eventually deletes by hand, which is the worst of both. What it should
be bounded by — size, age, or the number of builds since an entry was last
useful — is [Q-033](../QUESTIONS.md).

**The base image is not cached.** Every build pulls it again, which is a
network round trip and a second of work for something that is addressed by
digest and cannot change. The same store would hold it.

## Related

- [The plan](plan.md) — where a key comes from
- [What a module is](modules.md) — what a step reads, and how it says so
