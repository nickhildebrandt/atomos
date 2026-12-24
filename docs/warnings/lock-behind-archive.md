# lock-behind-archive

**The lock list is behind the archive: updates published since are not in the
image.** · Category: security · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged: it is about the lock list one build
took, not about the configuration.

## What it says

The build took the project's lock list, `atomos.project.lock`, as every build
does ([the packages](../build/packages.md#2-which-packages-resolved-once-into-a-lock-list)),
and Debian's archive answered with a state that is not the one the lock list
names: one of its suites -- the warning names which -- has moved on since the
lock list was resolved. The image is built as the lock list names it, its
release files, indexes and packages from snapshot.debian.org where the
archive no longer has them.

## Why it warns

A lock list is what makes a build reproducible from the project's repository
alone, and that is also what keeps a security update out of the image until
the lock list is raised ([Q-372](../QUESTIONS.md)). Where the suite that moved
is `trixie-security`, the warning says so: Debian has published a fix this
image does not carry.

## What to do

Raise the lock list -- `atomos lock update` resolves every image of the
project against the archive as it is now and writes it again
([the command](../../manual/src/concepts/debian-underneath.md#raising-the-lock-list)) -- review its diff, and
build again. A daily job does both, and builds only when the lock list
changed. It is never acknowledged: it is about one lock list and the archive
on one day, which no configuration decides.
