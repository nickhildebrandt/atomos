# not-pruned

**A version the publication store no longer keeps could not be taken
away.** · Category: the run · Kind: [information](README.md#four-kinds) --
said as a note, never acknowledged: it is about one publication on one
machine, not about the configuration.

## What it says

`atomos publish` pushed the version, and the machine runs it, proven and
marked good: the publication succeeded. Afterwards it prunes the store of
versions beside the machine's keys ([decision
0098](../decisions/0098-versions-pushed-without-a-management-server.md)) --
every version but each generation's barrier and the newest -- and one of
them, or what an earlier prune left of one, could not be taken away. The
note names the path and what the system said.

## Why it is said

Nothing is wrong with the machine or the push. A version is taken away
whole: renamed first to `<version>.gone`, a name nothing reads as a
version, and only then removed. So a removal that stops part of the way --
a file that cannot be removed, a disk that refuses -- leaves either the
version whole under its own name, kept a while longer, or a directory under
`.gone` that no publication reads. Either way the store holds every version
it names whole. Left alone, though, what cannot be removed takes the disk's
space for good; and a failure that persists is one to look at.

## What to do

Read the reason in the note -- a file of another owner, a read-only
file system, a full disk -- and mend it. Every later publication tries
again, and says it again for as long as it cannot; a directory under
`.gone` may also be removed by hand, as nothing reads it.
