# build-machine-short

**The machine falls short of what a build needs.** · Category: the run ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about the machine the command ran on, not about the
configuration.

## What it says

A requirement of a build machine that warns is short here: the room on the
cache's file system below a first build's, the memory available below a
cold build's peak, the clock not synchronised -- at every build's start --
or the archive not answering, which `atomos doctor --role build` asks. Each
is said with its id in the one requirements table, what was found and what
to do:

```text
warning[build-machine-short]: build.space: the cache at /home/ada/.cache/atomos has 6.4 GB free, and a first build of a project takes about 10 GB -- free room on the cache's file system, or put the cache on another with --cache or XDG_CACHE_HOME
```

A requirement that refuses -- below 2 GiB of room, a sandbox that cannot be
set up -- is no warning: the build is refused, naming the requirement (where
the sandbox cannot be set up, at its first package step not in the cache),
and the doctor exits 4.

## Why it is said

What a machine needs to build images is one table, which the build's
start, `atomos test` and `atomos doctor` judge alike (Q-318,
[building atomos, section 7](../building.md#7-what-the-machine-needs)). A
shortfall that does not stop the build still makes it slower, or likely to
end in a full disk or a judgement by a wrong clock; said once at the start,
it is known before the build's minutes are spent.

## What to do

What the requirement's row says: free room or move the cache, give the
build more memory, let a time daemon synchronise the clock, or let the
machine reach the archive through the proxy the environment names.
