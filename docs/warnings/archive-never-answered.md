# archive-never-answered

**The archive has never answered on this machine.** · Category: security ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, not about the configuration.

## What it says

The build could not reach Debian's archive, and the archive has never answered
on this machine.

## Why it warns

There is no verified index to install packages from, so no step that installs
packages can run, nor come from the cache.

## What to do

Make the archive reachable from the build machine — the warning says why it
was not — and build again.
