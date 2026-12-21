# indexes-unread

**The archive's package indexes could not be read.** · Category: the run ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, not about the configuration.

## What it says

The archive's package indexes could not be read for this build, which
installs no packages.

## Why it warns

The record names the packages without their checksums, and the rescue shell
could not be found in them.

A build that installs packages does not warn: it stops. Its programs reach
no network, and are given only what an index the build verified names
(§15.5), so without the indexes none of its packages could be installed.

## What to do

Build again once the archive can be reached; the warning says why it could
not.
