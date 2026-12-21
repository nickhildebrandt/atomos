# packages-not-checked

**Packages from the cache were not checked against the archive.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged: it is about one build, not about the configuration.

## What it says

A step that installs packages was taken from the cache, and no module said
what it installs from, so whether the archive changed since was not asked.

## Why it warns

The packages are as of the build that kept the step; Debian may have published
updates since.

## What to do

Build with `--fresh` to install today's packages.
