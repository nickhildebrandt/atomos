# no-rescue-shell

**The initramfs carries no rescue shell.** · Category: the run · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, not about the configuration.

## What it says

The rescue shell — Debian's `busybox-static` — could not be had for this
build.

## Why it warns

`atomos.rescue` on the image's command line opens nothing on a machine that
fails to boot ([Q-094](../QUESTIONS.md#settled)).

## What to do

Build again once the archive can be reached; the warning says why it could
not.
