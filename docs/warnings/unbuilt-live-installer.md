# unbuilt-live-installer

**The live installer is not built yet.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration asks for `output: live_installer`.

## Why it warns

The installer that would be on that medium is the installer phase, which is
not built: the build writes the other formats it names, and no installer
medium.

## What to do

Acknowledge it, with the reason, while the installer is not built; or leave
`live_installer` out of `outputs`.
