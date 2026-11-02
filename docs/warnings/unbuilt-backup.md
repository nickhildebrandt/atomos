# unbuilt-backup

**The machine is not backed up yet.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration names where the machine's pools are backed up, and nothing
runs the backup yet.

## Why it warns

The target and the keys are checked when the configuration is, and the
machine is built without the snapshot and the restic run that would back it
up ([the backup](../planning/backup.md), step 2): a file that says the
machine is backed up, and a machine that is not, is a decision made silently
unless it is said.

## What to do

Acknowledge it while the backup is not built, and back the machine up some
other way meanwhile.
