# unit-tasks-below-its-start

**A unit's task ceiling is below what its start holds.** · Category:
configuration sense · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

A unit's `TasksMax=` bounds every task in its group, and that includes the
tasks of its start. Before the program runs, systemd's executor, which
becomes the program, sets the unit up. For some settings it forks a helper
into the unit's group beside itself and ends the helper before it goes on
(systemd 257):
- for each execution directory -- `RuntimeDirectory=`, `StateDirectory=`,
  `CacheDirectory=`, `LogsDirectory=`, `ConfigurationDirectory=` -- to
  learn whether its file system maps IDs;
- for `PrivateUsers=` and `PrivatePIDs=`;
- for a credential: `LoadCredential=`, `SetCredential=`,
  `ImportCredential=` and their encrypted kinds.

Under `PAMName=`, PAM's own process stays beside the program for as long as
it runs.

The build reads every service of the finished tree as systemd loads it,
with its drop-ins. Where a unit's `TasksMax=` is a number below what its
start holds, the build is refused. The finding names each such unit with
its ceiling and its start's tasks, whatever slice the unit is in.

## Why it is refused

The kernel refuses the helper's fork, so the start fails with
"Resource temporarily unavailable" before the program runs, at every
attempt and on every machine the image may run on. A unit that restarts
starts again without end, and whatever waits for it waits in vain.
BlueZ's bluetoothd, at `TasksMax=1` with its state directory, did exactly
that while atomos shipped it.

## What to do

Give the unit a ceiling of at least its start's tasks, or take away the
setting that has the executor fork a helper. The program's own tasks are
not changed by this: a ceiling may be larger than what the program itself
holds.
