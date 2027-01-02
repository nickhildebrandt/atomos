# 0448 -- A rename's two events split by a read

**Date:** 2026-12-27
**Question:** inotify(7) tells a rename within a watched directory as two
events, `IN_MOVED_FROM` and `IN_MOVED_TO`, with one cookie, and says they
are "usually consecutive" in the queue. Block filewatch pairs them into
one move (`atomos_event_loop::FileWatch`, REQ-WATCH-1). Does a read of the
queue fall between the two halves where the loop reads while another
thread renames -- so that a pairing within one read alone tells a name
gone and another made -- and does reading the watched directory's entries
once, which takes the lock the rename holds until it has queued both
halves, close that gap?
**Answer:** **Yes, and yes.** With the pairing within what was read
alone, 6 of 20 runs of 2,000 renames told at least one rename as a name
removed and a name made; with one `getdents64(2)` of the watched directory
after a read that ends with a first half unpaired, 0 of 20 did. Measured
again on the watch as handed over, which reads a bounded share of the
queue in one dispatch: 4 of 20 red without the directory's entries, 0 of
20 with them.

## Why the directory's entries wait a rename out

Linux 6.12's `do_renameat2` takes the lock of each parent directory
(`lock_rename`) before `vfs_rename`, which queues both events by
`fsnotify_move` before it returns, and releases the locks after it
(`unlock_rename`). `iterate_dir`, under `getdents64(2)`, takes the
directory's lock (`i_rwsem`) too. So once a first half has been read, the
directory's entries can be read only after the rename that queued it has
queued its second half, where it has one: a rename into a directory not
watched has none, and its half is the name moved out. GLib's monitor
waits a fixed while for a second half instead; nothing here waits a
while.

## Setup

- **The machine:** atomos-build12, an Azure build VM of 64 processors,
  Linux 6.12.122+deb13-cloud-amd64; the test's directory under
  `CARGO_TARGET_TMPDIR` on XFS (`/srv/work`).
- **The harness:** `atomos-event-loop`'s integration test
  `a_rename_read_while_it_is_told_is_still_one_move` (`tests/watch.rs`):
  a thread renames `a` to `b` and back 2,000 times through
  `atomos_syscall_process::replacement::moved`, then makes a directory
  `done`, while the test's thread dispatches the loop with the directory's
  `FileWatch` in it; the test holds what was told to 2,000 moves in turn
  and the directory made.
- **First round, the block's first form** (staged at 01:12), which read
  the queue until it was empty before it told anything. **With:** that
  tree. **Without:** the same tree with the one call that reads the
  directory's entries (`renamed(directory)?;` in `src/watch/files.rs`'s
  `read`) taken out by `sed`, and put back after the runs; the queue was
  still read again until empty after it, so the control is a pairing
  within what one drain read, not within one read.
- **Second round, the form handed over** (staged at 01:45), which reads
  at most four buffers in one dispatch, waits at most once, and holds a
  first half that may still have its second back for the next dispatch.
  **With:** that tree, on atomos-build12. **Without:** the same tree with
  the wait answered as made without reading the directory
  (`|| directory.renames_waited_out(),` in `dispatched` turned into
  `|| true,` by `sed`, and put back after the runs), on atomos-build8, a
  VM of the same size, kernel and file system.
- **The command**, on the build machine from the root of the tree, in
  runs of 2026-12-27 01:12 (first round) and 01:45 and 01:48 (second):
  `cargo test --locked -q -p atomos-event-loop --test watch
  a_rename_read_while_it_is_told_is_still_one_move`, twenty times with,
  then twenty times without, each run's exit code counted.

## Results

| Round | Form | Runs | Red |
| --- | --- | --- | --- |
| first | a drain that ends with a half unpaired followed by the directory's entries | 20 | 0 |
| first | the halves paired within what one drain read | 20 | 6 |
| second | a read empty with a half unpaired followed by the directory's entries | 20 | 0 |
| second | the same, the directory's entries not read | 20 | 4 |

Each red run's assertion named a change `Deleted("a")` or `Deleted("b")`
where a move was expected: the first half read alone, its second half
read at the next wakeup and told as a name made (in the second round,
each of the four `Deleted("b")` followed by `Created("a")`).

## What it means

The pairing is the kernel's word where the directory's lock is read
first, and the watch tells what was done rather than what one read
happened to hold. The cost is the watched directory opened and its first
entries read, for each read that ends with an unpaired half -- a rename
out of the directory, or one split by the read -- and nothing for any
other read.
