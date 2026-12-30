# Specification: the file system watched

The requirements of the one watch of the file system atomos has --
`atomos-event-loop`'s `FileWatch`, a directory's names or one file
through its directory, and its `MountWatch`, the mount table (roadmap
M22.622; decision [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md)
as amended on 2026-12-27; D-20261226-2153, one core technology once) --
each once, with a stable identifier that is never reused (decision 0259:
the test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-WATCH-<n>`. What a program shows of a directory, a file it
keeps open in an editor, the preferences it reads again and the places of
Files all follow what the watch tells: a change told wrongly or not at all
shows the person a state that is not so, which the next look mends, so
its integrity level is major.

What the watch cannot see is no requirement of it, and a program that
watches says so where it matters: inotify(7) tells what this machine's
kernel does through its own file systems' calls, so a change another
client of a network file system made, or one made behind a FUSE server's
back or in an overlay's layers directly, is not told; and the watch's wait
for a rename's second half, like any call on such a file system, waits as
long as its server does.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-WATCH-1 | When a name in a watched directory is renamed to another name in it, the watch shall tell one move from the old name to the new, whether or not a read of the kernel's queue falls between the rename's two events. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27; measurement [0448](../measurements/0448-a-rename-s-two-events-split-by-a-read.md) | in force | functional.correctness | major | test: partition, scenario, state-transition, property |
| REQ-WATCH-2 | When a name is moved out of a watched directory to one not watched, or into it from one not watched, the watch shall tell the name removed or made; when two names are exchanged, it shall tell two moves, each to the other's name. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27 | in force | functional.correctness | major | test: partition, property |
| REQ-WATCH-3 | When the file a watched file's name holds changes (another renamed over it the way `atomos_syscall_process::replacement` writes, exchanged with it, made, moved away or removed), the file's watch shall tell what the name came to hold, by the file's device and inode numbers and the time it was made, once, where the first event of it was -- replaced, made, moved, or removed; nothing where it holds the file told, however far a look ran ahead of the events -- and nothing of another name. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27; CONTRIBUTING §5d rule 52 | in force | functional.correctness | major | test: scenario, state-transition, partition |
| REQ-WATCH-4 | When a file is written more than once before the watch reads, with no other change of its name between the writes, the watch shall tell one change of its contents -- of its metadata likewise --, and each close of a write after it. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27 | in force | functional.correctness | minor | test: boundary, state-transition, property |
| REQ-WATCH-5 | If the kernel's queue of a watch overflows, or the watch cannot wait a rename out or look its file up, then the watch shall tell that changes were lost, after every change it read before, and shall tell the changes after it again. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27 | in force | reliability.fault-tolerance | major | test: boundary, state-transition, partition |
| REQ-WATCH-6 | When the watched directory is removed, moved, its file system unmounted, or no longer at its path where a look goes through it, the watch shall tell its end and leave the loop, a file's watch with its directory. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27 | in force | functional.correctness | major | test: state-transition, partition |
| REQ-WATCH-7 | When a mount of the process's mount namespace is made, taken away or changed, the mount watch shall tell the mount table as the kernel says it after the change, or why the table could not be read then, once for each change it is woken by, and the loop shall go on. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27 | in force | functional.correctness | major | test: scenario, state-transition |
| REQ-WATCH-8 | The watches shall be woken by the kernel alone, or by a wakeup of their own for what they held back -- each a descriptor in the loop's epoll set, ready under the token of its last registration and out of the set once unregistered --, shall never look again after a while, and shall read a bounded share of the kernel's queue in one dispatch. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27; CONTRIBUTING §5d rule 44 | in force | functional.correctness | major | test: state-transition, scenario, boundary |
| REQ-WATCH-9 | If a path cannot be watched, then the watch shall be refused with the call that refused it and the kernel's answer, or, for a file's watch whose path names no file in a directory, as such. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27; CONTRIBUTING §6 | in force | maintainability.analysability | minor | test: partition |
| REQ-WATCH-10 | The file watches of a thread shall share one inotify instance, two watches of one directory the kernel's one watch of it, which shall be taken away with the last of them, so that a program holds no more of the instances the kernel allows a user across all of the user's programs than it has threads that watch. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27; measurement [0170](../measurements/0170-the-third-flake-round.md) | in force | performance.resource-utilisation | major | test: state-transition, boundary |
| REQ-WATCH-11 | Where a directory is watched with its reads, the watch shall tell each file in it opened for reading alone and closed, and each listing of the directory itself ended, in their place among its other changes; a watch of the directory that did not ask for them shall tell none, though it shares the kernel's one watch of the directory with one that did, and neither watch shall lose what the other asked for. | M22.622; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended 2026-12-27; the coordinator's ruling of 2026-12-30 (coretech-r103: a test waits on a read by the watch, never by an inotify instance of its own) | in force | functional.correctness | major | test: partition, state-transition |
