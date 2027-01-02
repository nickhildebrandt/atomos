# 0364 -- A path unit misses a socket in a directory made anew

**Date:** 2026-12-24
**Question:** Why did the apps of a desktop machine's second login never
start (QA's effect runs of 2026-12-24 on foldtrain5's line,
`desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`,
desktop.rs:1742; foldtrain3's
`a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory`,
desktop.rs:1386), though the second compositor served? The person's
`atomos-desktop.path` (`PathExists=/run/atomos-desktop/wayland-1`) went
from running to waiting at the logout and said nothing more (roadmap
M0.203).
**Answer:** **Its watch was refused while the new runtime directory was
still root's.** In a red run the person's service manager watched `/run`
alone and nothing of the existing `/run/atomos-desktop`: the last time it
set its watches, after the new directory came, `inotify_add_watch` on the
directory failed (`EACCES`), because the manager runs as the person and
the directory was not yet handed to her. systemd 257 takes that as a watch
not yet complete and keeps the full watch on `/run`; the handover is
`IN_ATTRIB` on the directory, which `/run`'s watch does not carry, and the
socket is no child of `/run`, so nothing woke the unit again until another
file was made in `/run` -- 4.3 and 5.5 s late in two of six runs of
2026-12-22, never within the tests' bound on 2026-12-24. Whether the
manager wakes inside that window is a matter of timing: the same tree was
red in two of QA's runs and in this measurement's, and green in three of
foldtrain5's bisect and in this measurement's first.
**A second way the same watch fails**, proven on a build VM: while the
directory exists, systemd watches it in full and lowers `/run` to
`IN_MOVE_SELF`, so the old directory's `IN_DELETE_SELF` is the one way
back; the kernel sends it only once the last reference to the directory
goes, and a directory made anew while anything holds the old one (a
working directory, an open descriptor, a mount whose root it is, a socket
bound in it) goes unseen for as long as it is held. It was not this red:
the old directory's end was heard.
**Consequence:** no file is watched to start the session. The compositor
starts the session's target itself once it serves, as its session's
display server, as its end stops the graphical session. Amended
2026-12-25: once it serves and its first frame after the mode set is on
every monitor on -- the apps, started together the moment it served, took
the processors from that frame and kept a mode set's black on the screen
for 650 ms on a loaded machine of two (block shellinimage's trace) --, at
once where no monitor is on or it is away from the front
(`atomos_compositor::starting`). The shell's parts still start at its
`READY=1`; the way not taken, them too behind that frame and `READY=1`
with them, revealed the session later, a median of 1.46 s from the mode
set on the VGA machine in five loaded runs against 1.13 s in ten, and held a
restarted compositor's unit from active past the acceptance's bound in
four of five. `atomos-desktop.path` and the person's
path unit kind are gone. The machine's other path units, the threat
feeds' loaders (`/run/atomos-feeds/changed`, `/run/atomos-feeds/listed`),
are watched by the system's manager as root, whom no directory refuses,
in a runtime directory kept until the machine stops
(`RuntimeDirectoryPreserve=yes`), never made anew: neither way reaches
them.
**For whoever writes a path unit:** a path unit of a person's service
manager must not watch below a directory that root makes anew and hands
to the person; nor any path unit below a directory that is made anew
while something may hold the old one.
**systemd 263 does not close it** (its `src/core/path.c`,
`path_spec_watch`, read in the systemd263 lane's source): a parent
component is still watched with `IN_MOVE_SELF|IN_DELETE_SELF|IN_CREATE|IN_MOVED_TO`
and no `IN_ATTRIB`, `EACCES` is still taken quietly as a watch not yet
complete, and the parent is still lowered to `IN_MOVE_SELF` once the
child is watched.

## Setup

- **The image:** the desktop acceptance's machine, built from
  `refs/lanes/foldtrain5-0556df6338` (develop cdf07dda3a and foldtrain5's
  line) without the mend: systemd 257.13-1~deb13u1, Linux
  6.12.122+deb13-amd64, in QEMU on atomos-build3, run
  [as a QEMU test is run](README.md#running-a-records-commands). A
  scratch copy of the test logged ada out and in eight more times after
  its first logout, and in the first round whose apps were not all active
  within 20 s had root read the person's manager's inotify watches
  (`/proc/<pid>/fdinfo`), the inodes of `/`, `/run` and
  `/run/atomos-desktop`, every mount and descriptor naming the directory,
  the Unix sockets bound there, and the journal of the manager and of PID
  1 since the logout.
- **The probe:** atomos-build11, systemd 257.13 (the image's), a slot
  user's own service manager, `systemd-run --user` with
  `--path-property=PathExists=<socket>` and a one-shot service that stays
  active, in a directory under the user's runtime directory (tmpfs, as
  `/run`). A round: the directory made and the socket bound, the unit
  triggered; the socket unlinked and the service stopped (the unit waits,
  watching the directory); the directory removed, made anew 0.35 s later,
  the socket bound in it 0.25 s after that; then up to 8 s for the unit to
  trigger again. Six rounds as they are, six with a process whose working
  directory is the old directory, started before the removal and ended
  after the 8 s. The program is
  [probe.py](0364-a-path-unit-misses-a-socket-in-a-directory-made-anew/probe.py).

## Results

**The image (red in the first extra round, 2026-12-24 23:4x):** the
manager, pid 616, held the path unit's inotify instance with exactly two
watches:

| wd | inode | device | mask | what |
|---|---|---|---|---|
| 2 | 1 | 0x1c (`/run`, 0:28) | `0xd80` | `IN_CREATE`, `IN_MOVED_TO`, `IN_DELETE_SELF`, `IN_MOVE_SELF` |
| 1 | 2 | 0x19 (`/`, 0:25) | `0x800` | `IN_MOVE_SELF` |

`/run/atomos-desktop` stood as inode 0x86b, ada's, mode 0700, with the new
compositor's socket bound in it and served for 20 s. systemd's
`path_spec_watch` lays the full mask on the deepest component it can
watch and lowers its parent to `IN_MOVE_SELF` as soon as the next one is
watched: `/run` at `0xd80` and no watch on the directory is the state of a
watch whose next step failed, `ENOENT` or `EACCES`. `ENOENT` is ruled out,
for `/run`'s watch was in place before the directory came (the old one's
end had been heard), and its `IN_CREATE` makes the unit watch again; the
directory then existed, so the step that failed was refused. The
manager's journal ends with `atomos-desktop.path: Changed running ->
waiting` at the logout, as in QA's capture. Nothing else held the old
directory: no process's descriptor or working directory named it, and
the one mount of it was the new compositor's own namespace's.

**The probe:**

| round | triggered again | after the holder ended |
|---|---|---|
| as they are, 6 | 6, within 59 to 84 ms | -- |
| the old directory held, 6 | 0 within 8 s | 6, within 58 to 92 ms |

## Evidence

The probe,
[probe.py](0364-a-path-unit-misses-a-socket-in-a-directory-made-anew/probe.py),
is the lab's as it ran, with the repository's licence line added; it ran
as a slot user on atomos-build11 as
`python3 -I docs/measurements/0364-a-path-unit-misses-a-socket-in-a-directory-made-anew/probe.py 6`.
The logs are not in the repository, for they name the account they ran
under: `diag2.log` (the image's run, its `DIAG` lines; 141,095 bytes,
SHA-256 `2c708777709bd30a3163f26ec532d3867227fe3a8bff943f3ad252cf658f233b`),
`diag1.log` (a green run of the same tree: the unit triggered 1.0 s after
the second compositor served; 159,928 bytes, SHA-256
`ca644221f0e46e02fa2e806210a26cf62ea69575dd618602e4d0a23011fb8c66`) and
the probe's log (12,716 bytes, SHA-256
`eba52dd0aea79bf295597a1bc4cb093faa91a1c093b6b9966265eaf03351a3c2`).
Nor are the run's captures (1.8 MiB) and QA's captures
(`train5-desktop-second-login`, 344 KiB, and
`atomos-foldtrain3-qemu-20261224T221859-1717199`, 2.8 MiB).
