# 0255 -- The journal is sealed from the trusted clock on, and no sealed file is reopened

**Date:** 2026-12-22 · **Status:** accepted 2026-12-22; `SplitMode=none`
the owner's decision of 2026-12-22 (Q-557); the §12b case the
coordinator's grant of 2026-12-22, on the question this block raised, not
the owner's; built (roadmap M4.93) · **Amends:** decision 0083 (where the
sealing key is read), decision 0095 (what `atomos journal verify` says of a
file with no seal) · **Paragraphs:** §12b, §12d

## Context

A machine whose journal is sealed (Q-439, decision 0083) failed
`journalctl --verify --verify-key` on two kinds of file, at every boot.
Measured on Debian 13's systemd 257 (257.13-1~deb13u1) in QEMU, with the
key made at the first start, and read back in systemd's own source
(`journal-file.c`, `journal-authenticate.c`, `journal-verify.c`,
`journald-server.c`, v257 and main):

1. **The flush copies without tags.** At boot journald writes to
   `/run/log/journal` until `systemd-journal-flush.service` moves it to
   `/var/log/journal`. The copy (`journal_file_copy_entry`, through
   `append_entry_internal`) writes no tag objects, while the sealed file it
   copies into has begun its tag sequence at the key's current epoch. Every
   copied entry older than the file's first tag fails: `Older entry after
   newer tag (1797908576674340 < 1797908580000000)` on a machine's first
   file; and on a key made long before, `tag/entry realtime timestamp out
   of synchronization (1797909078312500 >= 1797909060000000)` on the file
   begun at the flush. The key's age does not matter -- a file set aside
   unsealed in the same run passes -- the copy does.
2. **A sealed file closed cleanly is reopened at the next boot.** journald
   writes the final tag when it closes a file, and the tag for the same
   epoch again when it appends to it after the next boot: `Epoch sequence
   not continuous (5 vs 5)`. A reboot with nothing else done breaks the
   file.
3. **The flush cannot wait for a trusted clock.** Debian orders
   `systemd-journal-flush.service` before `systemd-tmpfiles-setup.service`
   and so before `sysinit.target`; ordering it after `time-sync.target`, as
   asked first, is a cycle that systemd breaks by deleting a job:
   `chrony.service: Job systemd-tmpfiles-setup.service/start deleted to
   break ordering cycle starting with chrony.service/start`
   (`systemd-analyze verify`, chrony-wait as the target's provider). And a
   key made at installation cannot help (1), nor `journalctl --rotate`
   after the flush help (2): the tagless copy precedes the rotation, and
   the reopen happens at the next boot's flush, before anything else runs.

4. **A file put away is sealed a second time if journald closes it too
   soon.** systemd writes a file's final tag as it rotates it
   (`journal_file_rotate`) and again as it closes it
   (`journal_file_offline_close`). The second fails harmlessly once the
   thread archiving the file has marked it `ARCHIVED`, but succeeds -- a
   second tag of the same epoch -- when the close is forced while that
   thread is still in its first `fsync`: journald exiting, the next
   rotation, or the opening of any journal file. Measured with journald's
   own debug lines ("Writing tag 11 for epoch 18", then "Writing tag 12
   for epoch 18") in the oracle's namespace, `Epoch sequence not
   continuous (17 vs 17)`, and on the booted prototype when journald was
   restarted right after the rotation (`12 vs 12`); systemd main is the
   same.
5. **A user's file shares the sealing state, and fails.** journald seals
   each user's file too, and every file maps the one `fss` state
   (`MAP_SHARED`; in main too, one `JournalAuthContext` a file, each
   mapping the same file): while a user's file is idle the system's file
   evolves the state, and the user's next tag no longer matches what it
   sealed. Measured on 2026-12-22 on a booted sealed machine: uid 1000
   writing through `systemd-cat`, idle for five epochs while the system's
   file was written, then again -- `journalctl --verify --verify-key` fails
   `user-1000.journal`, before and after it is put away, with `Tag failed
   verification`; every system file passes. No setting of journald's,
   v257 or main, seals a user's file apart or leaves it unsealed (`Seal=`
   holds for every file), and a namespace of journald's reads the same
   key. Capture: `journalseal-captures/qemu-users.log` of the block; the
   source: v257 `journal-authenticate.c` `journal_file_fss_load`, main
   `src/shared/journal-authenticate.c` lines 103 and 147, both `mmap(...,
   MAP_SHARED, ...)` of `/var/log/journal/<machine-id>/fss`.

What systemd offers: journald seals a file it **begins** if and only if it
can load the sealing key then (`seal = JOURNAL_SEAL &&
journal_file_fss_load(f) >= 0`, read once per file), never one it reopens
unsealed; and it begins a file on `journalctl --rotate`, which its varlink
socket answers to root alone (`SD_VARLINK_SERVER_ROOT_ONLY`).

## Decision

**journald seals from the moment the clock is trusted, and every file it
seals it begins.** The link journald reads the key through,
`/var/log/journal/<machine-id>/fss`, leads to the key by way of a second
link, `/run/atomos-journal-sealing/fss`, that exists only while the unit
`atomos-journal-sealed.service` presents it:

- **At boot the key is not there.** journald begins the boot's file and
  copies `/run`'s entries into it unsealed: a tagless copy is what an
  unsealed file is.
- **After `time-sync.target`** the unit makes the link, has journald flush
  (`journalctl --flush`, which brings a journal left in memory onto the
  pool should the boot's flush have failed) and begin a file
  (`journalctl --rotate`): that file and each one after it is sealed,
  from an epoch that is not in the future, with no entry older than its
  first tag.
- **Before the machine stops** -- and before journald stops, the unit being
  part of it -- the unit takes the link away and has journald begin a file
  again: the sealed file is closed with its final tag and never reopened;
  the boot's tail goes into an unsealed file, which the next boot's
  journald reopens harmlessly. Then it has journald sync its files
  (`journalctl --sync`), which waits for the new file's own archiving
  `fsync` and so lets the sealed file's archiving finish before journald
  may stop -- (4) closed in every run measured, though systemd guarantees
  no order between the two threads.
- **The unit says each end in the sealed file.** After its rotation it
  logs a line of its own, *the journal's sealing key is presented*; as it
  stops, before it takes the link away, another, *the key is withdrawn
  next*, and has journald write it (`journalctl --sync`, which waits for
  what the unit's output has queued). Both are written while the key is
  there, so both are sealed, and journald records them under the unit's
  name (`_SYSTEMD_UNIT`, a field journald sets and a process cannot).
- **The key is made after `time-sync.target` too**, in
  `atomos-journal-seal.service`, so that its epoch 0 is never ahead of the
  clock; `atomos-keyring escrow` links the journal's `fss` to the presented
  path, never to the key itself.

**Each boot so leaves one unsealed file**: the shutdown's tail and the
boot's head until the clock was trusted. What `atomos journal verify` says
of it is decision 0095's, as amended: a file with no seal beside its
boots' sealed spans is a boundary and verified for what it is -- intact,
not sealed -- where the span holds, sealed, the unit's line of its side:
the start of the boot's sealing for entries before the span, the end for
entries after it. Where it does not, the sealed files that held that line
are missing -- an intruder deleted them and wrote a file with no seal in
their place, or the copy left them out -- and the copy fails (exit 4). A
file inside a sealed span, or holding a boot no sealed file of the copy
holds, is a pause in the seal, and the verification is incomplete
(exit 3). Each side asks for its own line, not both at once: the boot
still running has logged no end yet, and a boot that lost power never
does -- neither is a deletion.

**One file for everybody** (`SplitMode=none` wherever `Seal=yes`, the
owner's decision of 2026-12-22, Q-557: administrators alone read the
journal, provided it breaks nothing -- below -- and no program of atomos's
hands people their entries in its place): journald keeps no file of a person's, so
(5) cannot arise and no rotation puts away a person's file after the
machine's. **The cost, plainly: a person without administration reads none
of their own entries.** Only root and the administrators -- the groups
`adm` and `systemd-journal`, as atomos grants them -- read the journal of
a sealed machine. The claim `journal:one_file` holds the running machine to
it.

What it changes, and what it does not:

- **System services are unaffected.** Their entries -- root's, every
  system account's below uid 1000, every user of the moment's
  (`DynamicUser=`) and `nobody`'s -- go into the machine's file under
  either setting (`uid_for_system_journal`).
- **Only the entries of people's accounts move:** those of uid 1000 and
  above, which `SplitMode=uid` would keep in `user-<uid>.journal`, go into
  the one sealed file with the rest. Nothing is dropped; `_UID` still names
  whose they are.
- **A person without administration sees none of their own lines:**
  `journalctl --user` shows nothing, and `systemctl --user status` shows a
  unit's state without its log lines. Root and the groups `adm` and
  `systemd-journal` see everything, as before.
- **Nothing functional breaks:** no program of atomos's reads a person's
  own file -- the journal's shipper (decision 0122) reads every file of the
  directory and tells a person's entry by its `_UID`, never by its file, so
  one file ships the same entries -- and no image carries
  `systemd-coredump`, whose `coredumpctl` would list a person's own crashes
  from the journal.

**Root reaches journald's socket, and that alone** (§12b's new case, the
coordinator's grant of 2026-12-22): a unit of root's that runs to its end may reach
exactly one named local socket of a system daemon whose interface restricts
the operation to root, as journald's varlink does in 257. Its `/run` is an
empty directory of its own with that socket bound in read-only beside its
own runtime directory, its network a namespace of its own, `AF_UNIX` its
one family, and the rest of the baseline whole. The sockets are a closed
list in the unit module (`DaemonSocket`); a second use names its socket
there or is refused.

**The trust signal is `time-sync.target`**, which the time service pulls
in and reaches once it has first set the clock. The time service atomos
ships today is chrony (the time module), and the standard way to that
target with chrony is Debian's own `chrony-wait.service`: it runs `chronyc
waitsync`, orders itself before `time-sync.target` and pulls it in. The
time module enables it. Its packaged command asks chrony over UDP on
`127.0.0.1`, which atomos's `cmdport 0` closes, as a dynamic account that
may not open chrony's Unix socket; a drop-in has it ask over that socket
as `_chrony`, who may, confined to it. (`systemd-time-wait-sync` ships only
with `systemd-timesyncd`, which conflicts with chrony.) It goes with chrony:
the time service that replaces it (roadmap M5.133) provides
`time-sync.target` itself. Both sealing units are ordered after the target
and never pull it in: systemd.special leaves that to the service that
synchronises the clock.

**What the seal rests on, and its limits until a time service provides
the target with that guarantee:**

- **The wait is bounded.** `chrony-wait` gives up after three minutes, as
  Debian's unit does; a machine that reaches no server in that time
  reaches `time-sync.target` all the same, and the seal begins on the clock
  it has. That boot's sealed files are proved; their times are as right as
  the clock was. The acceptance test holds each boot to a wait that
  succeeded.
- **The clock must only be slewed once it has been set.** journald seals
  each epoch with the key's state for it, and the state only moves forward
  (decision 0083): a clock stepped back after sealing began writes entries
  older than the newest tag, which journald answers by beginning a new
  file, sealed under the state already past them -- and that file fails,
  `Older entry after newer tag`. The failure is caught, not accepted: the
  acceptance test steps the clock back ten minutes on a sealed machine, and
  both journalctl and `atomos journal verify` fail the file (exit 4). The
  owner's rule -- after the first synchronisation the time service only
  slews -- is what keeps it from happening; the amendment of decision 0207
  that says so belongs to the time-service block (feat/ntpd, not on
  develop), and this decision depends on it. chrony as shipped steps in its
  first three updates (`makestep 1 3`), so until then a step in the second
  or third update, after `chrony-wait` let the seal begin, is possible and
  would be found so.

## Alternatives not taken

- **A drop-in on Debian's flush unit** making the key before it: every file
  the flush writes into is then sealed from a clock that may be wrong, and
  a boot whose clock is set back fails at the first tag after it. It needs
  no new case of §12b, and buys that with a seal that breaks on a wrong
  clock.
- **Ordering the flush after the trusted clock:** the cycle of (3).
- **A patched or rebuilt systemd, or an upstream report:** the owner's
  constraint. (1)-(3) need none -- what journald does with a key that is
  there and one that is not is all of it; (4) is a defect of systemd's own,
  narrowed here by its own `--sync`, which a fix upstream -- the final tag
  written once -- would close.
- **Keeping a file for each person**, refuted one way after another, each
  measured or read in the source: no setting of journald's (v257 and main
  have the same `Journal.*` options) seals a person's file apart or leaves
  it unsealed -- `Seal=` holds for every file, and the rotation seals a
  person's file as the machine's; newer systemd shares the state the same
  way (above), and no commit since v257 changes it; a namespace of
  journald's reads the same hard-coded key path, and people's sessions log
  to the default namespace anyway; `journalctl --verify` tolerates no gap
  -- each tag must be the epoch after the last (`journal-verify.c` line
  1137) -- and the measured failure is a seal that no longer matches; and
  sealing only machines nobody logs in to leaves almost none, since an
  administrator's own login opens a file of a person's. A program of
  atomos's that hands people their entries was rejected by the owner as a
  way around the setting.
- **Deleting or repairing unsealed files:** the seal is evidence; a file
  taken away is a gap nobody can account for.

## Consequences

- The claim `journal:sealed` asks the link chain, the key's owner and
  mode, the escrow, and that the file journald writes now is sealed; that
  the sealed files verify across boots is asked off the machine, with the
  escrowed key, by the acceptance test: three reboots with the clock set
  wrong at boot, each waiting for `chrony-wait` as shipped and every step
  chrony made coming before the key was presented, every file
  verifying and every file with no seal beside its boot's start or end
  line; a byte flipped in an old sealed file failing; the sealed files
  taken out of a copy, the files with no seal left in front of the one
  still written, failing as unmarked edges; and the clock stepped back,
  failing.
- A machine stopped without its units (`systemctl reboot --force`) has
  journald close its sealed file cleanly without the unit's rotation. At
  the next boot journald cannot open that file without the key and stays
  in memory; once the unit presents the key, its flush moves every entry
  onto the pool -- nothing is lost -- into that file, which then fails at
  the epoch it repeats: what a forced stop leaves is said, not hidden. A
  power loss leaves the file unclean, which journald sets aside
  (`.journal~`) and does not reopen.
- **Deleting the sealed files at a pause is not found by the markers.**
  journald restarted in a boot leaves a start line in the sealed file after
  the pause; delete the sealed files before it and keep the files with no
  seal, and what is left still holds a start line for the entries before
  the span. The pause itself still leaves the copy incomplete (exit 3),
  and a gap in the sequence numbers is said under *Gaps* where nothing
  fills it. The complete answer numbers the lines -- each start naming the
  presentations before it in the boot, and the next boot's first naming
  the previous boot's last -- so that a missing one is counted; it is not
  built.
- A file journald puts away of its own accord -- grown past its size, or a
  month old -- is closed later, as its archiving has finished, unless
  journald opens or rotates another file within that `fsync`: (4) is
  narrowed there, not excluded.
- `systemctl stop systemd-journald` stops the presenting unit with it (it
  is `PartOf` journald): the key is withdrawn and the sealed file put away
  as at a shutdown. The journald the next message starts through its
  socket does not start the unit again, so the journal stays unsealed
  until the next boot or `systemctl start atomos-journal-sealed.service`.
  Those entries lie after the boot's sealed span, so the verifier reads
  them as the boot's end -- the stop logged the end line -- the limit a key
  withdrawn late in a boot already names. A restart is carried to the unit and seals again at once.
- The presenting unit is wanted by `multi-user.target`, which systemd
  orders after what it wants: a boot reaches `multi-user.target` only when
  the clock is trusted or `chrony-wait`'s bounded wait ends. Services start
  as before; what waits is the target and what is ordered after it. Wanted
  by `time-sync.target` instead, the unit would be ordered before what it
  is ordered after -- a cycle.
