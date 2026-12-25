# 0295 -- The journal kept for its days by the clock as the time service set it

**Date:** 2026-12-22 · **Status:** accepted 2026-12-22 by the coordinator's
ruling of about 19:56 ("retention counts under a true clock; where
journald supports none, one unit of ours in place of `MaxRetentionSec=`,
never both"), the mechanism and its placement the builder's within it
(block journalclockstep); amended 2026-12-23 by the coordinator's rulings
on its reviews -- a boot never set dated by the record that follows it,
kept longer and never removed early; a clock not set holding the journal,
warned of and never repaired by itself; a file written for a tenth of the
days at most · **Amends:** the `journal` module's
`MaxRetentionSec=` from `journal.keep`
([Q-136](../QUESTIONS.md#settled), amended 2026-12-20); [decision
0207](0207-the-time-service.md)'s roles, a sixth: `retain-journal` ·
**Keeps:** what `journal.keep` promises ([decision
0100](0100-no-implicit-choices.md), [Q-518](../QUESTIONS.md#settled)) --
an entry is gone once its days have passed, at most a tenth of them later
-- and [decision 0160](0160-three-retention-classes.md)'s classes, which it
serves · **Row:** M7.56 · **Paragraphs:** §6a, §11b, §12b

## Context

A machine whose clock starts wrong -- a dead battery, a virtual machine
with no clock of its host's, or a clock systemd raised only to the date of
its own build -- runs until the time service steps it, once, before it
first sets it (decision 0207). journald stamps every entry by the clock as
it reads at that moment, so the boot's first entries carry that wrong
time. Measured on 2026-12-22 with systemd 257.13, a machine started a year
behind and stepped forward by 253 days at 18.2 s (the clocked QEMU test,
journald's own debug output, sealing off so that it was not drowned):

1. at the first entry after the step, journald found its active file's
   oldest entry older than `MaxFileSec=` (one month by default) and
   archived the file (`journal_file_rotate_suggested`);
2. its vacuum (`journal_directory_vacuum`) then removed every archive
   whose oldest entry was stamped more than `MaxRetentionSec=` ago --
   ninety days, from `journal.keep` -- at once: the kernel's lines and the
   boot's first units. Its own words: "Deleted archived journal
   .../system@...-0000000000000001-00064f5c9f2cfbb5.journal (3.1M)".

With sealing on, the same moment also archived the file because the
forward-secure seal wrote one tag for each of the 364 491 epochs the step
skipped, until the file was full ("Suppressing rotation ... Giving up" is
that, not the cause); the coordinator's ruling of 2026-12-22 about 21:54
turns sealing off until the sealer (03-sealer) owns it.

Nothing in journald knows a clock was stepped: `MaxRetentionSec=` judges
an archive by its oldest stamp, and flushing the journal to the pool only
once the clock is set changes nothing -- journald copies each entry with
its stamps (`journal_file_copy_entry`). A boot's beginning is exactly what
an investigation of why its clock was wrong needs.

## Decision

**journald keeps nothing by age (`MaxRetentionSec=0`); `atomos-time
retain-journal` keeps the journal for `journal.keep` days by the clock as
the time service set it.** A oneshot unit,
`atomos-time-retain-journal.service`, runs hourly from its timer, as root
with no capability (`Root::JournalRetention`: journald's directories are
root's, and it removes files there and reads every one of them), no
network and no devices, writing only journald's two directories.

**How a file is dated: by its newest entry.** A file is removed once its
newest entry has passed its days, so that no entry goes before its own
days have passed; and journald writes a file for a tenth of the days at
most (`MaxFileSec=`, below), so that none outlives them by more than that
tenth. journald stamps every entry twice: by the wall clock, and by the
boot's monotonic clock, which no step moves; and numbers it in its
sequence, which goes on from boot to boot (measured on systemd 257.13: one
`seqnum_id` across three boots of a persistent journal). The steerer says
each step it makes and each state of the clock it is told in the journal,
one entry each (`atomos_time::record`): of the journal's message
`clock-stepped`, the step in its field `ATOMOS_STEP_NANOSECONDS`, and of
`clock-status-set`, the state in its field `ATOMOS_CLOCK_STATUS` (decision
0256 as amended 2026-12-25: every entry an instance of a message, its
datum read by field).
journald gives each entry the unit it came from (`_SYSTEMD_UNIT=`), which no
process outside that unit can set, so the retention takes as records only
the lines of `atomos-time-steer.service`, found through the files' own data
hash tables (`atomos_journal::reader`). Each step, and the first state of a
boot that says it synchronised, carries the offset between the two clocks
from that moment on -- the clock as the time service set it -- and is
itself stamped by that clock. One rule follows, an entry dated at its
moment or later, never earlier:

- an entry of a boot so recorded, stamped earlier, by its monotonic stamp,
  than one of those records is dated by its monotonic stamp and the offset
  of the first record after it. Where the clock was stepped between, that
  is the clock as the step set it; where it was not, the entry's own
  wall-clock stamp, the offsets being one. A line of the kernel's that
  journald read after the step, stamped by the clock as it read then, is
  dated by that stamp too. The step's own line is not needed: where
  journald lost it, the state the steerer was told seconds later dates
  every entry before it alike;
- an entry after a boot's last such record is dated by its stamp: the
  clock was set, and nothing changed it after;
- the one thing the monotonic clock does not count is a suspend: an entry
  before a suspend and before the record is dated later by the suspend --
  kept longer, never removed early;
- an entry of a boot no record says was set -- its clock never set while
  it ran -- is dated by the first record that follows it in its sequence,
  of whichever later boot: it was written before that record, and nothing
  tells how long before. Where none follows yet, it is not dated, and its
  file waits (below). A file a boot never set began and a set boot
  continued is dated by its newest entry like any other.

A record read twice -- from memory and from the pool, which journald
copies it to -- says the same moment and offset, and changes nothing.

**What is removed.** Every archived file -- journald's archives and the
files it put aside as damaged -- whose newest entry was written more than
`journal.keep` days ago by that dating, oldest first. A file is put away
where its name holds journald's `@` -- journald renames a file before it
marks it archived, so one renamed and never closed is put away too. An
active file is journald's, which archives it after `MaxFileSec=` -- but
only when it next writes to it: the file of a person who no longer logs
in stays active. Such a file of an earlier boot than the running one, its
newest entry past its days, is named with what archives it (`journalctl
--rotate`) and never removed, as journald may still write to it. A file
that cannot be read is said and never dated by the moment its name says
-- a stamp of the clock journald had then, perhaps a wrong one, and the
cause perhaps passing (`EMFILE`, `EIO`, a permission). One that could not
be opened is kept, under every dating. One that is damaged -- not as
journald's format says -- is dated only by a bound the time service set:
journald numbers one sequence across all its files, a person's and the
system's alike, and begins a file of one kind where the one before it
ended, so the first record of the steerer's at or after the head of the
next file of its kind in the same directory -- its archive's name
`<kind>@<sequence>-<number>-<stamp>.journal`, or an active file's header
-- was written after every entry of the damaged one, and dates it. Until
such a record comes, and where journald put the file aside without a
sequence in its name (`<kind>@<moment>-<random>.journal~`), it is kept,
and named with why where its name says its days have passed. What bounds
the room such files take is journald's own share (`SystemMaxUse=`), which
removes the oldest of its files itself. Both of journald's directories, the pool's and memory's,
are read before either is judged, so that a record in one dates the files
of the other; where the journal is kept on a pool, the pool's directory
missing is warned of. Every removal is said, with the moment its newest
entry was written and how that moment was known.

**Judged by a clock read once it is set** (the security review of
2026-12-23). The moment a round judges by is read only after the clock is
known set -- the running boot recorded set, or the kernel's mark -- never
before, so that a step between could not leave it judging by a clock that
was too late. Before every removal the wall clock is read again beside the
monotonic one: where the two moved apart by more than a slew can move them
(the kernel's at most 500 parts per million, allowed twice that, and a
millisecond for the reads), the clock was stepped since the judgement, and
nothing more is removed in that round, which says so -- the timer comes
again within the hour and judges by the clock as it is then.

**A file per tenth of the days.** journald begins a new file after
`MaxFileSec=`, written as the smaller of its own month and a tenth of
`journal.keep` -- 2.4 hours for a day, 16.8 hours for a week, nine days
for the ninety atomos recommends; never under the hour the ruling set as
the floor, as the days are whole. So an entry is kept for its days and at
most a tenth more, and a file mixing a boot's start with an earlier boot's
end spans no more than that tenth. The days then need about eleven files
in each journal (the system's, and each person's, `SplitMode=uid`), where
a month's file needed one or two; journald's own count of files, a hundred
for the whole directory by default, would remove files by their count
before their days on a machine with more than eight people's journals, so
the module writes `SystemMaxFiles=` and `RuntimeMaxFiles=` as the files
the days need in a hundred journals (1 100 for any keep up to 304 days). The room the journal
takes stays journald's share of its filesystem (`SystemMaxUse=`, a tenth
and at most 4 GiB), which bounds every other rule here.

**Judged only by a set clock; what cannot be judged, held and said.** What
keeps the machine's clock decides (`atomos-time retain-journal DAYS
steered|unsettable`, the module's choice by
`atomos_config::schema::time::settable`):

- where the time service's steerer keeps it, the retention judges once the
  boot that writes the journal now was recorded set (the newest entry of
  the active `system.journal` -- memory's where journald still writes
  there, made anew each boot -- is of a boot with a record above), or else
  the kernel marks the clock synchronised. Each run says how the running
  boot's clock was set -- stepped by how much, or found right -- or that
  no record says so yet, or that no running boot could be named -- it is
  taken only from the last directory that holds a `system.journal`, and
  where that file cannot be read, from none, never from an earlier
  boot's. The
  steerer grants no step after the clock is set, so every later stamp lies
  on the line `now` lies on; and a machine offline for longer than the
  kernel holds its clock synchronised -- about half an hour -- still
  removes what has passed its days;
- where nothing can set it (`settable` false), by the stamps and the clock
  as it runs, the only one the machine will ever have.

A clock not yet set judges nothing; a file the records cannot date yet
waits, and is named also where its stamps lie after the set clock (a clock
that was ahead, whose stamps would never say its days passed). Neither is
ever removed by its stamps, and neither is silent
(the coordinator's ruling of 2026-12-23, detect and warn, never repair by
itself): where the stamps say such files have passed their days, the run
names each, says the bytes they take, that journald's share bounds them so
the hold can never fill the pool, and what to do -- let the machine reach
a time server or its hypervisor's clock; or, for a file no record dates,
wait for a later boot's record or remove it by hand knowing when it was
written -- at the journal's warning level, and ends with its own exit code
(4), so that the unit is failed where a failed unit is looked for and
`journal:keep` fails until it is resolved.

**In ordinary running nothing changes but the bound.** With no step, every
date is the stamp: an entry is gone once `journal.keep` days have passed,
within the hour and at most a tenth of the days later.

**Placed in `atomos-time`.** The writer of the records and their reader
are one crate (`record.rs` holds the words once), every image carries the
program, and the role is decision 0207's sixth beside `check` and
`status`: the time service vouches for which stamps are true. The
sealer (03-sealer, ownsealer R7) is to own the journal's whole lifetime
later; it takes this role's reading over with the rest.

**Held by** the `journal:keep` claim, now level 3: journald's
`MaxRetentionSec=` reads 0, the unit runs `atomos-time retain-journal`
with `journal.keep`'s days, its timer is active, and its last run ended
well -- so a unit that cannot remove a file, or holds one its stamps say
has passed its days, fails the claim; broken by journald told to keep the
days itself. The clocked QEMU tests boot a machine a year behind and one
days ahead, and check that the boot's first line, the kernel's, survives
the step; that the build's unit, its days changed by a drop-in in `/run`,
keeps the journal of a boot the time service set on 2026-12-01
(`atomos_testkit::stepped::SET`, in journald's format, its record in it)
for as many days as it is old and thirty more, removes it -- and nothing of the boot -- when told one
day, says the running boot's clock was stepped by the step the steerer
made, and ends well; and that `journalctl --verify` passes after it.

## Alternatives

- **Time set before journalling persistently, the records held until
  then.** Refuted from systemd's source: the flush copies each entry with
  its stamps, so the archive is as old on the pool as in `/run`, and the
  vacuum removes it the same; and a machine that never reaches a server
  would hold its journal in memory for ever.
- **Retention by size alone.** Keeps the boot's beginning, but no longer
  keeps `journal.keep`'s promise: data that must be gone after N days
  could stay for years on a quiet machine. A silent change of what the
  owner set (decision 0100); the last choice, not taken.
- **Retention counted from archiving.** The coordinator's ruling read
  literally: an archive's days counted from when journald archived it.
  Every entry would then live up to `MaxFileSec=` longer than
  `journal.keep` days, the month by which a file was archived -- a silent
  extension of a month on a keep of a week.
- **A file dated by its oldest entry**, as journald dates one. Removes the
  newest entries of a file up to its span early -- with a month's files
  and a week's keep, yesterday's entries with the month's -- and a file
  that holds a boot's start behind an earlier boot's end goes with that
  earlier boot. Dated by the newest, nothing goes early, and the tenth
  bounds how long anything stays.
- **A boot never set dated by its stamps**, as journald dates it (this
  decision's first form). An offline boot with a dead battery, its lines
  stamped at the build's date, was removed at the first run after the next
  boot set the clock: the loss this decision ends, one boot later.
- **A program of its own** (`atomos-journal-retention`): the same work,
  with the step's records read by a crate that does not write them, and a
  sixth program delivered to every image. Not taken.
- **Never remove anything of the running boot** (the withdrawn brief
  05-journalretention): breaks the days on a machine that runs for longer
  than `journal.keep` without a reboot, the ordinary case for a server.

## Consequences

- The boot's beginning, the kernel's lines and the step's own record
  survive a step of any size; entries really older than `journal.keep`
  still go, within the hour and at most a tenth of the days later.
- **Kept longer, never removed early** (the extension, named): an entry
  lives its days and up to a tenth more, by its file's span; a boot never
  set lives until the first record after it in its sequence has passed its
  days, however long before that record it was written; a suspend before
  the clock was set dates the entries before it later by the suspend. A
  file nothing dates yet -- a boot never set, with no record after it -- is
  held until one comes, and said every hour while its stamps say its days
  have passed.
- **The cost of a file per tenth**: about eleven files per journal where a
  month's file was one or two -- each archive at least journald's first
  allocation, 8 MiB of length; on the pool, compressed, measured on the
  clocked test's machine of 2026-12-23 two minutes after its boot: 269 KiB
  for the archive that held the boot, 81 KiB for the active system file,
  41 KiB for an idle user's file -- and `SystemMaxFiles=` raised to match
  (above). For a keep of a week a file spans 60480 s, for a day 8640 s:
  either way eleven files of a journal, 88 MiB of length and, idle, about
  0.5 to 0.9 MiB on the pool (eleven of the measured 41 to 81 KiB). That is
  far inside journald's own bounds: its size share (a tenth of the file
  system, at most 4 GiB) counts the blocks on the pool, not the length, and
  its file count, 100 by default, is raised to 100 per file of the days
  (1100 for both keeps); a busy machine's entries are the same bytes in
  more files. In memory (`Storage=volatile`, 64 MiB), the
  share is reached long before the days on a busy machine either way: there
  journald's size rule removes the oldest first, as before.
- A machine nothing can set the clock of is judged by the clock as it
  runs, which systemd raises at boot to its image's build date where it
  is earlier: after an update to a newer image, files of earlier boots are
  judged by a clock moved forward by the gap between the builds, as
  journald judged them. Nothing truer exists on such a machine.
- A machine that serves time was kept by chrony until the server slice
  (M5.155, decision 0207's amendment 5), and its boots judged by their
  stamps; since that slice the time service's steerer keeps every clock,
  so such a machine is `steered` like any other, and the word `served`
  and its keeper are gone (2026-12-23, fold of the time blocks onto
  line K).
- A clock that is never set, on a machine something could set it on --
  a hypervisor other than KVM with no server reachable, or servers
  firewalled -- holds the whole journal, bounded by journald's share, with
  the warning, the unit's failure and the failing claim every hour, until
  someone acts. Removing by the stamps instead would be repairing by itself
  what only a person can judge.
- journald stopped sealing (`Seal=no`, Q-439 as amended 2026-12-22): the
  sealed run of 2026-12-22 had dropped the step's own line ("Suppressing
  rotation ... Giving up", the seal's tags for the skipped epochs filling
  the file), and a step back failed the seal ("Older entry after newer
  tag"). The dating above needs no step line; atomos's own sealer (M4.123)
  has to hold a step both ways.
- journald's own guard of its share of the disk (`SystemMaxUse=`,
  `SystemKeepFree=`) still removes the oldest archives when the disk
  fills; that is size, and stays.

> **Amended 2026-12-24** (retentionclasses, laid on this decision by the
> fold of line K; [decision 0160](0160-three-retention-classes.md) as
> built, [decision 0100](0100-no-implicit-choices.md) as amended
> 2026-12-23): `journal.keep` is gone. The days this decision keeps the
> journal for, `retain-journal`'s and [decision
> 0207](0207-the-time-service.md)'s sixth role's among them, are the
> security evidence's, the project's `retention.security_evidence`; every
> text the journal module and the time service write names that class.
> The mechanism stays as decided.

> **Amended 2026-12-25** (landmends; [decision 0094](0094-one-state-model.md)
> as amended the same day): journald's files are 16 MiB at most
> (`SystemMaxFileSize=16M`), so that its rotation's hash tables fit the
> journal's room on a full pool. Its most of 4 GiB is then cut into 256
> files by size alone, closed by a busy machine before their days, where
> journald's own 128 MiB made 32; the count of files counts them besides
> the files the days need in a hundred journals (`SystemMaxFiles=` and
> `RuntimeMaxFiles=`, 1 356 for any keep up to 304 days, where it was
> 1 100), so that the count still removes no file before its days.

> **Amended 2026-12-26** (journalreaders; the coordinator's ruling of
> 2026-12-26 on the brief's item 2): "which no process outside that unit
> can set" was false, and the retention no longer rests on the unit alone.
> journald takes the unit a stream's header names from any writer of
> root's whose process it can no longer read, an ended one -- systemd
> 257.13, journald-stream.c:391-394 and journald-context.c:276-293, the
> same in 263 -- and a datagram's unit from whatever process its
> credentials name, which `CAP_SYS_ADMIN` may set. A record is now a line
> of the steerer's unit that came by its stream (`_TRANSPORT=stdout`, the
> one way it says a line) from its account's number (`_UID`). The number
> journald takes from the socket's own credentials (journald-stream.c:618-635
> and :680, journald-context.c:209-213), which the kernel fills with the
> writer's user and lets only a process with the right to change its user
> (`CAP_SETUID`) set otherwise. So no process but one with that right can
> write a record; root with every right can remove the journal itself, and
> this is no wall against it. The steerer therefore runs as an account of
> its own, `atomos-time-steer`, no longer as a user of the moment, whose
> number systemd hands to the next service that starts: the account has
> the number its name leads to on every machine and in every release, which
> no other account is given (`atomos_config::accounts::NUMBERED_BY_NAME`),
> and a build where something else holds it is refused, so that an
> update never makes older boots' records count for nobody; the reader
> takes records by that number, 469, alone, and a machine whose accounts
> give the steerer another judges nothing and removes nothing. Its walls stay
> those of the baseline, which already writes every setting `DynamicUser=`
> implies. A record written before the account existed is not read: no
> compatibility before 1.0 (decision 0082).

> **Amended 2026-12-27** (train J's fold onto develop; the journal's
> catalogue, [decision 0256](0256-one-standard-of-logging-and-diagnosis.md)
> as amended 2026-12-25): the steerer says its records as entries of the
> catalogue, `clock-stepped` and `clock-status-set`, each datum in a field
> of its own, by journald's native protocol -- its unit keeps its stream,
> as its process does not end by itself. A record is now an entry of the
> steerer's unit that came by that protocol (`_TRANSPORT=journal`) from its
> account's number (`_UID`), found by its `MESSAGE_ID`. The number is
> journald's from the datagram's credentials (`SCM_CREDENTIALS`), which the
> kernel lets a process fill with another user's only where it has the
> right to change its user (`CAP_SETUID`; Linux's `scm_check_creds`), the
> same wall as the stream's; a line by the stream is no record at all.
