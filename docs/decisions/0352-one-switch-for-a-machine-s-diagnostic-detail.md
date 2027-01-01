# 0352 -- One switch for a machine's diagnostic detail: the image's `diagnostics` block, systemd's `DEBUG_INVOCATION`, a record of its own, fields of a class

**Date:** 2026-12-27 · **Status:** accepted 2026-12-24 by the owner's
voice (Nick, 2026-12-24 14:39, D-20261224-1439: logging and observation of
everything, levels set centrally for all of atomos's software, a debug mode
of the whole system, kept records that can be fetched, before his first real
use at home; the record kept on the device across restarts, no history view,
never secrets, keystrokes or a document's contents, Nick 2026-12-25 09:26,
B3); designed by the debugmode study (2026-12-24), built by the
diagnosticdetail block (roadmap M7.73) · **Builds on:**
[0256](0256-one-standard-of-logging-and-diagnosis.md),
[0122](0122-the-journal-shipped-by-atomos-node.md),
[0295](0295-the-journal-kept-by-the-clock-as-set.md) · **Amends:**
[0256](0256-one-standard-of-logging-and-diagnosis.md) (§1 the send of a
debug entry, §4 levels, §5's sentence on `SplitMode`, and its "Open": the
run-time switch withdrawn) · **Paragraphs:** §5d rule 27, §12d · measurement
[0351](../measurements/0351-what-a-debug-entry-costs.md),
[the journal module](../modules/journal.md#detail-for-a-search-the-diagnostic-record), roadmap M7.73-M7.78

## Context

Decision 0256 gave every program inside an image one way to say an entry,
at the levels somebody needs the morning after, and no debug level: no
program had lines below info, and nothing debugs by default (§12d). Its
"Open" recommended a switch at run time, as systemd's services take one,
should a component gain detail worth asking for; the coordinator recorded
"no log level per component in the project file for now" (D-20261222-2332-2).

The owner then asked for the opposite of "not now" (D-20261224-1439): a
debug mode of the whole system, set centrally, kept and fetched, before the
first real use at home -- and, the same afternoon, that the state of a
running machine is never changed by hand, not for debugging either
(D-20261224-1421): an infrastructure is tested, rolled out, and runs.
D-20261222-2332-2 is overtaken by D-20261224-1439.

The study measured what a debug line costs (measurement 0351): where its
level is off, nothing within a loop's resolution (0.2 ns, under a cycle),
`tracing`'s gate no cheaper; where it is on, 18-25 µs of journald's
processor and some 770 bytes on a disk before compression, and a send that
waited up to 2.6 ms -- more than a third of a 144 Hz frame. The block that
builds this record measured the rest (0351 §3): the wait is the sender
preempted, never journald's queue full; an entry takes 629 bytes of
journal file, 123 on ZFS under zstd and 188 under lz4.

## Decision

### 1. Levels in every build, switched by configuration

Every program is built once (D-20261223-0852-2) and carries every level; no
debug build exists. A debug line whose level is off costs a relaxed load of
one byte and a branch, and its fields are not made (§4). What only another
build can say -- sanitizers, debug assertions -- stays the test lanes'.

### 2. The switch: the image's `diagnostics` block

```yaml
diagnostics:
  debug: [everything]        # or the components: [desktop, networks, pools]
  expires: 2027-01-31
```

- **In the image file**, a build's own setting (D-20261222-2023), validated
  as every block is ([fields](../schema/fields.md)).
- **`debug`** is a list of words of a closed set: `[everything]`, or the
  components whose detail is raised. A component is the name of the section
  of the configuration that configures it, and `system`: the service
  manager, the kernel's core and every program of atomos's no section
  configures. An unknown component is refused at its line; so is a list
  naming none, one twice, or `everything` beside a component.
- **`expires`** is required: debug detail records more of what a machine's
  people do, and ends. Written as it is, never by a variable (a variable a
  command makes on each build would move it on with every one), it is
  judged where the image is built, against the build's recorded moment
  (D-20261224-1426): a day after the build's, and at most 90 days after
  it. The brief's `until` is named `expires`, the glossary's one word for
  the day something stops counting (decision 0282).
- **Absent, the machine runs at normal detail.** That is the standard, not
  a choice: `validate`'s decisions say why (decision 0100), and nobody
  writes `normal`.
- **No switch at run time.** A machine's detail changes with an image rolled
  out, never by hand on the machine (D-20261224-1421): 0256's "Open" is
  withdrawn. A raised detail changes no function, but it changes a
  machine's load and timing and how much of its people's doing is
  recorded, which is exactly a change of state.
- **The day ends the detail on the machine** (the coordinator's ruling of
  2026-12-27 on the review's finding 4, amending this point): the build
  writes the day beside the signal, and every program of atomos's says
  its normal detail from it on, one started then and one running across
  it alike (`atomos_journal::detail`). A command that reads the
  configuration after the day never refuses it -- nobody edited it, and a
  check that failed by the calendar alone would stop every command on the
  day, a test's and a rebuild's among them -- and says
  `diagnostic-detail-past-its-date` instead; a build of it is refused.
  The service manager and the foreign daemons that read the signal
  themselves stay at what the image wrote until an image without the
  block is rolled out: the day is not theirs to read.

### 3. The signal: systemd's `DEBUG_INVOCATION`

- **Our programs read systemd's own variable**, `DEBUG_INVOCATION`
  (systemd.exec(5), v257), as systemd's own daemons do (`log_setup()`): a
  true value of systemd's (`1`, `yes`, `true`, `on` and their short forms)
  raises the process's detail, anything else leaves it normal.
- **The image's builder writes it**: the `journal` module gives every
  service of the system manager that a raised component's modules run a
  drop-in, `50-atomos-diagnostics.conf`, with
  `Environment=DEBUG_INVOCATION=1` -- each service the module's steps name
  among their writes, each unit named for a program of
  atomos's the module runs, its instances and every unit whose name begins
  with the program's and a dash (systemd's drop-ins for a template and for
  a prefix of a unit's name), and each service of a package it runs. Known
  before anything is built, from the modules' planned writes, declared
  programs and package units, so that the step depends on no other step's
  files. Until 2027-01-01 the planned writes were left out, and `desktop`,
  whose module declares neither programs nor package units, raised
  nothing. A
  module that declares its work and runs no program of its own (kea,
  NetworkManager, the device signer, unbound) has its services named in
  the step's table, raised wherever its component is: a drop-in over a
  unit the image does not hold is read by nothing. The step is the journal
  module's, not a module of its own: a new module of `Legacy` steps is a
  debt the list refuses (decision 0275). systemd documents the variable for the
  run after a failure that `RestartMode=debug` restarts; setting it for a
  whole image's services is atomos's use beyond that documented cause,
  stated here and under §13. Every process a service starts inherits it, so
  a helper a service runs says its detail as well.
- **`system` raises the service manager besides**: `LogLevel=debug` in
  `/etc/systemd/system.conf.d/50-atomos-diagnostics.conf`.
- **A person's session units** are written by their own builders
  (01-sessionunits, 12-appunits), which are to read the same block and
  write the same variable into the units of a raised component; until
  they do, `desktop` raises only the system manager's units (Open).

### 4. The gate, in `atomos-journal`

- The process's detail is read once, from `DEBUG_INVOCATION`, and held in
  one relaxed atomic (`atomos_journal::detail`); `enabled(priority)` asks it.
- A debug line is `atomos_journal::debug(message, || fields)`: its message
  a `'static` text, its fields made by a closure that runs only where the
  level is on. Free text with values formatted into it is not a debug line.
- `Priority` has no `Display` and its syslog number is the crate's own
  (`Priority::level` is `pub(crate)`): an entry says its level through the
  facade, and no program writes a `<N>` prefix by hand (§5d rule 27).

### 5. The send: debug never waits

- **A debug entry is sent without waiting** (`MSG_DONTWAIT`): where
  journald is behind -- its socket's queue full -- the entry is dropped and
  counted, and the count said, at warning, before the next entry the socket
  takes: `entries-dropped`, its `ATOMOS_DROPPED` the count -- the one
  message and the one counting send of every sender that does not wait, a
  socket a program was handed as well (coretech-r127's ruling,
  2026-12-31); an entry longer than one datagram of the socket is cut, by
  its own word, not dropped. This
  **amends 0256 §1**, which has every send wait: at debug, a program's
  timing is worth more than one of its lines.
- **Info and above wait**, as 0256 §1 says: no entry a person needs the
  morning after is dropped on the way.
- **What a send that does not wait still meets**: the 2.6 ms the study
  measured were the sender preempted as journald, woken by the datagram,
  took its processor -- never a full queue (measurement 0351, §3). Sending
  without waiting rules out the sleep on a full queue, which a burst does
  reach; the preemption is the scheduler's, and a thread whose deadline is
  a frame runs under a policy an ordinary task such as journald does not
  preempt (the real-time grant's), or leaves its entries to another thread.
- **A latency-bound thread** -- a compositor's, a realtime service's --
  takes `System::unwaiting()`: the same journal, sending every priority
  to journald without waiting, each entry it could not send counted the
  same way; where no journald listens, its stream, as every journal. One
  form, in `atomos-journal`, for every such thread; the compositor's frame
  and `atomos-realtime` are to take it ("Open").

### 6. The record: journald's namespace `atomos-record`

- **Debug goes to the record, info and above to the journal.** Every program
  of atomos's at raised detail sends its debug entries to journald's
  namespace `atomos-record` (`/run/systemd/journal.atomos-record/socket`);
  where that socket is not there, to the main journal. Its other entries go
  where they went.
- **What a namespace cannot take** goes to the main journal: the kernel's
  lines and the debug of systemd's own daemons and of the service manager.
  journald routes no line by its priority, and namespaces read no `kmsg`.
  A raised service that is not atomos's reads `DEBUG_INVOCATION` only
  where its own log setup does -- systemd's daemons -- and says that debug
  into the main journal too. Their volume is measured (measurement 0351
  §4: at a start of `everything`, 27,000-29,000 debug entries a minute,
  84-85 % of them the service manager's) against the main journal's room, which
  holds the security evidence.
- **Configured by the `journal` module**: its journald's own file,
  `/etc/systemd/journald@atomos-record.conf` -- a namespace reads nothing of
  `journald.conf` -- and its socket wanted by `sockets.target`, since it
  stops where nothing wants it. On a pool, across restarts (B3), in a
  dataset of its own, `<pool>/atomos-record` at `/var/log/atomos-record`,
  with a quota and a reservation of a tenth of the journal's largest room
  (409 MiB, of 4 GiB) -- so that it never takes the journal's room, and
  holds its own when the pool is filled from above (the review's finding
  2); journald's namespace keeps its files in a directory named by the
  machine's ID, which no unit of a build can name, so that directory is a
  link to the dataset, laid at every start by the state pool's reserve
  unit (`atomos-pools reserve`, its word `record`) before the record's
  journald starts, which is ordered after it; systemd refuses a
  link as a service's directory of logs (`LogsDirectory=`, ELOOP, found
  by the QEMU test), so the record's journald is given the dataset's
  mountpoint in its place (`50-atomos-record.conf`, with its mode,
  `2755`, which the emptied list takes back to systemd's `0755`) and
  writes through the link. Left out
  of the pool's backups. In memory where there is no pool, 6 MiB of 64.
  Compressed, never sealed, never handed to syslog, each person's detail a
  file they read (`SplitMode=uid`, Q-557), and synced every 15 s
  (`SyncIntervalSec=15s`), so that a reset loses at most that of it
  (measurement 0351 §4).
- **Its days are kept as the journal's are** (the coordinator's ruling of
  2026-12-27 on the review's finding 3): by `atomos-time retain-journal`,
  the namespace named to it beside the journal, by the clock as the time
  service set it (decision 0295) -- never journald's `MaxRetentionSec=`,
  which judges an entry by the clock as it read -- at most 90 days, the
  longest raised detail lasts. An image without the block removes the
  record: its dataset at the next start (the pool's room unit), and the
  link beside the journal's, which the same reserve unit takes away (its
  word `no-record`). A directory or a file there that is no link -- as
  journald leaves it where it opened the record while the link was
  missing -- is never removed or written over: the unit refuses it and
  says so (`pool-record-place-refused`), and fails; an administrator reads
  it with `journalctl --namespace=atomos-record` and removes it.
- **Never shipped**: the fleet's shipper reads the main journal alone
  (decision 0122). Detail leaves a machine only in a bundle somebody makes
  (roadmap M7.77). No history view reads it (B3): `journalctl
  --namespace=atomos-record` does, on the machine, for an administrator.

**Amended 2027-01-01** (the coordinator's ruling on diagnosticdetail, (b)):
the record's link is laid and taken away by the state pool's reserve unit,
one unit both ways in the same order at every start, and no longer by a
rule of `tmpfiles.d`. The typed writer of the storage module's
`atomos-state.conf` (roadmap M4.240) takes a directory's line alone and no
`%m`, and a link's line would be a new debt of its audit, on a list that
only shrinks (D-20261226-1701); an interim without the link would take the
record's own quota away (D-20261227-1526-3). The unit writes the journal's
directory and nothing else beside its own, on the journal's dataset. The
right link stays untouched, a link to another place is set anew, and what
is no link is refused and said, never deleted.

### 7. Fields of a class: what never gets in

- **A field's value is typed** (`atomos_journal::field`): `FieldValue`, a
  trait named apart from the say's own (`Said`), implemented for technical
  types -- numbers, booleans, durations, times, a priority -- and for
  `Personal<T>` over what names a person's things (paths, addresses, names),
  which states its class. Free text that is technical is wrapped as
  `Technical`. Every entry takes its fields this way: there is one field
  trait. An entry that carries personal fields names them in
  `ATOMOS_PERSONAL_FIELDS`, for the bundle's pseudonyms (M7.77).
- **What implements nothing cannot be a field**: `atomos_secret::SecretBox`,
  the compositor's key and text types and a clipboard's content implement
  no field trait, so writing one into an entry does not compile -- held by
  `compile_fail` doc tests, each beside a compiling twin. The residual risk
  is a developer wrapping content as `Technical`: review catches it, and the
  canary claim of M7.74 proves its absence on a running machine.
- **Never in the record**: secrets, keystrokes, a document's contents
  (B3). Foreign software is raised only at levels its upstream documents as
  printing no secret (M7.74); sshd stays at `VERBOSE`.

### 8. Said plainly

- `diagnostic-detail-raised`: every command that reads the configuration
  says it, at warning, naming the components and the day it expires; the
  machine is to say it once a boot ("Open").
- `diagnostic-detail-past-its-date`: from the day `expires` names, every
  command that reads the configuration says it at `expires`' line, never
  refusing; a build refuses the block, its day not after the build's.
- `diagnostic-detail-crowds-the-journal`: where `system` is raised, and the
  main journal's largest room holds fewer days of the service manager's
  and the kernel's debug, at the rate measured once the machine is up
  (measurement 0351 §4: about 30 MB a minute, two hours of the largest
  room), than the security evidence's period, every command says how many
  hours it holds (the review's finding 8).
- Both are entries of the one catalogue type, `atomos_catalogue::Entry`,
  in the configuration's warnings (`atomos_config::warnings`): an
  identifier names one entry, so `atomos-journal`'s catalogue of messages
  does not name them again. What the machine says of them once a boot is
  said in the form the one catalogue gives a running machine's entries
  (05-onecatalogue), by its carrier ("Open").

### 9. 0256 §5's stale sentence

0256 §5 says the sealed journal is one set of files (`SplitMode=none`). The
journal module writes `SplitMode=uid` (Q-557, D-20261222-2155-2), and seals
nothing (roadmap M4.123): each person reads their own entries, and
administrators all of them. The record is split the same way.

### 10. A span is an entry

A piece of work across components -- a request served, a frame drawn -- is
said as an entry of its own when it ends, never as a second kind of record
(`atomos_journal::span`): its trace's, its own and its parent's identities
as W3C Trace Context writes them, its start and its duration, each a field
of the technical class. One sampling rule for every program: a trace is
kept whole or not at all, by its identity alone -- its last seven bytes,
the 56 bits W3C Trace Context Level 2 makes random, at or above the
threshold that leaves the share kept above it, OpenTelemetry's
`TraceIdRatioBased` -- so that every component of a trace decides alike
without being told, an OpenTelemetry one too. Which work is said
as spans is each carrier's (the frame record, M7.75).

## Alternatives

- **Debug builds**: a second build of every program, refused by one build
  for every image (D-20261223-0852-2); the gate costs nothing measurable.
- **A switch at run time** (`systemctl service-log-level`, a signal, a
  command): refused by D-20261224-1421.
- **`tracing` for every program in an image**: its gate is no cheaper, and
  its subscriber is a second facade beside `atomos-journal` (0256 §1).
- **A store of atomos's own for the record**: refused before (0256); a
  journald namespace is systemd's own.
- **Debug entries in the main journal**: they would push out the security
  evidence the journal holds, at some 770 bytes each.
- **A variable of atomos's own** (`ATOMOS_DEBUG`): systemd's own daemons
  read `DEBUG_INVOCATION`, and one variable raises both.

## Consequences

- An image with the block has its programs' debug in the record and the
  manager's in the journal; one without it writes nothing of this.
- Every program's hand-written `<N>` prefix moved onto the facade:
  `atomos-device-signer`, `atomos-hotplug`, `atomos-realtime`,
  `atomos-reflect`, `atomos-search`, `atomos-time`, and the kernel's log
  lines of `atomos-init` and `atomos-trial-generator` through
  `Entry::kernel_record`.
- Every entry's fields are typed; `atomos-access`' record names its subject
  and object as personal.

## Open

- **The record compressed by zstd.** Its dataset takes the pool's
  compression; zstd keeps it in 35 % less room than lz4 (measurement 0351),
  a property of its own still to be set (roadmap M7.73).
- **The record's days by the personal-detail class.** It is kept 90 days
  at most, the longest raised detail lasts; the personal-detail class's
  own period, once that class is kept (roadmap M7.51), takes its place.
- **Said once a boot, and the node's finding.** The earliest program after
  the record's socket says `diagnostic-detail-raised` once a boot; the node
  status holds it as an open finding (03-nodestatus), the shell's indicator
  shows it (05-seatfindings). Their carriers build each.
- **The latency-bound threads' journal.** `System::unwaiting()` is built
  and tested; the compositor's frame thread and `atomos-realtime`, which
  say through the waiting journal today, are to take it (coretech-r7);
  their carrier is 12-journalsaysmachine (coretech-r27).
- **The service manager and the foreign daemons on the day.** atomos's
  programs end their raised detail on the day `expires` names; the service
  manager (`LogLevel=debug`) and the foreign daemons that read the signal
  themselves stay raised until an image without the block is rolled out
  (D-20261224-1421), which `diagnostic-detail-past-its-date` asks for.
- **A service that starts before `sockets.target`.** A program reads the
  record's socket once, when it starts; one raised that starts before the
  record's socket listens (a pool's import, with `DefaultDependencies=no`)
  says its debug into the main journal until it restarts. Ordering it after
  the socket would order it after `sysinit.target`, a cycle, so the
  record's socket is to listen earlier instead, from its own early unit.

## What checks it

`atomos-journal`'s tests: the signal's truths as systemd reads them, the
detail read once and held; the routing of every priority at both details
to the record or the journal (a property test), and to the journal where
the record is not there; a full queue that drops and counts debug entries
and says the count; an entry at info that waits; an unwaiting journal at
every priority; a debug line's fields not made where its level is off; the
`compile_fail` doc tests of `Priority` and of what is no field, each with
its compiling twin; a span's fields, and the sampling rule's bounds and
monotony (a property test). The
configuration's tests: the block's boundaries -- an empty list, an unknown
or doubled component, a missing or malformed day each refused at its line,
a variable in `expires` refused (T6), a past or too distant day refused by
the build against its own moment and said past its date at read, and
`validate`'s decisions with and without the block. The gate's: debug until
the day's first second, normal from it, for a process started then and one
running across it. The journal module's tests: the drop-ins of a raised
component's services and no other's, with the day, the manager's at
`system`, nothing without the block; the record's dataset bounded where
raised and removed where not; the reserve act's third word, and the
record's place laid, left as it is, set anew, taken away, and a directory
or a file there refused and kept, each act run twice (`atomos-pools-model`);
the QEMU test `diagnosed`, which raises, lowers and raises the machine's
detail again across restarts on one pool, and its breaker that leaves the
link out, which `kept_apart` finds red; the oracle
`each_level_is_read_back_from_the_journal_it_belongs_in` starts journald
and the record's journald with the files the build writes, each ready by
its own word, tells them an entry of every level through `atomos-journal`
and reads debug back from the record alone and every other level from the
journal alone. The retention keeps the record's namespace for its own days.
The claims `diagnostics:detail_reaches_every_component` -- the signal in
each raised service, the record's `detail-raised` entry of a raised
program of atomos's, and the service manager's debug in the journal where
`system` is raised -- and `diagnostics:record_listens` on a booted machine.
**Amended 2027-01-01** (the coordinator's ruling on ordersheld-r20 B20-1;
no new shell claims, D-20261227-1526-3): the first of them, a shell
loop, is taken off and returns as a typed check the test daemon answers,
with its breaker (roadmap M7.133); until then the QEMU test `diagnosed`
shows each of its three parts itself, over SSH on the booted machine.
