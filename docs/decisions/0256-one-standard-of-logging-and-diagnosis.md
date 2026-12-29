# 0256 -- One standard of logging and diagnosis: structured entries, a catalogue of messages, checks that say what is wrong

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22: the standard as
such, its reach (every component, read centrally through atomos's own
tools, the desktop telling its person) by the owner's voice (~09:05, the
laptop's desktop drawn in software without a word); the facade, the
transport, the limit and the catalogue's shape the builder's, within it ·
**Builds on:** [0122](0122-the-journal-shipped-by-atomos-node.md),
[0154](0154-one-taxonomy-of-findings.md) · **Paragraphs:** §5d rule 27,
§6a, §12d · [the journal module](../modules/journal.md), roadmap M0.127
(built here), M0.112, M7.16, M7.18, M17.14, M17.40, M22.12 · **Amended
by:** D-20261224-0545-5 (the owner, 2026-12-24 05:45: old technology looked
for everywhere, speed beside security), carried by roadmap M15.102 on
2026-12-25: "Stated openly" of point 2, the catalogue compiled in the build;
and on 2026-12-28 by the brief journalshares (roadmap M7.108): §3, a line's
share the place that says it, `share-reached` and the count at an ordered
end (the amendment at the end)

**Amended 2026-12-25 (D-20261224-0545-5; roadmap M15.102, the block
imagecaches), in "Stated openly" of point 2:** no start compiles the catalogue any more. The build
compiles it from the image's finished tree into
`/var/lib/systemd/catalog/database` and lays `/var/.updated`, so that
`systemd-journal-catalog-update.service` does not run
([the image's caches](../build/image-caches.md)); an update that changes the
catalogue carries its compiled form, since an image is replaced whole. The
paragraph's text stays as the record of 2026-12-22.

## Context

On the laptop, the compositor drew every frame in software, about three a
second, and the journal said nothing: no renderer, no frame time, no
warning. Nobody could see it without root and the GPU's `fdinfo`. The owner
asked for one standard: clean, standard logging with levels and structure
for everything atomos builds, read centrally through atomos's own tools --
a container, a desktop app or any other program -- and a desktop that says
by itself when something is not running right.

What was there (the inventory of 2026-12-22, every crate read):

- **Two ways of logging, neither structured.** Every program inside an image
  -- 22 of them, the desktop's apps through the kit among them -- wrote
  `<N>` and its text on standard error through a `say` of its own (§5d rule
  27), each slightly differently: some with the program's name before the
  text, some a line per line of text, some flattening line breaks. journald
  took the priority and nothing else: no `MESSAGE_ID`, no place in the
  source, no field of the program's own, anywhere. The build side logs
  through `tracing` to `atomos-output`, for a person at a terminal (§6b,
  decision 0028), which stays as it is.
- **No catalogue of messages.** Tests and readers matched prose (M0.112:
  a reworded refusal left an acceptance test waiting half a day).
- **Health as shell units.** The health and storage modules' watches are
  `/bin/sh -c` units that print `<N>` lines and fail; the same logic is
  written a second time as the claims a test image asks
  (`expectations/health.rs`). No check has an identifier, nothing on a
  shipped image collects them, and nothing tells a person.
- **Readout.** `atomos doctor` judges the hardware only; the diagnostics
  account's forced command (decision 0096) prints the failed units; the
  journal ships to the fleet (decision 0122). The person at the seat reads
  nothing: the journal's files are `root`'s, `adm`'s and
  `systemd-journal`'s, and a person is given neither group (the journal
  module).
- **Desktop.** No notification server runs on develop yet (M22.12 is in
  QA); no app shows health.

## Decision

### 1. The entry: one facade, atomos's own, in `atomos-journal`

Every program inside an image says an entry through
`atomos_journal::say(priority, text)`, or `record(&Entry)` for one with an
identity or fields, from its one `say` (rule 27):

- **Fields.** `PRIORITY` (syslog's levels, RFC 5424 §6.2.1, as
  `sd-daemon(3)` names them), `MESSAGE`, `SYSLOG_IDENTIFIER` (the
  program's name), `MESSAGE_ID` where the entry is an instance of the
  catalogue's message, `CODE_FILE` and `CODE_LINE` -- the caller's, by
  `#[track_caller]`, through the program's `say` -- and fields of the
  program's own, named as `systemd.journal-fields(7)` allows (a
  `FieldName` checked when it is made; an atomos field is named
  `ATOMOS_*`). The unit, the user, the process and the session are
  journald's trusted fields (`_SYSTEMD_UNIT`, `_SYSTEMD_USER_UNIT`,
  `_UID`, `_PID`), which no program can forge, and are never written by
  the program.
- **Transport.** journald's native protocol, one datagram to
  `/run/systemd/journal/socket`, where `JOURNAL_STREAM` names the
  program's standard error (`systemd.exec(5)`: the variable exists so
  that a service upgrades from its stream to the native protocol); text on
  standard error otherwise -- a person's terminal, a test -- each line
  with its `<N>`, the catalogue's name in brackets after the first. A
  socket that is not there or refuses the entry -- a unit without
  `AF_UNIX`, a root without `/run/systemd` -- leaves it to the stream.
  The message is cut at 48 KiB, journald's own `LineMax=` for a stream,
  and says so, so that it reads the same either way; a field of the
  program's own is data, which a cut would make wrong, and goes whole --
  the hardware test harness's record is one -- and a datagram too large
  for the socket's buffer is refused and said on the stream instead, its
  fields left out: no `memfd`, as no entry of atomos's needs more. A send waits
  while journald's queue is full, as a write to its stream waits and as
  `sd_journal_send` does: journald's pace holds the program back, and no
  entry is dropped on the way.
- **A test's journal is any `std::io::Write`.** The programs that hand
  their journal through their code (`&mut dyn Journal`) are given
  `atomos_journal::Process` by `main` and a `Vec<u8>` by a test, which
  takes the entries as their text: what a test read before, it reads
  unchanged.
- **Exceptions, by reason.** `atomos-init` writes the kernel's log
  (`/dev/kmsg`): it runs before journald. A helper that confines itself
  (decision 0139) writes text: its list of calls holds no socket's. A
  program whose unit hands its standard error to the console as well
  (`journal+console`) on every machine -- the keyring, whose vault that
  does not open says why there -- keeps the stream (`keep_the_stream()`,
  first in `main`): journald sends to the console what reaches it by the
  stream, and nothing that reaches it by its socket. Its plain lines carry
  their priority and no other field. *Amended (2026-12-25, archreview-r32
  R32-13, the coordinator's ruling):* an entry of the catalogue, or one
  with fields of its own, it still sends to journald's socket where the
  stream is journald's, and as text only where the socket is not there:
  text keeps neither its `MESSAGE_ID` nor its fields, so the keyring's
  `keyring-periods` and every program's `entries-left-out` reached
  journald without the identity they are found by. One socket and one
  limit per process stay. Such an entry reaches the console only as
  journald forwards it, and a program that ends may leave it without its
  unit, as the next paragraph states. A test image needs no such thing:
  journald forwards every entry to its console there
  (`systemd.journald.forward_to_console=1`), where the tests read the
  updater's and the test daemon's lines. A program that ends when its
  work is done -- the updater's oneshots, the pools helper, the ingress
  program, the feeds' fetcher, the search feed's instance for one
  connection -- keeps the stream too: journald learns a datagram's unit
  from its sender's `/proc` (and keeps what it learned while the sender
  lived), which a process that ended before journald read its first
  datagram no longer has; a stream's unit is known as the stream is
  opened. `journalctl -u`, which the update claims read, finds every line
  either way. The hardware test harness (decision 0263), copied to a
  machine for one run and in no image, sends its records natively all
  the same, by a send of its own that tells the controller when it
  fails: its record's fields are its point, and its records are found by
  their `MESSAGE_ID`, not by a unit.
- **Stated openly: the last entries of a program that ends.** journald
  attributes a datagram to its unit by reading its sender's `/proc` as
  it takes it; a process that ended before then leaves it without
  `_SYSTEMD_UNIT`. Measured on systemd 257.13 (atomos-build5,
  2026-12-23): of 200 transient units whose one process sent one native
  entry and ended at once, 19 entries came without their unit. A
  long-running program whose first entry is also its last -- a start
  that fails -- is that case, and `journalctl -u` may miss why its unit
  failed (`MESSAGE_ID` and the program's name still find it). The remedy
  is roadmap M0.206.
- **One journal a process.** `say`, `record` and `Process` -- the
  `Journal` a program hands through its code -- all reach one `System`
  of the process: one socket and one limit, however many parts say.

Why our own facade and not a crate: the `log` crate has no notice or
critical level and no message identity; `tracing`'s subscribers, spans and
global dispatcher are the build side's tool for a person's terminal, not a
service's journal; `systemd-journal-logger` and `tracing-journald` are a
dependency each over one of those two, for the dozen lines the protocol
needs, and still leave the catalogue, the limit and the place to us. The
programs already said everything through one function (rule 27); the
facade is that function, made whole, in the crate every one of them uses.

### 2. The catalogue of messages

Every message that matters to whoever reads the journal afterwards -- a
person, an administrator, `atomos doctor`, a test -- is an entry of
`atomos_journal::message`: a 128-bit identifier drawn at random once and
never reused (`sd-id128(3)`), a kebab-case name, a subject, what it means
and what to do. It is said as systemd's message catalogue and carried by
every image as `/usr/lib/systemd/catalog/atomos.catalog`, which
`systemd-journal-catalog-update.service` compiles at the first boot of an
image: `journalctl -x` explains an entry of atomos's as it explains one of
systemd's. A test and a reader match an identity, never prose (M0.112
moves the 31 matched call sites onto identities). The first entry is the
limit's own, the second every record of the hardware test harness
(`hardware-claim`, decision 0263, whose program wrote journald's protocol
itself until this standard took it in); each later block adds the entries
it raises, and the software-rendering warning of the compositor (the
inputlag lane) is the first of them.

**One catalogue of findings.** A message of the journal's catalogue is a
finding of decision 0154's operational kind -- what a machine met while
it ran: recorded and shown, never acknowledged -- in the one catalogue
Q-479 and CONTRIBUTING §6a ask for. Its name and the configuration's
identifiers are one name space, which a test holds. The two are one type
once the findings model makes the one catalogue (the findingsmodel block:
M3.114 and M4.83, its archreview-r11 addendum): its operational entries take
this shape -- an entry that a running machine raises carries its
`MESSAGE_ID` -- and the journal's catalogue file is written from the one
catalogue, with each message's page under `docs/warnings/`. The type stays
in `atomos-journal`, beneath every program that says an entry, which
cannot link the configuration's crate.

Stated openly: systemd compiles the catalogue when `/usr` is newer than
`/var/.updated` (`ConditionNeedsUpdate=/var`), and an image's `/usr` has
the time of its Debian suite (`SOURCE_DATE_EPOCH`); an update that changes
the catalogue but not that time keeps the older compilation until the
suite moves. The readers atomos builds -- the checks, `atomos doctor`, the
seat's findings -- read the catalogue from `atomos-journal` itself; `journalctl
-x` is an administrator's convenience. A claim on a booted machine
(`journalctl -x` explains `entries-left-out`) comes with the checks' step.

### 3. A limit for each line of the source

A program caught in a loop -- a permission refused, a peer away -- says
the same entry as fast as it fails. Each line of the source says at most
1,000 entries in 30 seconds; the rest are left out and counted, and the
count is said, at warning, as `entries-left-out` at the line that said too
much, with the next entry the program says once the interval is over.
journald's own limit, 10,000 entries in 30 seconds a service, drops
whatever comes after it, from any line; the line's limit is a tenth of
it, so that one loop never exhausts journald's on its own and every other
line of the program goes on being heard. An audit record -- an act of
security the program performed, a secret or a credential handed out or
kept, by the keyring or the Secret Service -- is no line's share and is
said whole however many there are (`Entry::audited`): a client that asks
often must not turn a record of who was given what into a count, and
journald's own limit for the service is the only one it meets. Stated
openly: a loop that
stops before the program says anything else has its count said only at
its next entry.

### 4. Levels

The priorities stay those a program of atomos says -- critical, error,
warning, notice, info -- and logging at them is never off (§12d). There is
no debug level, because no program has debug lines, and nothing debugs by
default. A switch per component in the project file is not built: see
"Open" below.

### 5. Reading it centrally (the next steps; designed here, built later)

- **One query model** over journald's files, read by
  `atomos_journal::file`: entries selected by priority, `MESSAGE_ID`,
  unit, boot and a cursor -- the shipper's selection (decision 0122)
  generalised. The checks, `atomos doctor` and the fleet read through it;
  the fleet's receiver gets `MESSAGE_ID` as an attribute of every shipped
  record already (decision 0122, §4).
- **The journal is the administrators' to read.** The sealed journal is
  one set of files for the whole machine (`SplitMode=none`, journald's own
  setting: a person's file of its own breaks the seals), and only root and
  the members of `systemd-journal` and `adm` read it; a person is given
  neither group (the owner, voice, 2026-12-22 ~13:05, the journalseal
  block). There is no read path for a person's entries: no wrapper and no
  service that filters by `_UID` (the owner, ~10:55: no home-made read
  path). An administrator reads everything, through `atomos doctor` or
  `journalctl`.
- **The person at the seat is told findings, not entries.** A read-only
  Varlink service of `atomos-node` (one agent per device, Q-366; one
  protocol per layer, the owner 2026-12-20; the "read-only status socket"
  of M17.14 and M17.40), started by its socket and without network,
  answers the person of the active seat session (by the peer's pidfd,
  decision 0216, and logind) with the open findings of §6 -- the subject,
  what it means and what to do, from the catalogue -- and never with a
  journal entry.
- **The administrators' readers are atomos's own, in Rust.** The
  diagnostics principal's program (decision 0096), a `/bin/sh` script
  today, becomes a reader of the same query model with `atomos doctor`'s
  readout (roadmap M17.14). Every unit these steps add -- the status
  socket and its service -- is made by the unit builder
  (`atomos-modules`' `systemd`, CONTRIBUTING §5a), as every unit of an
  image is.

### 6. Checks that say what is wrong (the next steps)

The runtime catalogue M7.18 planned is the registry: each check a Rust
function in `atomos-node`'s health part (M7.16, which replaces the
`/bin/sh -c` watches, and with them the claims' copies of their logic),
with a catalogue message, a priority and one finding per root cause
(decision 0154's operational kind: recorded and shown, never
acknowledged). A check reads identified entries and the machine's state:
software rendering where the machine has a render node and the
compositor's entry says it draws in software; a failed unit, by systemd's
own `MESSAGE_ID`; a pool degraded or nearly full; missing firmware; a
temperature throttled; a battery worn; a clock not synchronised; a network
degraded; a permission refused in a loop, by `entries-left-out`.

### 7. The desktop tells its person (the next steps)

A service of the person's session reads the findings from the same socket
and posts each new one from warning up to the notification daemon
(`atomos-notifications`, M22.12, rules R21.1-R21.4): its subject in plain
words, translated, what to do, and "Details" into the diagnostics view; the
shell shows an indicator as long as one is open. Nothing below warning is a
notification, and a finding already shown is not shown again.

## Alternatives

- **The `log` crate, with `systemd-journal-logger`**: no notice or
  critical, no identity; a global logger in place of the journal every
  program hands through its code.
- **`tracing` with `tracing-journald`**: spans and a subscriber for every
  program inside an image, to write a dozen fields.
- **`libsystemd`'s `sd_journal_send`**: C, linked by every program, for a
  datagram std writes (§3).
- **A group for the person at the seat**: all of the journal, every
  person's lines among them; refused (the journal module's rule, decision
  0122's).
- **A person's own entries, served filtered by `_UID`**: a read path of
  atomos's own beside journald's, which the owner refused (2026-12-22): the
  sealed journal is read by administrators alone.
- **A log daemon of atomos's own**: rejected before (master prompt); the
  journal is the store.

## Consequences

- Every in-image program's entries carry their place and, where given,
  their identity, and reach journald as fields; tests read them as text
  as before. Each program's name before its text stays until M0.112
  moves the tests that match it onto identities; then it goes, as
  `SYSLOG_IDENTIFIER` says it.
- `atomos-dyndns`'s own journal trait, `atomos-pools`' lines handed
  back as text and the hardware test harness's own writer of journald's
  protocol are folded into `atomos_journal` with it: one way of saying an
  entry, in every program but the exceptions of §1.
- The CI's driver names no journal's stream for every job
  (`JOURNAL_STREAM` empty, beside the system bus that is none, §7): a
  program under test says its entries as text where the test reads them,
  never to the build machine's journald.
- `journalctl -x` explains atomos's messages on every image.

## Open (the owner's)

- **A level per component in the project file.** Recommended: not now.
  No program has lines below info to switch on; `journal:` is semantic and
  minimal (§11b), and decision 0028 took the levels out of the command
  line for one `-v`. Where a component gains detail worth asking for, the
  standard is a switch at run time, as systemd's own services take one
  (`systemctl service-log-level`), not a rebuild.

> **Amended 2026-12-26** (journalreaders): the trusted fields of §1 are
> journald's, never the program's, but "no program can forge" them holds
> only against a program without privilege. journald takes the unit a
> stream's header names from a writer of root's whose process has ended
> (systemd 257.13, journald-stream.c:391-394, journald-context.c:276-293),
> and a datagram's unit, user and process from the credentials a process
> with `CAP_SYS_ADMIN` or `CAP_SETUID` may set. `_UID` comes from the
> socket's own credentials, which the kernel fills with the writer's user
> unless it may change its user. A reader that takes a line as proof of
> its origin asks the number of an account of the writer's own beside the
> unit, as the journal's retention does ([decision 0295](0295-the-journal-kept-by-the-clock-as-set.md),
> amended the same day). And "Stated openly" has its readers: a claim of a
> unit's journal (`journal`, `journal-not`, `logged_by`) reads the lines
> of no unit too and fails where one would be the line, saying so, after
> `journalctl --sync`; a reader of a program that ends reads it by the
> name it says its lines under; and the conformance rule of journal
> readers refuses a read by the unit of a program named short-lived.

## What checks it

`atomos-journal`'s tests: the native datagram read back field by field,
for every message and field (a property test); the place the caller's;
the text's lines; a message cut at 48 KiB on a character, a field of the
program's own whole; the limit's burst,
count and order, and that every entry is said or counted exactly once (a
property test); the stream that names standard error alone making the
journal native; an entry journald refuses left to the stream. The oracle
`journald_takes_an_entry_s_fields_and_journalctl_explains_it_from_the_catalogue`:
Debian's journald, in namespaces of the test's own, takes an entry by its
socket with every field, a two-line message in its binary form, and
`journalctl -x` explains it from the catalogue the image carries. The
journal module's test that every machine carries the catalogue.

## Amendment (2026-12-25, block saidtests): a window test asks the process's journal

§1's "A test's journal is any `std::io::Write`" holds for a program that
hands its journal through its code. An app of the desktop does not: it says
through the process's journal (`atomos_desktop_kit::journal`), and its window
tests run it in the test's own process, where that journal wrote text on
standard error that no test read -- a test named for a failure said could
not assert that it was said (the brief saidtests). The process's journal can now
be given its place by a test before its first entry, as `keep_the_stream`
gives it the stream: `atomos_journal::say_to(journal)`, in place of
journald's socket and standard error, each line still held to its limit.
The desktop's harness gives it one in the tests' process, which keeps every
entry with the fields journald would take (`Entry::journal_fields`, the one
list the native datagram is written from, so that the program's name now
leads the datagram) and writes its text on standard error as before; a test
waits for an entry by `atomos_desktop_testkit::journal::awaited`, by the
catalogue's message or a field, on the main loop, which an entry said on any
thread wakes. It matches an identity once the app's lines are messages of
the catalogue (the journalsays block, archreview-r40 R40-3); until then a
window test seeks a failure by what failed, the text before its cause.

## Amendment (2026-12-27, block projecttests5): `logged_by` is a step's `journal`

The claim `logged_by` named above is gone: a command whose lines a unit's
journal should hold is a test's steps now, the command and then a `journal`
check, which reads the lines of no unit too and begins where the step's act
did (decision 0277 §2).

## Amendment (2026-12-27, block journalrecording): a test reads through the journal's one recording

The coordinator's ruling of 2026-12-27 on the block's review (items 1 to 3),
under D-20261226-2153 (one way, the old way gone). §1's "A test's journal is
any `std::io::Write`" now holds only for a test that reads nothing of what a
program said. A test that reads it hands the program
`atomos_journal::Recording`, the one journal that keeps what it is told --
each entry's priority, its message of the catalogue, its text, its fields
of its own and its line -- and matches an entry by its message (§2); where
the program runs on another thread, `atomos_journal::Sending`, which hands
each entry, kept the same way (`Recorded::from`, the one conversion), to
the test's channel as it is said. A test of an access record reads the
datagram journald takes from the journal's own encoder on a socket of the
test's own (`System::to`), and holds the record an audit record by its
behaviour: said past a line's share, none is left out.

The 2026-12-25 amendment's harness keeps a `Recording` now, not the fields
journald would take: `Entry::journal_fields` is the datagram's list alone,
out of reach of a test, and `atomos_desktop_testkit::journal::awaited`
seeks an entry by its message, its text, its priority or a field of its
own -- never a field of journald's (`MESSAGE`, `PRIORITY`, `CODE_*`), which
the text, the priority and the line say.

Stated openly, as a counted debt that only shrinks: on develop 9cf6fc5870,
291 call sites in 53 files of the tests of 20 crates hand a writer -- a
`Vec<u8>`, a file -- as a program's journal, and those that read it match
its prose (counted 2026-12-27 by building every target without the
implementation for every writer); three programs hand standard error or a
sink as one (atomos-confinement's helper, atomos-feeds' quiet reading,
atomos-bus's launcher). They move onto `Recording`, `Sending` or `Stream`
with the block that seals `Journal` to its own implementations, which the
remainder of roadmap M7.70 carries; until then a new test that reads a
program's entries hands a `Recording`.

## Amended 2026-12-25: each frame's record, the compositor's first lines at debug

Block overviewframes (roadmap M22.401), as §4 and "Open" foresaw: where a
component gains detail worth asking for, a switch at run time, as
systemd's own services take one. The record of each frame the
compositor keeps -- the one record of a frame, from which each output's
counts of roadmap M7.75 are taken as the frame is shown -- holds such
detail (desktop-quality FL-15): for each frame its clock dispatched, when
it was asked for and dispatched, how long drawing it took, when it was
committed or that nothing changed, and when it was shown and whether past
its blank -- what tells a frame drawn too late from one dispatched too
late or one that changed nothing. While asked for, each frame's record is
said at debug priority, the compositor's only lines there, as FL-15's JSON
objects a line, a line of the journal for every 64 frames whose fate is
known, and what is kept as the detail is switched off or the session gives
its screen up -- a frame on its way stays with its frame, never in a list
of its own, and the frames still on their way then are said unreported --,
which `cargo xtask frametrace compare` reads; times, counts and clocks
alone, no window's title or content. Each frame drawn carries its profile
-- the processor, the thread's running time, the processor's and GPU's
clocks from sysfs -- and when its fences said the GPU finished it; that
detail is read only while asked for (ported onto the restructured session
by block overviewframes2, 2026-12-26). No signal switches it, nor
anything else, while the compositor runs (the coordinator's ruling of
2026-12-27 on coretech-r7's Q1, D-20261224-1421: the state of a running
machine is never changed by hand, not for debugging either): it is asked
once, at the compositor's start, by its argument `--frame-records`, which
a test image's drop-in of the session's unit gives and the shipped unit
never does, as the check of every frame is asked by
`--check-every-frame`. The compositor blocks SIGUSR1, SIGUSR2 and every
real-time signal -- `systemd(1)`'s log level's among them -- and reads
them to do nothing. Until the one level gate of `atomos-journal` reads
systemd's `DEBUG_INVOCATION` at the start (roadmap M7.73, diagnosticdetail),
which then takes the argument's place, no shipped machine asks for the
records; not asked, a frame costs the test of a flag. No frame has a record while the session is
locked or its lock is being engaged, nor in a greeter's session, though
records are asked for: their frames follow the keys of a password, each
redrawing its dots, and the times between them are a secret the journal,
which the person's processes read, may not keep. §4's sentence that no program has debug
lines, and the Open item's that no program has lines below info to switch
on, hold for every other program; the level per component in the
project file stays not built, its recommendation unchanged.

## Amendment of 2026-12-25: the first entry below info, switched at run time

**Waiting for the owner's answer ([Q-703](../QUESTIONS.md)).** How a
program's detail is switched at run time is the owner's open item above;
this amendment records what the compositor does until it is answered,
and it is not settled by it.

§4 said that no program had lines below info. The compositor has one now
(roadmap M22.426, block idleframes): the attribution of its frames to whom
they are for -- each client's surface by its damage or its frame
callbacks, and the compositor's own pointer, animation and scene -- said
once an interval of ten seconds as the catalogue's `frames-attributed`, at
debug priority, its counts as fields. It is the detail §"Open" foresaw,
never a rebuild and never on by default. No signal changes what a shipped
program does (the coordinator's ruling of 2026-12-27): a test asks for
the attribution as the compositor starts, with the rest of its debug
detail, by its argument `--frame-records` (the amendment above), which
only a test image's drop-in over the compositor's unit gives. The unit
the image ships has no such argument, and the machine claims so
(`desktop:compositor/as-shipped`, `kiosk:compositor/as-shipped`); SIGUSR2,
as every signal but those that stop it, means nothing to the
compositor. At its stop, what was counted last is
said. A switch at run time for the shipped program waits for the owner's
answer. While on, an interval in which nothing was drawn and
nothing committed says nothing, so that a desktop at rest stays asleep and
its journal quiet. Nothing else changes: the priorities a program says
unasked stay critical to info, and logging at them is never off.

## Amendment (2026-12-28, block journalshares): a line's share is the place that says it, and what was left out is said as it begins and at an ordered end

The brief journalshares, from train U (2026-12-27, proven by lifting the
burst): §3's limit counts a line of the source, and the compositor sent
every line of its session through one call -- its lines kept as a priority
and a text until the loop said them, and the loop handed the compositor's
`say` on as a function value -- so a debug record said for every frame
spent the share of "stopping, as SIGTERM asked" and of every step of the
end; the count of what was left out was lost too, since the process ended
inside the interval. Measured here with rustc 1.101 (2026-12-28): a
`#[track_caller]` function called through `FnMut` or `dyn FnMut` reports
the standard library's line (`core`'s `ops/function.rs`), through a
function pointer its own definition; a trait's `#[track_caller]` method
called through `&mut dyn` or a generic hands the caller's place on. §3 is
amended:

1. **The share belongs to the place that says a thing, not to a helper it
   passes through.** An entry takes its place where it is made
   (`Entry::new`) and keeps it; a line said later is an
   `atomos_journal::entry::Deferred`, made where the line is made and said
   by its `entry()`, never a priority and a text kept apart; a part handed
   a journal says through `Journal::say`, which hands the caller's place
   on, never through a function value that takes a priority. A helper that
   passes on a line its caller made carries `#[track_caller]`; a function
   that writes a sentence of its own about its caller's values is that
   sentence's place, and needs no attribute; a program that hands its
   journal on with its name before each line (`atomos-keyring: `) hands
   atomos-journal's `Named`, which keeps the place. The compositor's
   special case, its debug detail said
   from a line of its own, is gone with the cause it worked around. The
   lint stage's rule C-HELPERS-6 (CONTRIBUTING §5d rule 27) holds the code
   to it.
2. **What was left out is said as it begins.** The first entry a line says
   past its share in an interval is said in its place, at warning, as the
   catalogue's `share-reached`: the line, and how long the interval still
   runs -- as rsyslog says that it begins to drop a source's messages. The
   count follows as `entries-left-out` with the next entry once the
   interval is over, or as the program ends in order:
   `atomos_journal::flush` says the count of every line in the interval
   that runs, for as long as it ran.
3. **Stated openly.** A program that is killed -- `SIGKILL`, a signal it
   does not handle, the out-of-memory killer, a panic that aborts -- says
   nothing more: of an interval that runs, the journal holds its
   `share-reached` and no count. journald's own limit, 10,000 entries in
   30 seconds a service, is counted by journald apart from this count and
   said as its own entry. The journal does not wake by itself when an
   interval ends: a thread of its own would be a system call no confined
   helper's list was made for, which decision 0139's filter answers by
   ending the helper; the count waits for the program's next entry or its
   end. **A departure from the brief** journalshares, which asked for the
   count "at the latest when the interval ends": `share-reached`, with the
   time the interval still runs, marks the gap as it begins, and the next
   entry or an ordered end delivers the count -- one path for every
   program, no thread and no timer, as the coordinator ruled on
   2026-12-28. The case that loses the count is a program killed within
   its interval, and one that ends without saying another entry and
   without its ordered end's `flush`. `flush` belongs to the one ending
   every program goes through, which is not built: the queued brief
   everyprogramstandard, item 4 -- the one program entry in
   atomos-arguments, which says what is left as a stopping signal comes --
   calls `atomos_journal::flush` as `main` returns and before it raises
   the signal again, with its own test of a process (the coordinator,
   2026-12-28). Until then the compositor, train U's program, calls it as
   its `main` returns, which a test of the program ended in order within
   an interval holds; every other program says the count at an ordered
   end inside the interval only where it says another entry after the
   interval. A
   single-priority buffer of text (`Vec<String>` said at one priority) is
   no pair the rule reads; its lines are said from the loop that says
   them.
