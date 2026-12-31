# 0256 -- One standard of logging and diagnosis: structured entries, a catalogue of messages, checks that say what is wrong

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22, amended 2026-12-25 (every entry a message; the two catalogues ruled, [below](#amended-2026-12-25-every-entry-a-message-the-two-catalogues-ruled-one-say)), amended 2026-12-26 (the unit decides how its processes reach the journal, [below](#amended-2026-12-26-the-unit-decides-how-its-processes-reach-the-journal)), amended 2026-12-28 (what the build says, [below](#amended-2026-12-28-what-the-build-says-messages-of-the-one-catalogue)), amended 2026-12-29 (one catalogue, one type, [below](#amended-2026-12-29-one-catalogue-one-type)), amended 2026-12-31 (point 5: the journal split by person, `SplitMode=uid`, D-20261222-2155-2), amended by [0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md) (a debug level raised by the image): the standard as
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
D-20261227-1953-2 (the owner, 2026-12-27 19:53: `tracing` replaced by
atomos's own library), carried by roadmap M0.553 on 2026-12-28: the Context
and point 1, the build side's events messages of the one catalogue;
D-20261222-2155-2 (the owner, voice, 2026-12-22 21:55: Q-557 changed back,
each person reads their own programs' journal, `SplitMode=uid`), written into
point 5 on 2026-12-31 by the block of decision 0445;
[0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md) (§1: a debug
entry is sent without waiting; §4: a debug level, raised by the image; §5:
the journal split by person; "Open": no switch at run time)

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

  > **Amended 2026-12-27** (diagnosticdetail, [decision 0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md) §5):
  > a debug entry, and every entry of a latency-bound thread's unwaiting
  > journal, is sent without waiting, and dropped and counted where
  > journald is behind.
- **A test's journal is any `std::io::Write`.** The programs that hand
  their journal through their code (`&mut dyn Journal`) are given
  `atomos_journal::Process` by `main` and a `Vec<u8>` by a test, which
  takes the entries as their text: what a test read before, it reads
  unchanged.
- **Exceptions, by reason.** `atomos-init` writes the kernel's log
  (`/dev/kmsg`): it runs before journald; and so do atomos's systemd
  generators, which run before it too (**amended 2026-12-30**, block
  slicesizing: `atomos-trial-generator` and `atomos-layers-generator`), each
  through the one writer of that log, `atomos_journal::kernel_log`. A helper that confines itself
  (decision 0139) writes text: its list of calls holds no socket's. A
  program whose unit hands its standard error to the console as well
  (`journal+console`) on every machine -- the keyring, whose vault that
  does not open says why there -- keeps the stream (`keep_the_stream()`,
  first in `main`; **amended 2026-12-26**: its unit withholds
  `JOURNAL_STREAM`, [below](#amended-2026-12-26-the-unit-decides-how-its-processes-reach-the-journal)): journald sends to the console what reaches it by the
  stream, and nothing that reaches it by its socket. Its entries carry
  their priority and no other field. *Amended 2026-12-25 (archreview-r32
  R32-13), replaced 2026-12-27 (the coordinator's ruling):* d32a7a081c sent
  an entry of the catalogue, or one with fields of its own, to journald's
  socket even where the stream was kept, so that text would not lose its
  `MESSAGE_ID`. That goes, and a kept stream carries text alone: an entry
  sent by the socket from a process that ends can lose its unit, and
  measurement 0431 decided the trade for the stream. The identity is not
  lost: a text entry of atomos's own program says its message's name at
  its head (`[keyring-periods] ...`), and one function of `atomos-journal`
  (`atomos_journal::identity`) finds an entry's message by its
  `MESSAGE_ID` or by that name, checked against the catalogue -- a foreign
  program's text never counts --, which every reader of an entry's
  identity goes through. A test image needs no such thing:
  journald forwards every entry to its console there
  (`systemd.journald.forward_to_console=1`; *amended 2026-12-28, roadmap
  M4.222: by a drop-in of journald's, `ForwardToConsole=yes`, which the
  test daemon takes away for the attack round, when only the lines of a
  unit that hands its stream to the console reach it, its own among
  them*), where the tests read the updater's and the test daemon's lines. A program that ends when its
  work is done -- the updater's oneshots, the pools helper, the ingress
  program, the feeds' fetcher, the search feed's instance for one
  connection -- keeps the stream too (**amended 2026-12-26**: by its unit,
  which withholds `JOURNAL_STREAM`, [below](#amended-2026-12-26-the-unit-decides-how-its-processes-reach-the-journal)): journald learns a datagram's unit
  from its sender's `/proc` (and keeps what it learned while the sender
  lived), which a process that ended before journald read its first
  datagram no longer has; a stream's unit is known as the stream is
  opened (**amended 2026-12-26**: for a unit that runs as root; for
  another user's journald reads it at the first line, and loses it rarely
  rather than never, [below](#amended-2026-12-26-the-unit-decides-how-its-processes-reach-the-journal)).
  `journalctl -u`, which the update claims read, finds every line
  either way. *Amended (2026-12-27, block stopwords, M0.206):* beside the
  unit's choice, the process's journal takes the stream by itself from
  when the program tells systemd it stops (the amendment at the end). The
  hardware test harness (decision 0263), copied to a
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
  is roadmap M0.206; for a process that ends by itself, M0.472 (amended
  2026-12-26, [below](#amended-2026-12-26-the-unit-decides-how-its-processes-reach-the-journal)).
  *Amended (2026-12-27, block stopwords):* remedied for a program's last
  entries without fields of their own, said once it told systemd it stops
  (the amendment at the end); an entry with fields of its own, and an
  entry of a program that ends without telling it, keep this paragraph's
  limit.
  A run's invocation is lost the same way, by the stream too (added
  2026-12-29, M0.618, [measurement
  0523](../measurements/0523-a-run-s-invocation-once-it-has-ended.md)):
  a stream journald takes up only once its run has ended -- the last lines
  a program wrote just before it ended, while journald was busy -- keeps
  its unit and carries no invocation, or the next run's where one has
  begun. With journald held, three runs' lines were read by their
  invocation none, by their unit after a cursor every one. Whether the
  later lines of a stream journald took up while the run lasted keep the
  run's invocation after it ended was not measured, and no reader counts
  on it. A run is therefore read by
  its unit after a cursor taken before its start, and one that goes on by
  its unit and main process; never by its invocation (C-JOURNAL-1).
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

> **Amended 2026-12-27** (diagnosticdetail, [decision 0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md)):
> debug is a level of every program, off unless the image's `diagnostics`
> block raises the program's component, and its entries go to the
> diagnostic record, journald's namespace `atomos-record`.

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
  block).

  > **Amended 2026-12-27** (diagnosticdetail, [decision 0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md) §9):
  > no longer so. The journal module writes `SplitMode=uid` (Q-557,
  > D-20261222-2155-2) and seals nothing (roadmap M4.123): each person
  > reads the entries of their own programs, and administrators, through
  > `adm`, all of them. There is no read path for a person's entries: no wrapper and no
  service that filters by `_UID` (the owner, ~10:55: no home-made read
  path). An administrator reads everything, through `atomos doctor` or
  `journalctl`.
  *Amended 2026-12-31* (D-20261222-2155-2; the owner, voice, 2026-12-22
  ~21:55; [Q-557](../QUESTIONS.md) changed back): the one file for
  everybody was made only for journald's sealing, which is switched off
  (Q-439 as amended), so the journal is split by person as systemd's
  standard has it (`SplitMode=uid`, [the journal](../modules/journal.md)):
  each person reads the entries of their own programs, in the file journald
  keeps for them, and neither another person's nor the system's; the rest
  is the administrators', through `adm`. Still no wrapper and no service
  filters by `_UID`; the person reads with journald's own reader. Her own
  file becomes personal detail, 7 days, once roadmap M7.117 ages it so
  ([decision
  0445](0445-one-privacy-concept-every-kind-of-data-about-a-person-declared-once.md)
  §3); until then it is kept as security evidence, as the rest of the
  journal is.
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

  > **Amended 2026-12-27** (diagnosticdetail, [decision 0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md)):
  > answered the other way. The owner asked for a debug mode of the whole
  > system (D-20261224-1439, which overtakes the coordinator's "not now",
  > D-20261222-2332-2), and a running machine's state is never changed by
  > hand (D-20261224-1421): the switch is the image's `diagnostics` block,
  > and there is none at run time.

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

> **Amended 2026-12-29** (diagnosticdetail, [decision 0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md)):
> the level gate is built, and takes the argument's place: `--frame-records`
> is gone, and the compositor's records, its diagnosis of ends and frames
> and its attribution of frames are debug lines, said through
> `atomos_journal::debug_to` where the image's `diagnostics` block raises
> the compositor (`DEBUG_INVOCATION`, read once at its start). The check of
> every frame stays a test's argument.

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

> **Amended 2026-12-29** (diagnosticdetail, [decision 0352](0352-one-switch-for-a-machine-s-diagnostic-detail.md);
> [Q-703](../QUESTIONS.md) settled): the attribution is no catalogue message
> any more -- `frames-attributed` is deleted -- but a debug line of the
> constant text "frames attributed to whom they are for", its counts as
> fields, said at the compositor's detail, which the image raises; there
> is no switch at run time.

## Amendment (2026-12-25, block desktopjournal): what the libraries a program links say

A desktop image's boot journal showed GTK's warnings beside atomos's
entries, said through GLib's own writer: no line of GTK's held to a
share, and the program named only where GLib had been told its name
(archreview-r24, R24-12). They are the program's entries too:

- **One writer of GLib's messages,** `atomos_desktop_kit::journal::library`,
  installed first in the `main` of every program that links GTK -- each app,
  the shell, the greeter, the polkit agent --, which the lint stage holds
  (the desktop's rulebook, R13.4). Each message GLib logs -- GLib's, GIO's,
  GTK's and libadwaita's warnings and criticals, and the failed checks
  (`g_return_if_fail`) of every library that says them through GLib,
  GStreamer's among them -- is an entry of §1: its priority the one
  GLib's own journald writer gives its level (an error `err`, a critical and
  a warning `warning`, a message `notice`), its domain (`GLIB_DOMAIN`) and
  every other field the library named that a client may write; what GLib's
  own writer drops dropped alike (a debug message of a domain
  `G_MESSAGES_DEBUG` does not name: §4); and what it ends the process for
  ended for alike once said (a level `G_DEBUG` makes fatal).
- **Its place is the library's** (`atomos_journal::entry::LibraryPlace`,
  which only `Entry::library` takes: a library's text is never an instance
  of the catalogue's, and is made apart from the program's own entries):
  `CODE_FILE`, `CODE_LINE` and `CODE_FUNC` as the library's build named
  them, not the program's line that hands the message on -- so that §3's
  limit holds each line of the library's to its own share, as it holds each
  of the program's. A message whose library names no place (GLib's older
  `g_log`, which GLib's and GTK's failed checks say through) is told by its
  head, its text up to the first `:`, where such a check names its
  function: each check its own share.
- **Not yet: GStreamer's own debug log** (`GST_WARNING`, `GST_ERROR` and
  the rest of `gstinfo.h`) does not go through GLib's logging, and is not
  routed. Its threshold is `GST_LEVEL_NONE` unless `GST_DEBUG` names one
  (`GST_LEVEL_DEFAULT`, read on GStreamer 1.26.2), so it says nothing
  unless asked; but where `GST_DEBUG` is set in a session -- the Camera,
  the Sound Recorder -- GStreamer writes its own format on standard error
  today, without §1's fields and without §3's limit. The queued block
  02-foreigndetail ends that: its log function
  (`gst_debug_add_log_function` once `gst_init` has run, GStreamer's
  default function removed) says each of its messages as an entry of §1,
  beside the debug switch it builds for the foreign programs.
- **Not yet: `atomos-clocks-alarms`,** the one program that links GLib and
  not GTK, keeps GLib's own writer, which sends to journald natively with
  GLib's fields but without §3's limit: the writer is the desktop kit's,
  which a service without GTK does not link. M22.427 ends that: the writer
  in a crate beneath the kit that links GLib alone, which the kit and the
  alarms service both link.

## Amended 2026-12-25: every entry a message, the two catalogues ruled, one say

The coordinator's ruling of 2026-12-23 21:17 (the brief journalsays,
archreview-r40 R40-3, its r41 and r47 addenda; roadmap M7.70), within
the owner's "diagnostics everywhere" of 2026-12-22. It amends §1, §2 and
§4 and the Consequences; what it does not name stands.

**The two catalogues stay two types.** atomos-catalogue's `Entry` is a
finding about a configuration, weighed and acknowledged (decision 0154);
atomos-journal's `Message` is something that happened on a running
machine, found by its 128-bit identifier in systemd's catalogue form.
They answer two questions and are not merged. What is one: **a name is
used once across both** (a test over both, `atomos-modules`'
`tests/journal.rs`); **one page form**: the journal's catalogue is
written by `cargo xtask generate messages` as the documentation's page
[`docs/warnings/journal/README.md`](../warnings/journal/README.md), in
the form of a finding's page -- its name, its subject, its kind
(operational), what it says and what to do -- beneath the findings' own
pages, which are still written by hand in a form of their own: generating
them from `atomos_catalogue` in this one form is roadmap M3.290, which
holds the remainder; and **where the same state is found at build and seen at run
time, the message names the finding** (`Message::finding`) instead of
explaining it again -- the catalogue's text and the page link it, and a
test holds every finding a message names to an entry of the
configuration's catalogue. The first is `pool-member-external`, which
names `pool-on-external-disks`.

**Every entry is an instance of a message (amends §1 and §4).** A program
says `atomos_journal::say(priority, &MESSAGE, text)`, or `say` of the
`&mut dyn Journal` it hands through its code -- the one `say`, in one
place; the 42 private `say` functions of 2026-12-24 go, crate by crate, as
their programs are converted. Each line of a program's source is a
message, with its identifier, its explanation and its remedy (someone acts
on it, or a test or a reader reads it), or it goes: there is still no
debug level (§4 stands) -- a line nobody acts on is not kept for a switch
that does not exist (Open, below). The program's name before its text goes
with its conversion: `SYSLOG_IDENTIFIER` says it, and its tests match
identities. A test reads a program's entries by identity, through
`atomos_journal::Recording` -- which keeps each entry's message,
priority, fields and line, and is a test's journal in the place of §1's
`Vec<u8>` -- or the message's name on a text stream
(`[version-below-minimum] ...`).

**Stated openly: a program that keeps the stream carries its message by
name only.** A program that keeps its standard error as its journal (§1:
the updater's oneshots, the ingress program, the pools helper, the
connection table's sizer, the USB gate's opening (`atomos-hotplug
open`), the time service's wait and its other words but its three
services, a helper that confines itself, the keyring) reaches journald
by the stream, which carries a line's priority and no
field: its entries hold no `MESSAGE_ID`, and their identity is the
message's name the text begins with, `[version-below-minimum] ...`, which
a claim or a test matches (with the data the entry says), never the
prose after it. They gain the field with the remedy for a datagram said
just before a program ends, roadmap M0.206.

The USB service, the real-time grant and the reflector, which wrote
text on their standard error before, now say natively, as every service
does: the entry that says why one of them cannot start, said just before
it ends, is the case roadmap M0.206 measures and mends, and until then
`journalctl -u` may miss it where `journalctl -t` (its
`SYSLOG_IDENTIFIER`) finds it.

**Only atomos-journal writes a priority's digits (amends §1).** `Priority`
has no `Display` any more: a word, and a level only atomos-journal reads;
the one record of the kernel's log for the programs that run before
journald is an entry's (`Entry::kernel_record`, since 2026-12-29). A program that wrote `<N>` text past atomos-journal -- the time
service, the realtime broker, the reflector, a confined helper (found at
foldh by archreview-r41) -- says its entries over a `Journal`, so that
every entry carries its place and its identity; the text scan of rule 27
for the digits `<N>` and for `eprint!` outside a `say` is gone, the type
and Clippy's `print_stderr` being the check.

**Free text cannot come back (r47).** A program not yet converted says its
free text as an `Entry::unidentified`, which Clippy refuses everywhere but
in the files of `ci/journal-unidentified.tsv` (`ci/owners.tsv`, §7a rule
17): a list of debts, each of the roadmap row whose block converts it
(M7.84 the session's and the desktop's services, M7.85 the security
services, M7.86 the network and machine services), which only shrinks
(C-LISTS-2). A new crate is born converted. The first converted, with this
amendment: atomos-time, atomos-update, atomos-ingress, atomos-pools,
atomos-printd and atomos-hotplug, and with them atomos-realtime,
atomos-reflect and atomos-confinement.

**A serving loop's failures** (`accepting`) are said as the catalogue's
`connection-not-accepted` and `accepting-again` by every converted
program.

The record of who decided: the ruling is the coordinator's; the
standard's reach stays the owner's of 2026-12-22.

## Amended 2026-12-26: the desktop's programs, what they say alike, and a serving loop's identity

Block journalsaysdesktop (roadmap M7.84) converted the session's and the
desktop's services, the compositor, the shell, the greeter and every app,
within the amendment of 2026-12-25. It adds three refinements of how a
message is declared; what it does not name stands.

- **What every app says alike is one message.** The desktop kit has no
  `say` of its own any more: an app says the one `say` of atomos-journal.
  Where a kind of failure is the same in every app -- the toolkit could
  not start, its translations, its resources, a setting, its search
  provider, the actions other apps offer on its files, a worker's panic,
  its page of the manual -- it is one message of
  `atomos_journal::message::desktop`, said by every app alike, and the
  entry's `SYSLOG_IDENTIFIER` names the app; a kind only one app has is a
  message of that app's own. A library that several programs link and
  only they (the apps' microphones) declares its messages for those
  programs together.
- **A serving loop's lines carry their identity from the loop's decision.**
  `atomos_serving::accepting` hands each line it decides to say with its
  message -- `connection-not-accepted` or `accepting-again` -- as a `Said`
  (priority, message, text), the one form of an entry held until it is
  said, which the compositor's parts hand its loop too. No program names
  those two messages by hand: a program that serves a socket alone serves
  by `accepting::serve`, and one whose loop waits on more than its socket
  (an event loop, a poll of several descriptors) decides by
  `accepting::Backoff`, which hands the same `Said`.
- **A booted machine's entries are read by `MESSAGE_ID` and their
  fields.** A program that speaks journald's native protocol carries its
  identity, and the data a reader acts on, as fields the console does not
  show: a test of a booted machine reads such an entry with
  `journalctl MESSAGE_ID=<id>` and picks among its instances by their
  fields (the compositor's, `atomos_journal::message::compositor::FIELDS`:
  the socket, each monitor and its size, a client's process and the bound
  it passed, a caller and why it was refused), never by the entry's text.
  Where it waits on the console, it waits for the program's name alone and
  proves the identity by the journal after. This narrows the brief of
  M7.84 knowingly: the console carries no field, so a wait on it can name
  no entry, only the program that said one.

The record of who decided: the coordinator's ruling of 2026-12-26, which
chose these three rules as they stand (the review's option (a)) -- the
shared `desktop` program and a program for a library's group of users,
`Said` from `accepting::Backoff`, and a booted test that waits on the
program's name on the console and proves `MESSAGE_ID` afterwards --
within the coordinator's ruling of 2026-12-23 and the owner's standard of
2026-12-22.

## Amended 2026-12-26: the unit decides how its processes reach the journal

Block shortprogramlines (roadmap M0.472, the short-program half of
M0.206). foldtrain3's cluster run of 2026-12-25 found atomos-node's
`cluster-join` saying its line by journald's socket and ending: on one
node of three the claim `k3s:started` did not find it under `k3s.service`.
`keep_the_stream()` (§1, "Exceptions, by reason") left the choice to each
`main`, and a `main` that forgot it -- `cluster-pods`, a second command
beside k3s, had no call -- lost its lines by chance; the ingress program
kept the stream for its long-running clients' service as well, by the same
unconditional call, and lost its fields there.

- **Measured** ([measurement 0431](../measurements/0431-a-short-program-s-lines-and-their-unit.md),
  systemd 257.13, a build machine of 64 cores at a load of 55 to 22, a
  program that says one line and ends, run 1000 times a round as a user's
  oneshot): said by the socket, 32 and 25 lines of 1000 had no unit; said
  by the stream, 2 and 12. A line said by the stream gave up every field
  but its priority and the program's name: `MESSAGE_ID`, `CODE_FILE`,
  `CODE_LINE`, `CODE_FUNC` and every field of the program's own
  (`ATOMOS_*`). The message's name stays at the head of the text, which a
  claim matches.
- **The stream is sure for root alone.** systemd names the unit in the
  stream's header as it opens it, but journald takes that name only from a
  peer whose user is root (`journald-stream.c`, `s->ucred.uid == 0`, 257
  and 263 alike): for any other it too reads the sender's `/proc`, once
  the first line is read, and a sender that ended is not there. A root
  unit's stream keeps its unit every time -- the oracle of
  `atomos-journal`'s `ended_sender` stops journald while its root sender
  says its line and ends --; a unit of its own user's loses it rarely
  rather than never: 2 to 16 times less often than by the socket in the
  two rounds, about 4 times over both (14 of 2000 against 57).
- **No way keeps both on systemd 257.** journald answers nothing on its
  socket, and its one barrier, `Synchronize` (`journalctl --sync`), is
  root's alone there (`/run/systemd/journal/io.systemd.journal`, `0600`)
  and waits until journald is idle and has written its files to disk.
  journald learns the sender's PID from the datagram itself
  (`SCM_CREDENTIALS`) and reads `/proc` only after it took it, so holding a
  process until the socket's queue is empty (`SIOCOUTQ`, by polling)
  leaves the race; no systemd up to 263 attributes a datagram by its
  sender's pidfd. `OBJECT_SYSTEMD_UNIT=` is a privileged program's about
  another unit, not about itself.
- **Decided by the unit, in one place.** What a unit is says whether its
  processes end by themselves, so the unit builder (`atomos-modules`,
  [systemd-unit](../modules/systemd-unit.md)) withholds `JOURNAL_STREAM`
  (`UnsetEnvironment=`, systemd.exec(5): the variable exists so that a
  program may upgrade from its stream to the native protocol) from every
  unit any of whose processes ends by itself -- a kind that ends
  (`Kind::ends`: a oneshot, a standing or held one, and a batch run whose
  start does not wait for its end, `Kind::Batch`, which a timer starts), an
  instance for one connection, a command beside its program -- and from
  one whose errors reach the console, which only the stream reaches; and
  a drop-in over a package's unit that adds a command withholds it too.
  systemd gives every process of a unit one environment, so a serving
  program beside such a command keeps the stream as well -- k3s, the
  leases' names (a script of the build's), unbound and ssh-agent today,
  none of them a program of atomos's: whatever each makes of the
  variable, its lines stay under its unit. A daemon that ends once
  nobody has asked it for a while -- the scan service, the device signer
  -- keeps its native lines and their fields for its whole life: only its
  last line is at risk, and the stream would not make even that sure for
  a unit not run as root. A timer starts only a run that ends and is
  over, a oneshot or a batch run. The program reads nothing of its own
  lifetime: `System` speaks natively exactly where the variable names its
  standard error (§1), as before.
- **Held by the build.** The audit of every image refuses a system unit,
  whoever wrote it, that runs a program of atomos's
  (`atomos_programs::PROGRAMS`) in a process that ends by itself -- a
  oneshot's, a timed service's, an accepted instance's, a command beside
  the program -- with the variable left (`Carries::Unattributable`), with
  its breakers (REQ-IMAGE-344, REQ-IMAGE-345). The person's own units are
  not read.
- **`keep_the_stream()` stays for one reason only:** a process whose own
  confinement holds no socket's call -- the network manager's engine --
  which its filter would end at its first entry; the calls of the
  updater, the pools helper, the ingress program, the connection table's
  sizer, the feeds, the search feed, the USB gate, the time service, the
  node's cluster commands and the keyring are gone with this amendment.
- **Stated openly: what a unit not run as root still loses on systemd
  257.** A program of a unit that ends, said by the stream, loses its
  unit now and then (2 and 12 lines of 1000 measured) and every field but
  its priority and name, always; a daemon that ends once idle, and a
  long-running program whose first entry is its last -- a start that
  fails --, say their last line natively, and `journalctl -u` may miss it.
- **Carried by M0.206, its precondition M24.78:** systemd 258 opened
  `Synchronize` to every user and bounded it: it answers once every entry
  queued before the call is written, without taking the journal's files
  offline (NEWS of 258). On it a program may say its lines natively and
  wait for that answer before it exits, and keep its unit and every
  field, root or not. systemd's own recipe (roadmap M24.78, v263) brings
  that version; once the images carry it in place of Debian's 257, the
  units that end name the stream again and `System` synchronises at its
  end, measured again then. No question to the owner is left in it.

## Amended 2026-12-28: what the build says, messages of the one catalogue

The owner's decision of 2026-12-27 (D-20261227-1953-2: `tracing` replaced
by atomos's own library; roadmap M0.553, the block ownevents), built to
this decision's design as the coordinator ruled on 2026-12-29 (the train
foldtrainsys): the design amended 2026-12-25 is the one way. It amends the
Context and §1; what it does not name stands.

**One way of logging, not two.** The build side -- `atomos-engine`, the
modules a build runs, the registry client `atomos-oci`, and the test kit --
no longer logs through `tracing`: what it says is the same `atomos-journal`
entry at the same priorities, an instance of a message of the one
catalogue as every entry is, said by
`atomos_journal::event!(priority, &MESSAGE, "text")` to whoever listens
rather than to a journal (`atomos_journal::event`): `atomos-output`'s
display, laid out for a person at a terminal as before (§6b, decision
0028) and handed the entry by the command line (`atomos_cli::events`), one
more output behind the entry beside journald's datagram and the text on
standard error; or a test's capture (`atomos_testkit::heard`), which a test
asks by the message (`Heard::of`), never by its prose. The build's messages
are the catalogue's program `atomos`, the command line
(`atomos_journal::message::build`), and the test kit's are `every test`'s
(`atomos_journal::message::test_kit`). The build side has no free text and
no constructor of its own: its entries are made by `Entry::new`, and
`Entry::unidentified` stays the debt form of the programs
`ci/journal-unidentified.tsv` names, and of no other. A warning stays the
configuration's catalogue's, said at the end (decision 0042); a message
said where the build finds the state a warning names names that finding
(`mirror-file-not-taken`, `source-failed` and `source-served-other-bytes`
name `mirror-passed-over`; `last-source-failed`, after which no place is
left to pass on to, names none).

**Debugging on the build host.** §4's "no debug level" is a running
machine's. On the build host a person asks for every line with `--verbose`
(decision 0028), and the build side says what only whoever looks for a
fault needs at `debug`, each line a message as every other.

**A line a program in the build sandbox wrote is text.** An entry's text
is UTF-8: the lines the build sandbox's programs write reach the display as
the catalogue's `program-wrote`, a malformed byte in them U+FFFD, as the
last of them kept for the build's error are. REQ-OUT-2's one exception
names both, and carrying them as bytes is roadmap M3.260. That `--verbose`
showed a malformed byte of them as `\xNN` before, and shows U+FFFD now, the
coordinator accepted on 2026-12-29 until M3.260, whose row names the
entry's field of bytes and the `\xNN` form as an item of its own.

**What the display shows.** With `--verbose`, an entry the display lays out
reads as its text on a stream reads -- the catalogue's name in brackets
before the message -- at its priority's word. The terminal's own lines keep
the form they had, which the goldens hold: without `--verbose`, an error
under `error:` and the line a running step shows of what it does now show
the message alone, without the name. Of a debug line, a constant text and
its facts in its fields (decision 0352), the running step shows only the
words its work is on -- the line a program wrote, a command run -- by the
fields the display names once (`atomos_output::log::DOING`); no other
debug line touches the step, and `--verbose` and the journal keep the text
and every field (the coordinator's ruling of 2026-12-30). A warning is no word of the display's
log: the build side's events take none, and its warnings are the
configuration's catalogue's (decision 0042). The spans the build side times
(`atomos_journal::span!`) go to the command's timeline.

**An image's catalogue holds what its programs say.** The catalogue is one,
and the documentation's page lists every message of it, the build's and the
test kit's beside the services', under the program that says them. The
catalogue an image carries (`/usr/lib/systemd/catalog/atomos.catalog`)
holds the messages of the programs that image runs: what is said on the
build host alone -- the build's and the test kit's, each program marked so
in the catalogue (`SaidOn::BuildHost`) -- is text no machine says, and ships
in no image (the coordinator's ruling of 2026-12-29; a test of the catalogue
holds it).

Where the Context says the build side logs through `tracing`, and §1 that
`tracing`'s subscribers are the build side's tool, the text stays as the
record of 2026-12-22.

## Amendment (2026-12-27, block stopwords): a program's last words follow its stop

**What was found, in systemd's source.** journald (systemd 257.13, the
version every image ships) attributes a native datagram by its sender's
`/proc`, read when it takes the datagram from its socket
(`journald-native.c:364`, `client_context_get` with no unit;
`journald-context.c:276-293`, `client_context_read_cgroup`). What it
learned of a living sender it keeps in a cache keyed by the process's
number, for at most five seconds where no stream pins it
(`journald-context.c:59-62`, `:552-590`); a stream pins its writer's entry
for as long as the stream is connected, but only from its first line on
(`journald-stream.c:268-275`), and journald reads the native socket and
each stream at one priority (`SD_EVENT_PRIORITY_NORMAL+5`,
`journald-native.c:551`, `journald-stream.c:700`), so a sender's last
datagram and its stream's end are read in either order. Nothing a
sender does makes its datagram safe: `SCM_CREDENTIALS` carries only the
process's own number, which `/proc` no longer answers once the process
is reaped; `OBJECT_PID=` is read the same way, and only from root
(`allow_object_pid`); waiting until journald has taken the datagram
(`SIOCOUTQ`, a send buffer of one) proves it received, not attributed --
journald reads `/proc` after the receive -- and is a poll. systemd 263,
the newest release, reads the same way; systemd's main branch, released
in none, keys the cache by the sender's pidfd (`SCM_PIDFD`), which keeps
a reaped sender's identity only from Linux 6.17. A stream's unit is named
in its header as systemd opens it and taken where the writer has ended
(`journald-context.c:285-291`; the oracle `ended_sender`).

**What is built.** The process's journal follows the stop the process
tells its service manager (`sd_notify(3)`'s `STOPPING=1`): every
notification it sends through `atomos_journal::notify` -- the one writer
of them -- tells its journal too, whether systemd listens or not. An
entry goes by the native protocol until the process tells it stops, with
the fields the native protocol alone carries (`CODE_FILE`, `CODE_LINE`),
whether it ever tells `READY=1` or not: a program that never says it
serves -- a oneshot, a helper, a `Type=simple` service, an app -- would
otherwise write bare text all its life and lose them, against this
decision's first paragraph. From `STOPPING=1` on, an entry without fields
of its own goes by the stream as text -- an entry of the catalogue with
its message's name before its text, as the amendment of 2026-12-25
carries one on a stream -- where journald keeps its unit though the
process has ended; the stop is for good, as systemd reads the words (`STOPPING=`
wins). A program tells the stop by one function alone,
`notify::last_words`, which tells `STOPPING=1` and then says its last
lines: a main calls it on the error it ends with -- a start that fails
among them, before any `READY=1` -- and a service where it ends, asked
to or of itself. A program whose whole work is short and ends right after
it -- a timer's oneshot (the feeds, the exchange rates, the update's
steps, the pools' check), an instance for one connection (the search
feed), the cluster's helpers that k3s starts after (whose `k3s starts:`
was the case of this row) -- says that work as its last words: its main
runs it inside `last_words` told to `Systemd::default()`, which no
service manager listens on, so that the process's journal alone hears the
stop; its lines go by the stream all its short life, without the place
fields, where its unit gives it `JOURNAL_STREAM` all the same (a unit
whose processes end by themselves withholds it, as amended 2026-12-26,
and nothing of this changes that). The repository's rule C-JOURNAL-2
refuses the word told by hand anywhere but atomos-journal. A panic's message goes to standard
error, the stream, by Rust's own hook, and keeps its unit the same way.
systemd keeps a failure's result and its restart after a stop by
notification (`service.c:4694-4699`, `:2298-2314`: "as if we SIGTERM'd
it"). `keep_the_stream()` stays as amended 2026-12-26: the journal of
a program that confines itself to its standard error (the network
manager's engine, decision 0139), every entry text there, journald's
socket never opened.

**Where the unit is.** A service whose unit puts it in a session of its
own (`PAMName=`: the desktop's compositor) runs in the session's scope,
and journald files its lines -- living or ended, by either way -- under
`session-<n>.scope`, never under the service: `journalctl -u` on the
service does not find them. The QEMU claims of this block count such lines
apart, kept under the scope the process lived in.

**What it costs, stated openly.** An entry said by the stream carries
its priority and the unit's identifier, and not the caller's place
(`CODE_FILE`, `CODE_LINE`, `CODE_FUNC`), which the native protocol alone
carries: the price of the unit for a program's last words alone. A text
of several lines said by the stream becomes one entry a line, and an
entry of the catalogue carries its message by its name in its text, not
as `MESSAGE_ID`. An entry with fields of its own still goes by the native
protocol at every stage (archreview-r32 R32-13): said as a process ends,
it may still lose its unit, and is found by its `MESSAGE_ID` and its
program's name, as the paragraph "Stated openly" says; so may an entry
of a program that ends without telling its stop -- one whose last
line is no error of its main's -- which review holds.

## Amendment (2026-12-30, block journalnames2): a library's text withheld

A library's message writes what the library was handed: GIO's and GTK's
name a person's file, a window's title or a document's ("Error opening
file /home/..."), which no entry holds at any level (CONTRIBUTING §12d,
REQ-SEC-250; the coordinator's ruling of 2026-12-30). The one writer of
GLib's messages, `atomos_desktop_kit::journal::library`, says each by its
domain, its level and its place alone: its text is withheld at every
level, debug too ("a message of Gtk's (its text withheld)"), and of the
fields the library named only `GLIB_DOMAIN` is said. A message of GLib's
older interface, which names no place, is placed at the function a failed
check names at the head of its text (`gtk_widget_get_parent: assertion
... failed`) where that head is a function's name and nothing else, so
that each check keeps its own share of §3's limit; the head of any other
form is not said, and such messages share their domain's line. A
developer reads a library's text in a test, whose harness keeps it, or in
the library's source at the place the entry names.

## Amended 2026-12-29: one catalogue, one type

The coordinator's ruling of 2026-12-27 04:15 (coretech-r7 Q2, R33-6, the
brief onecatalogue; the owner's priority 0 of D-20261226-2153, "use what
atomos has"). It amends §2 and the amendment of 2026-12-25, whose "the two
catalogues stay two types" it overrules; what it does not name stands.

**A message is an entry of the one catalogue.** atomos-journal's
`Message` is gone: every message a program says is an
`atomos_catalogue::Entry` -- declared where it was, a module for each
program (`messages!`), with its identifier, its kind, its title (the
catalogue's `Subject`) and, beside the facts every entry has, its
`MESSAGE_ID` (`Entry::message_id`, 128 bits drawn once and kept, never
derived from the text) and what it means and what to do
(`Entry::logged`). atomos-catalogue is a leaf on nothing, so atomos-journal
links it (§5's direction: the journal says an entry, the catalogue knows
no journal) and PID 1 and the helpers pay for no more than the entries they
say. A second declaration of a kind, a title or a remedy has no type to be
written in.

**How a log message is told from a finding: its kind.** A message that is
no finding -- a program's start, a connection accepted, a state reached as
expected -- is of the information kind; one that says what the machine met
is a finding of the operational kind, and decision 0154's kinds govern
every finding as before. Every logged entry is filed under what it is
about, decision 0154's categories -- security, reliability, the run, the
hardware, the test; a message of the information kind is of the run --,
known by that operation alone, never acknowledged and never weighed. A check of a running machine
(`runtime`) its program says is listed among the program's messages as it
is, its text its check's.

**`MESSAGE_ID` comes from an entry alone.** atomos-journal writes the field
from `Entry::message_id` and from nothing else: `MESSAGE_ID` is no name a
field of a program's own may have (`FieldName::new` refuses it, failing the
build in a `const`; `checked` refuses it of a library), and a name made at
run time that comes out so is never written. systemd's own messages that
atomos reads are foreign entries (`atomos_catalogue::journal::systemd`):
systemd's identifier and subject and no text of atomos's, so that a reader
selects them as it selects atomos's, and a test's breaker that imitates
systemd writes one through its entry, its identifier with it, never by a
field of its own.

**Written once.** systemd's catalogue file is written by the catalogue's one
writer (`atomos_catalogue::journal::catalogue`), a stanza for each entry
with text, none for a foreign one; the page of the messages is written from
the same entries; a text the format cannot say -- a line break, a line
that begins with `--` -- is refused with its entry named
(`atomos_catalogue::journal::Unsayable`). Every journal entry's
`MESSAGE_ID` is the one it had, but for the health watch's two messages of
a sensor past a limit, which said what the runtime checks of temperatures
and alarms say: the watch says those checks' entries, each with an
identifier of its own, and no reader selected the two.

Stated openly: the findings' pages and the runtime entries' pages are still
written by their own writers (`docs/warnings/runtime/` by atomos-catalogue's
test, the messages' page by `cargo xtask build generated messages`) until the one
page writer of the brief explainwarnings lands, which takes all three; a
stanza names no page's address (`Documentation:`) until that writer's
`atomos_output::warning_page` is on the tree.

