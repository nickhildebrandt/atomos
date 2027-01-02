# 0409 -- What a window can do, a command can do: one function, two faces; one command-line standard for every program

**Date:** 2026-12-28 · **Status:** amended 2026-12-31 by 0457 (point 4: an
action declares its parameter, result and effect, and every interactive
handler is bound to a declared action; point 2's screen capture and
clipboard for AI clients, each by a grant of its own); accepted: points 1,
3, 5 and 7's choice -- a command for what a window does and makes sense on
a command line, on the same library, the app bringing it, app and command
chosen apart, the commands on a standard that follows the industry's --
the owner's (2026-12-27 15:26, D-20261227-1526-25), and the Fonts and
Characters apps dropped with their commands (D-20261227-1526-29); point
2's terminal and point 4's command shown, the coordinator's on the owner's
earlier words (2026-12-27 16:27, D-20261227-1627 and -1627-2, the study's
questions F1 and F2); point 11 the owner's (2026-12-27 19:36,
D-20261227-1936-3), its compatible programs' locale the coordinator's
ruling (2026-12-28, on the block's review); the rest the design of the study commandparity
(2026-12-27, its sections 4 to 7), taken at the coordinator's intake of
the study (2026-12-27 16:27, its briefs queued), recorded by the block
commandparityrecord; its commands' names overtaken by the ruled tree
(D-20261229-2331, 2026-12-29; the command-line standard's CLI-174): a
command of atomos's own is `atomos ...`, and the separate programs named
here (`archive`, `transcode`, `metadata`, `pdf`, `qr`, `search`,
`lsnetwork`) are read as the functions that tree's rows give a name ·
**Paragraphs:** §6b, §10, §3, §5 · roadmap M3.324 ·
**Evidence:** the study commandparity's report and its four strands (how
macOS, Windows, Android, GNOME, PowerShell and ChromeOS give a window's
function a command; every app's functions against commands; the standard
held to POSIX, GNU, clig.dev, git, systemd, cargo, kubectl and gh; the
packaging of a command beside its app), and its independent review ·
**Amends:**
[0285](0285-the-command-line-standard.md) (the standard every program's:
Parts A, B and C, a scope on every rule; the exit statuses 130 and 141
and CLI-075's sentence on `-h` withdrawn);
[0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
(Files recommends its commands; the archive manager's options leave for
`archive`);
[0302](0302-what-a-machine-says-of-itself.md) (its point 14,
D-20261223-0444, read as the status tools' rule);
[0323](0323-one-description-per-program-on-systemd.md) (its point 4: a
command lays its engine's profile on itself);
[0068](0068-every-program-names-its-commit.md) (a compatible program's
`--version` names atomos as its package on its first line, the build's
line on its second); the owner's D-20261223-0444 and D-20261223-0317 for
app commands; roadmap M12.32 (the File Roller options leave) ·
**Relates:** Q-422, Q-501, Q-589, D-20261223-0251, D-20261223-0659-4,
D-20261223-0828, D-20261223-0852-2, D-20261224-0145-2, D-20261224-0145-4,
D-20261226-1736, D-20261226-1701, D-20261227-1526-3, D-20261227-1526-24,
D-20261227-1912-7, D-20261227-2310, decisions 0071, 0216, 0264, 0298,
0318 and 0399; the record 0299 of the commands domain, not in this tree
yet, and the record 0335 of the operations service (their notes below) ·
**Amended by:** [0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(2026-12-31, D-20261231-1818 and the coordinator's rulings Q2 and N4:
point 4's declaration holds parameter, result and effect; point 2's
capture and clipboard for AI clients)

## Context

The owner, 2026-12-27 15:26 (D-20261227-1526-25): for everything an app
does in a window that makes sense on a command line, a command; on the
same library as the app; the app brings it; app and command chosen apart,
so that a server carries the command alone; and the commands follow a
standard of atomos's that follows the industry's and serves other programs
too. Before this record no app function had a command but two inside GTK
binaries (the Calculator's `--solve`, the archive manager's File Roller
options), the table of programs had no role for a command typed by name,
and the command-line standard (0285) was written for the one program
`atomos`: for any other it forbade what POSIX and GNU ask of a utility on
files -- several operands, standard input when none is named.

The study commandparity read how the large systems do it. Three patterns:
one declared list of functions with several faces (Apple's App Intents,
Windows' App Actions, Android's AppFunctions, GNOME's GActions), none of
which gives a real shell command; separate tools on one library or service
(`diskutil`, `sips`, `udisksctl`, `gio`, ffmpeg, exiftool), which drift --
the command a subset of the window, or a second engine (`Expand-Archive`
reads ZIP alone while Explorer reads 7z and RAR); and the window starting
the command (File Roller, Ark), bound to parsing text. Real parity puts the
function in one place beneath both faces as peers (PowerShell's
administration windows, ChromeOS's `crosh`, Fuchsia's `ffx`); the best
show a window's act as its command (Active Directory Administrative
Center). None makes every window action declare its command by
construction.

## Decision

1. **The test.** A function of an app's window gets a command when its
   input can be named without seeing it, its result means something
   without a window, and it is no act of looking or of the hand. Every
   other function is listed with its reason. The test holds for every app
   and every part of the desktop a person uses.
2. **Same authority, never more.** A command does what the window does,
   for the same person, under the same grants and confirmations. A command
   typed in a terminal acts as the signed-in person and may use the
   services its window uses, with the same confirmations (D-20261227-1627);
   each such service names "the person in a terminal" by one way of its
   own, which 00-confinementwhole designs (a service knows its caller by
   its unit today, decision 0216). Camera, microphone, screen capture and
   reading the clipboard stay the windows', as in the newest GNOME. The
   status tools stay read-only (D-20261223-0444, the B3 family of the
   standard); a change to what a project declares stays the workstation
   `atomos`'s signed act (0302). D-20261223-0444 and corecommands' OWN-1
   to OWN-12 are so amended for app commands, which act; and
   D-20261223-0317 for the two that ask outside the machine, `weather`
   and the Calculator's currencies, which the owner's -25 covers.
3. **One library, two faces.** The function's code is the library's the
   app uses; app and command are thin over it. No command drives a
   window, no window runs a command or reads its text, no app has a batch
   mode: the Calculator's `--solve` and the archive manager's options
   leave with the blocks that replace them (03-calculatorcommand,
   05-archivesinfiles). Where a GNU-compatible command covers a function
   (copy, move, remove, list, `du`, `grep`, `sed`), it is that function's
   command with GNU's semantics, on one file-system layer with the
   window's engine; otherwise the command is the window's function
   exactly.
4. **Parity by declaration.** Every action of a window on atomos's own
   UI library (D-20261226-1736) declares the command that does the same,
   or a reason from a closed list -- an act of looking, an act of the
   hand, the window's own state, a security reason with its decision --
   with no default, so that an undeclared action does not compile
   (05-actionparity). [The parity table](../cli/parity.md) is written from
   the declarations and joined with every program's surface; until an
   app is ported, its rows are written by hand and dated, and its port
   replaces them: the apps are GTK programs, which take no new work
   (D-20261226-1736), so no declaration can be written in them. Each command is held to the window's result by a
   differential test over the library's model. A window shows the command
   of an act where the image carries that command (D-20261227-1627-2;
   06-showascommand).
5. **Every block keeps parity.** A block that adds a function passing
   point 1 to a window adds its command and its row of the parity table
   in the same block (CONTRIBUTING §10); one that fails the test adds its
   row with its reason.
6. **The commands and their names.** `archive`, `transcode`, `metadata`,
   `trash` with trash-cli's siblings, `pdf`, `qr`, `calculator`,
   `search`, `xdg-open`, `lp` with `lpstat` and `cancel`, `scanner`,
   `drive`, `weather`, `alarm`, `timer`, `operations`, and the Settings'
   commands, each with its carrier in the parity table. A name is the
   world's where its contract fits (`lp`, `xdg-open`, trash-cli's), never
   a familiar name whose contract atomos would break (`transcode`, not
   ImageMagick's `convert`; `search`, not `locate`, which promises a
   database of the machine; `archive`, not a `tar` that reads 7z, which
   would no longer be GNU's).
7. **Carriage.** A command is a row of the table of programs: the role
   `command`, `/usr/bin/<name>`, the names it answers to, its completion
   scripts written from its model (02-commandrole). An app recommends its commands by 0264's
   `recommends`, no new edge; a command alone is named in the image file's
   `components`, projectlayout's word; a command that needs a service
   declares it and is refused where the service cannot run. Each is built
   once (0318), and no kind of machine chooses anything
   (D-20261223-0828). No command's closure holds a toolkit crate.
8. **Confinement.** One profile per pure-Rust engine -- its Landlock
   paths, its traced system-call list, its limits -- written once by
   0323's compiler, laid by the helper on itself where the app or a
   service starts it, and by the command on itself before the first
   foreign byte. An engine under a §3 exception (FFmpeg: only
   `atomos-media-host` links it) stays in its helper, which the command
   starts as a service does (D-20261223-0659-4: commands may start the
   programs they need).
9. **Foundation.** `atomos-arguments` reads every command line and holds
   the exit table and the program entry -- the signals, SIGPIPE;
   `atomos-output` writes, with one envelope for every own program's
   `--json`; `atomos-commands-common` is the compatible family's writer
   alone.
10. **The standard is every program's**
    ([docs/cli/standard.md](../cli/standard.md)): Part A for every
    program, written without atomos's crates so that another project can
    follow it, atomos's bindings in its annex; Part B for the families --
    B1 command suites with one verb vocabulary for every suite, B2
    utilities on files and streams, B3 status tools, B4 compatible
    programs, whose reference decides what a script or a person observes,
    their departures a closed list declared in each model; Part C for
    `atomos`. No identifier is renumbered: a rule made wider is a new one
    from CLI-100 upward, and an old one keeps its narrowest meaning. The
    exit statuses 130 and 141 are withdrawn as statuses: an interrupted
    program cleans up and ends by the signal itself, so that the shell
    stops its script (POSIX XCU 1.4), and a program whose reader went away
    ends by SIGPIPE; a caller that is no shell sees a child ended by a
    signal -- a departure from the table of the review the owner adopted
    (Q-501) in the mechanism alone, since a shell still says 130 and 141.
    CLI-075's sentence that `-h` leaves is withdrawn: `-h` is the
    whole `--help` in the suites, the utilities and the status tools, and
    a compatible program keeps its reference's `-h`. Kept on the owner's
    Q-501 against the industry's sources: no `--quiet` and no `--color` in
    an own program, `NO_COLOR` over `FORCE_COLOR`. Decided here: a
    compatible program's `--version` says `NAME (atomos) VERSION` on its
    first line and 0068's line on its second, amending 0068 for that
    family; a status tool's "not found" exits 1; names are whole words with
    no length rule; an option's help is a capitalised phrase with no full
    stop.

    **Amended 2027-01-01** (the coordinator's ruling of 2026-12-31 05:43
    on simpler-r48 V2 (a); written by climovefields, roadmap M3.220): the
    standard's table B1, the one verb vocabulary, follows the ruled tree's
    verbs (D-20261229-2331): `convert` in place of `render`, `benchmark`
    in place of `measure`, and a file's fields by `metadata show`, `set`
    and `delete` in place of `unset`; no Not cell forbids a verb the
    ruled tree has; the Disks function's commands are the ruled noun
    `disk`'s, `drive` the drive service's (D-20261229-2306-2); and a ruled
    verb enters the rows `atomos` is held to with the block that builds its
    command. The precedence sentence of the standard covers verbs as it
    covers programs' names.
11. **Language.** Every command's text for people is English, whatever
    the person's language, with no message catalogue (the owner,
    D-20261227-1936-3; the record 0413 of 00-languagerecord); a command
    for an app's function says the window's English words for the same
    things. An own program's output depends on no locale. A compatible
    program keeps its reference's behaviour by the person's locale in
    sorting, numbers and dates, as GNU compatibility needs; only its
    messages are English, by `LC_MESSAGES` alone (the coordinator's
    R89-11). The coordinator's "no locale-dependent output for a command"
    (2026-12-27 20:28) is the language of messages, which every program
    keeps (the coordinator's ruling of 2026-12-28, on the block's review);
    the differential oracle compares a compatible program with its
    reference under `LC_ALL=C` and under `de_DE.UTF-8`.
12. **Services and the terminal.** As point 2 (D-20261227-1627): the
    commands that need a service of the session or the machine -- the
    search, opening a file with its app, printing, scanning, people's
    media, alarms, timers, the weather, the operations of a person's long
    work, the Settings' run-time acts -- are built on the one way of
    00-confinementwhole for each service to know "the person in a
    terminal".

## Alternatives

- **A generic action command** (`gapplication action`): untyped, and it
  needs a running window.
- **A batch mode in the app**: it needs a display, and the app's toolkit
  on a server.
- **One `files` command for everything**: the owner asked for single
  programs a server can carry.
- **A `tar` that also reads 7z and RAR**, as Windows' and macOS's bsdtar:
  atomos's `tar` is GNU's (D-20261223-0251), and GNU tar's `-a`,
  `--format` and exit statuses would change.
- **An exhaustive map of the operations service's kinds to commands**: the
  dependency rules forbid it, and it proves syntax, not the same work.
- **The standard widened in place, an id's meaning made wider**: every
  test's `Verifies:` would then claim more than it tests.
- **A translated command line**, which the study first proposed: the
  owner chose English throughout (D-20261227-1936-3).

## Consequences

- About twenty blocks carry it (the study's section 8): 02-commandrole,
  03-everyprogramstandard, 05-actionparity, and the commands of the parity
  table. A window function without its command, or an action without its
  declaration, is refused.
- **Who reads 130 and 141 today** (read 2026-12-28 on develop 8e9f68344f;
  03-everyprogramstandard changes each with the program entry):
  `atomos-output` exits 141 on any failure to write standard output,
  `ENOSPC` and `EIO` too, which CLI-118 makes a failure and SIGPIPE's
  end alone a reader gone; atomos-ci's driver, release step, verdict and
  programs runner exit `128 + n` after a signal, and three of its callers
  (the reaper, the stage, the manual's run) pass a child's signal on as a
  number, where they are to end by the signal; the desktop test kit's
  harness reads a child ended by SIGPIPE as a crash; atomos-ci's hardware
  runner reads systemd's `ExecMainStatus` alone, so a harness ended by a
  signal reads as exit 2 or 13 (a defect today); the backup endpoint's two
  generated scripts trap SIGINT and SIGPIPE into `exit 130` and `exit
  141`. No test asserts 130 or 141, and no caller matches either number.
- **The record 0299** (the commands domain, written by 41-commandsbase)
  says, when it lands: its rights table is point 8's engine profile, one
  source of walls with 0323's compiler; its grammar is family B4 of the
  standard; its commands' `--version` is CLI-165's; and it names this
  record among its relations. **The record 0335** (the operations service,
  landed with opservice1) is to gain -- planned, not yet written into it --
  the note that every kind of its work that passes point 1 has its command
  (`operations` for the person's long work, F1's commands) and that its
  copy engine and the Core Commands' `cp` share one file-system layer
  (44-commandsfiles1).
- To reverse it is to drop the parity field and its table, and to scope
  the standard back to `atomos`; nothing shipped depends on it before the
  commands are built.

## Amended 2026-12-31: an action's parameter, result and effect

[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(the owner's D-20261231-1818: "Every action is declared once and serves
menu, shortcut, command and tool alike"; the coordinator's rulings Q2 and
N4 of 2026-12-31 on the study 00-aiinterface):

- **Point 4:** the declaration of every action of a window on atomos's own
  UI library holds, beside the command that does the same or its reason,
  the types of its parameter and its result and its effect, one of
  `reads`, `changes`, `destroys`, `sends`, `grants` or `pays`. The
  declared effect is the floor; the app's runtime computes each call's
  effect from its arguments by the commands' tables (0285 as amended by
  0457). Where the action names its command, its effect is the effect of
  the command line the action runs, flags included, as the commands' model
  gives it -- not its verb's alone. Every interactive handler of a window
  is bound to a declared action, so that a handler bound to none does not
  compile; a menu entry, a shortcut, a command and a tool of the AI
  interface are faces of the one declaration (05-actionparity,
  00-aideclarations).
- **Point 2:** "Camera, microphone, screen capture and reading the
  clipboard stay the windows'" holds for commands typed in a terminal; for
  an AI client through the AI interface, a picture of an own library's
  window comes under its `read` grant with secrets masked, and a foreign
  window's picture and reading the clipboard each by a grant of its own
  (N4; 0457 point 8). Camera and microphone stay the windows'.
