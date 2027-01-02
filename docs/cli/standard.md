# The command-line standard of atomos's programs

One written standard for every program atomos makes that a person or a
script runs by its name: the `atomos` tool, the commands that do what an
app's window does (`archive`, `transcode`, `metadata`, `pdf` and the rest
of [decision
0409](../decisions/0409-what-a-window-can-do-a-command-can-do.md)), the
status tools (`lsnetwork`, `resmon`, atomos's `status`), and the commands
compatible with GNU's and other established tools. Where a program's name
below is one of atomos's own commands outside `atomos`, the later ruled
tree holds (D-20261229-2331, [CLI-174](#c4-the-tree-as-ruled)): the
command is `atomos ...`, by the row of its old name in that part's
synonyms answered (`transcode` is `media convert`, `lsnetwork` is
`network`); the names of decision 0409, recorded 2026-12-28, stand as its
functions, not as programs' names. So do the verbs: where B1's vocabulary
and the ruled tree's verbs said one act by two words, the ruled tree's
word holds (the coordinator's ruling of 2026-12-31 05:43, simpler-r48 V2
(a)). It is modelled on the command lines of renowned projects (cargo,
git, gh, kubectl, systemctl, GNU coreutils) and on the written guidelines
behind them: the Command Line Interface Guidelines (clig.dev),
POSIX.1-2024's Utility Syntax Guidelines (XBD 12.2) and Utility
Description Defaults (XCU 1.4), the GNU Coding Standards on command-line
interfaces, `--help` and `--version`, no-color.org and force-color.org,
JSON Lines and the XDG Base Directory Specification. Part A is written so
that another project's program can follow it as it follows clig.dev;
atomos's own means of following it are the
[annex](#annex-atomoss-bindings).

The owner asked for it on 2026-12-13 ([Q-422](../QUESTIONS.md): one
uniform command line, a written standard and a check in CI, `admin` the
one abbreviation, every irreversible act confirmed by the typed name of
what is lost), adopted the review that completes it on 2026-12-16
([Q-501](../QUESTIONS.md): central verbosity, `--yes`, a global `--json`,
one exit-code table, checked continuously, the enforcement first), and
made it every program's on 2026-12-27 (D-20261227-1526-25: what a window
can do and makes sense on a command line, a command does too; "the
commands follow our standard, which follows the industry's"). The
roadmap rows are [M3.39, M3.40 and M3.324](../planning/roadmap.md); the
records are [decision 0285](../decisions/0285-the-command-line-standard.md)
and decision 0409, which amends it.

**Status.** Written 2026-12-22 for `atomos`; made every program's
2026-12-28 (decision 0409): Parts A and B, the scope of every rule, and
the one verb vocabulary of every command suite. `atomos`'s grammar is held
to it by the tree test from 2026-12-22 on; what the grammar departs from
today is the gaps list, a schedule the roadmap's blocks M3.41 to M3.45
work down. A rule whose check is not built yet binds review until it is,
and its row names the block that builds it. Every other program's
grammar is held by the same checks, each read over the rules of the
program's family, once 03-everyprogramstandard gives each program its
family in its model and runs the tree test and the surface over every
program; until then Parts A and B bind those programs by review. Since
2026-12-24 the rules name the model of `atomos-arguments`, atomos's one
reader of command lines, which reads every word as GNU's getopt_long does
(the owner's decision of 2026-12-23, D-20261223-0659-4; [decision
0071](../decisions/0071-the-command-reference-from-the-grammar.md) as
amended); `atomos` keeps its grammar declared to clap, and the tree test
reads that grammar, until 25-climove (roadmap M3.220) moves it onto the
model. Since 2026-12-29 the command line's whole tree is ruled
(D-20261229-2331; written 2026-12-30, roadmap M3.371): the part [The tree, as
ruled](#c4-the-tree-as-ruled) holds its rules, CLI-174 to CLI-180, and every
word the tree is to have, each with the block that builds it; the lists of
the parts before it stay what the grammar is today.

## How to read this standard

Each rule has a stable identifier, `CLI-<n>`, never reused or renumbered: a
rule withdrawn keeps its row and says why (decision 0279, draft, §1). An
identifier keeps the narrowest meaning its text had: where a rule written
for `atomos` holds for more programs in a wider form, the wider form is a
rule of its own with a new identifier, from CLI-100 upward (Part A 100 to
132, B2 140 to 145, B3 150 to 153, B4 160 to 165, B1 170 to 173), so that
a test's `Verifies: CLI-021` keeps meaning what it meant. The level is
RFC 2119's: **MUST**, **MUST NOT**, **SHOULD**.

The **Scope** column says which programs a rule binds; a program follows
Part A and the part of its family, and declares its family in its model:

| Scope | Programs | Today and planned |
| --- | --- | --- |
| A | Every program | -- |
| B1 | A command suite: `<program> <verb>` or `<program> <noun> <verb>` | `atomos`; `archive`, `metadata`, `pdf`, `qr`, `calculator`, `scanner`, `drive`, `credentials`, the session's and the Settings' commands |
| B2 | A utility on files and streams: `<program> [OPTION]... [FILE]...` | `transcode`; the file operands of a suite's commands |
| B3 | A status tool: says how something is, and changes nothing | `lsnetwork`, `resmon`'s views, atomos's `status`; `search`, an answer from the person's index of names (its `--content` a flag, CLI-005) |
| B4 | A compatible program: an established program is its reference | the Core Commands (GNU's coreutils, findutils, grep, sed, tar and the rest of the domain's list); `trash` and its siblings (trash-cli); `xdg-open` (xdg-utils); `lp`, `lpstat`, `cancel` (POSIX) |
| C | The `atomos` tool alone | -- |

A command of a suite may be a status tool too (atomos's `status` is B1 and
B3). An **own program** is one of families B1 to B3: a program whose
form atomos decides, where a compatible program's form is its
reference's. Where a family's rule and Part A differ, the family's rule names the
Part A rule it narrows; a compatible program's departures from Parts A
and C are the closed list of CLI-161, each declared in its model, never a
gap.

The last column names the check that holds the rule, and its class
(decision 0279, draft, §2: **P** positive, a property of the whole thing;
**C** construction, the wrong state unrepresentable; **T** a property of
the tests' inventory; **S** a security invariant, with its reason). It
names what holds the rule for `atomos` today, and for another program the
block that builds its check:

| Check | What it is | Where it runs |
| --- | --- | --- |
| **tree** | `atomos_cli::command_line::standard::CHECKS`: each check walks the grammar, `atomos_cli::command_line::command()`, declares the rules it verifies (`verifies`, the trace of decision 0259's `Verifies:`) and its class, and is proved on grammars that break each rule, by every departure it must find there and no other, and on one that keeps them all | stage 2, `affected`, whenever the grammar, this page or the gaps list changes |
| **surface** | the golden test of `docs/cli/surface.txt`, written from the grammar | stage 2, likewise |
| **documented** | `tests/documented.rs` and `tests/readme.rs`: every `$ atomos ...` line of the help, the README, `docs/` but its records (`decisions/`, `measurements/`, `planning/`, which keep what was typed on their day) and the manual taken by the grammar | stage 2, likewise |
| **run** | a test that runs the built program | stage 2 |
| **review** | the intake's checklist, until a check exists | the coordinator's intake |

**Where the grammar departs.** The rule the owner adopted with the review
(Q-501), word for word:

> Departures from these rules that are not mended yet are listed in
> `ci/cli-gaps.tsv` (command, rule), which only shrinks; no row is added
> after it is created (CLI-090).

The list is `ci/cli-standard-gaps.tsv`, and the rule's identifier here is
CLI-095 (Part C). It lists every departure the tree test finds today, a
row each, in the form of the debt rows of decision 0279 §5: an
identifier, the departure (`CLI-022 atomos vault set`), why, the decision
or question, the roadmap row that mends it, and the day it is mended by.
The tree test fails a departure the list does not name -- naming the
rule, the command and what to build, never a row to add -- and a row no
departure needs any longer. That no row is added is held by the debt
table of decision 0279 §5, which compares every debt list with its base by
one mechanism (standardsdebt builds it); until it lands, by the intake's
review. Today the list holds `atomos`'s departures; a program's grammar
held to the standard later (03-everyprogramstandard) comes with no
departure, since a program that is new to the check is built to it.

**What a window can do, a command can do** (decision 0409). A function
of an app's window gets a command where its input can be named without
seeing it, its result means something without a window, and it is no act
of looking or of the hand; [the parity table](parity.md) lists every
function of every app with its command, or with the reason it has none.
A block that adds such a function to a window adds its command and its
row there in the same block (CONTRIBUTING §10).

## Part A. Every program

What every program holds, whatever its family. Part A names no crate of
atomos's; the annex says how atomos's own programs meet it.

### A.1 Names and syntax

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-100 | MUST | A | Every name -- the program's, a command word, a long option -- is lower-case ASCII words joined by single hyphens, the words whole (no length rule bends a word). A command word or an option has one name and no alias (B4: the reference's names and synonyms, CLI-161). | POSIX XBD 12.2 guidelines 1 and 2; GNU Coding Standards, the table of long options | review; for `atomos` the tree's CLI-004 and CLI-082 |
| CLI-113 | MUST | A | Options are read as glibc's `getopt_long` reads them: clustered short options, `-oARG` and `-o ARG`, `--name=ARG` and `--name ARG`, an optional option-argument only in the stuck form (`--yes=sdc`), operands and options in any order unless `POSIXLY_CORRECT` is set or the program needs the order (`env`), `--` ending the options; a long name taken by any prefix that names it alone, except an option that confirms an irreversible act or lifts a safeguard, which is taken only whole (GNU `rm`'s `--no-preserve-root`); whatever a program writes for another program to run names every option whole. A program whose words are an expression keeps its language (`find`, `test`, `expr`, `echo`, `printf`, `dd`). | the owner, D-20261223-0659-4; GNU Coding Standards 4.8; POSIX XBD 12.1 item 2.2, guideline 10; gitcli | construction (C): the reader of every program's command line (annex) |
| CLI-131 | MUST | A | What a program does never depends on the name it was started by, but where a declared multi-call program's name chooses among its programs. | GNU Coding Standards, User Interfaces | review |
| CLI-006 | MUST | A | A command not for people begins with `__` and is hidden; nothing else is hidden. | builder | tree (P) |
| CLI-027 | MUST | A | A structured value -- an enumeration, `KEY=VALUE`, a right -- is read by the program's typed reading of its option, and a choice as gnulib's argmatch reads it, so that a wrong one exits with the program's usage status (2 in the table of A.5), `--help` lists the choices and completion offers them; a boolean is one switch, or one flag taking `true` or `false` where "unchanged" is a third state. | gnulib argmatch; Rulebook "Yes, no, or one of several" | review; run (P): 26-clicontract for `--right` and `--disk` |
| CLI-029 | MUST | A | A quantity carries its unit in its value, written as the program's configuration writes it (`--memory 4GiB`, `--valid-for 365d`); no long name ends in a unit. A count is a bare number. What a command writes for a person to read is not an input: its sizes, rates and shares follow CONTRIBUTING §5d rule 55 (`atomos-quantity-notation`, `Notation::ENGLISH`): memory binary, what is stored or sent decimal, "12.9 MB of 42.0 MB". | Rulebook "Values"; API-209; coreutils' `--block-size=1M` | review: a word entering the vocabulary (CLI-004) |
| CLI-107 | SHOULD | A | A switch names its property positively: a new program's long name does not begin with `no-`, `not-`, `disable-`, `enable-` or `is-` (CLI-028 makes it a MUST for `atomos` and every suite; B4 keeps the reference's negations). | API-204; systemd's move from `--no-legend` to `--legend=BOOL` | review |

### A.2 Operands and files

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-103 | MUST | A | An operand is what the program acts on; a file the program writes is named by `-o/--output` (B4: the reference's forms, `cp SOURCE... DEST`). | GNU Coding Standards 4.8; clig "Prefer flags to args" | review |
| CLI-104 | MUST | A | A program, or a command of a suite, takes at most one kind of operand, which may repeat (`FILE...`), or one ordered pair; a repeated or optional operand stands last; two operands are never told apart by their content. | POSIX XBD 12.1 item 9; 12 Factor CLI, factor 2; clig | review |
| CLI-105 | MUST | A | No option reads a file in one command and writes one in another. | CLI-025's clause | review |
| CLI-106 | MUST | A | An operand or a path option of `-` is standard input, or standard output where it names an output; at most one `-` reads standard input in a run (B4: the reference's). | POSIX XBD 12.2 guideline 13; XCU 1.4 OPERANDS | review |
| CLI-109 | MUST | A | What a program keeps goes under the XDG base directories -- `$XDG_CACHE_HOME`, `$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`, `$XDG_DATA_HOME`, a relative value ignored -- in a directory named for the program or its package. | XDG Base Directory 0.8; 12 Factor CLI, factor 12 | review |
| CLI-128 | MUST | A | Names and other text the program did not write: what it reads from its command line is bytes, never required to be UTF-8; in its human form such text is escaped before it reaches a terminal; under `--json` a string is UTF-8 and a name that is not UTF-8 is written in one declared form (journald's: an array of its byte values); a list of names meant for a script has a NUL-terminated form, `-z/--null` (B4: the reference's spelling, `-0`, `-z`, `--null`, `-print0`). | systemd's journal export format; coreutils' `--zero`; git `-z`; CONTRIBUTING §6b | review |
| CLI-030 | MUST NOT | A | A flag or a variable carries a secret's value: a flag naming a passphrase, password, secret or token names its file (`--passphrase-file`), and a secret comes from a terminal, a file or `-`. | clig; Rulebook "Secrets" | tree (S): a value on the command line is read by every user of the machine from `/proc/<pid>/cmdline` and kept in the shell's history; the variables and the protocol run (P): 15-clisecrets |

### A.3 Standard streams

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-040 | MUST | A | Standard output carries the answer and nothing else -- the summary, a listing, a rendered file, a script, a secret asked for with `--reveal`, or under `--json` one JSON document; the route, the log, notes, warnings, questions and errors go to standard error, through the program's one writer (annex). | decision 0028; clig | run (P): the contract stage's print check; 29-findingsmodel for every command's answer |
| CLI-044 | MUST | A | A secret the program made and keeps nowhere -- a recovery key -- is written only to a terminal or to the file its `--<noun>-output` names; otherwise the command refuses before its first step. | clig | run (P): 15-clisecrets |
| CLI-125 | MUST | A | Whether a stream is a terminal changes only how the answer looks -- colour, drawing, the whitespace of JSON, cutting to the terminal's width, the quoting of names -- never what it says (B4: the reference's terminal defaults, `ls`'s columns). | GNU Coding Standards, User Interfaces; clig; busctl `-j` | review |
| CLI-126 | MUST | A | Progress goes to standard error alone: drawn -- a bar, an activity indicator, a line written over -- only where standard error is a terminal. Without one, a step is one line, written as it ends, and nothing at its start; a step that still runs after 30 s writes one line -- its place, its name and how long it has run, `still running after 30.0 s` -- and the next at 60 s, 2, 4 and 8 min, then every 10 min (18, 28, ...), counted from its start by the clock that draws a running step on a terminal, with or without `--verbose`; a step that ends at a bound writes its end alone. Under `--json` the lines go to standard error likewise, and standard output is unchanged. A filter shows no progress unless asked (`--progress`). | clig: "If `stdout` is not an interactive terminal, don't display any animations", "Show progress if something takes a long time"; GNU `dd status=progress`; decision 0028, 2026-12-30 (the coordinator's ruling of 2026-12-28); Bazel's progress line for a silent action, at 10 s, 30 s, then every 60 s, into a stream that is no terminal | run (P): the progress writer's tests (annex); `atomos-output`'s tests on a clock of their own (REQ-CLI-290) |
| CLI-127 | MUST NOT | A | A program starts a pager. The person pipes into one. | CVE-2023-26604 (a pager run with its caller's privileges); GNU, POSIX, cargo, kubectl | review |

### A.4 Machine output

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-114 | MUST | A | `--json` answers one JSON document on standard output -- UTF-8, compact on one line ending in a newline, pretty only where standard output is a terminal -- of a schema published with the program; the exit status is the run's, unchanged by `--json`. An own program's document has the one shape of CLI-041 (annex). | gh `--json`; util-linux `--json`; busctl `-j`; RFC 8259 §8.1 | run (P): 26-clicontract for `atomos`; 05-clijson |
| CLI-115 | MUST | A | A command whose answer is a stream -- following, watching, an unbounded listing, each item's result of a long run -- answers under `--json` in JSON Lines: one JSON value a line, each written whole when it is complete, nothing else on standard output; its help says so. | jsonlines.org; journalctl `-o json`; cargo's messages | review; 05-clijson |
| CLI-116 | MUST | A | The machine forms -- `--json`, JSON Lines, a `-z` list -- are the interface; from 1.0 they change compatibly within their version. The human form -- tables, wording, widths, colour -- is no interface. | git's porcelain; lsblk(8); kubectl's conventions | not before 1.0 (decision 0082) |

### A.5 Errors and exit status

| Code | Means |
| --- | --- |
| 0 | Done, and what was asked holds; a no-op is 0 (`lock update` with nothing to raise says so in `--json`) |
| 1 | Failed: the program could not do what was asked -- the environment, the network, a fault of its own |
| 2 | Usage: the command line is wrong or lacks what a run without a person needs; nothing was done |
| 3 | Incomplete: a check that reached no verdict on all it was given -- never a pass, never a failure (decisions 0075, 0095) |
| 4 | Done, and the subject does not hold: a configuration error at its line, a claim that failed, a signature or seal that does not verify, a finding that holds an image back |
| 130 | ~~Interrupted (SIGINT), after cleaning up~~ Withdrawn as an exit status 2026-12-28 (decision 0409, CLI-118), a departure from the review Q-501 adopted, whose table had it, in the mechanism alone: an interrupted program cleans up and then ends by SIGINT itself, so that the shell running it stops the script it is in (POSIX XCU 1.4, Cracauer); the shell still says 130 in `$?`. A caller that is no shell sees a child ended by a signal -- in Rust `ExitStatus::code()` is `None` and `ExitStatusExt::signal()` is `Some(2)` -- and reads it as interrupted, never as a status. |
| 141 | ~~The reader of standard output went away (SIGPIPE)~~ Withdrawn as an exit status 2026-12-28 (decision 0409, CLI-118; Q-501's table had it, as 130): a program whose reader went away ends by SIGPIPE, silently; the shell says 141 in `$?`, a caller that is no shell sees signal 13, `code()` `None`. |

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-117 | MUST | A | Every exit status is of one of five classes -- done (0), failed, usage (nothing was done), no verdict, the subject does not hold -- and a program's table, declared once in its model, names its numbers and what each means, its help's "Exit status" and its surface written from it. An own program's table is the one above; a compatible program's is its reference's (B4: grep's 1 for no line selected, `cp`'s usage 1). Where several outcomes meet, the program's table says which wins (above: the highest of 4, 3 and 1). No program exits with a status above 125: 126 and 127 are the shell's, 128 and above a signal's. | POSIX XCU 1.4 CONSEQUENCES OF ERRORS; grep(1); coreutils "Exit status"; gh; sysexits(3) | construction (C): the model's exit table (annex); 26-clicontract for `atomos` |
| CLI-118 | MUST | A | A program interrupted by SIGINT, SIGTERM or SIGHUP starts no new work, says on standard error once and at once what it leaves, cleans up within a bound, then restores the signal's default action and raises it again; a second SIGINT ends it at once. A program that writes its answer to standard output has SIGPIPE at its default action from its first instruction, so that a reader going away ends it silently; it never reports `EPIPE` on standard output as an error, and another failure to write it (`ENOSPC`, `EIO`) is a failure, exit 1, never a reader gone. Its callers read a child ended by a signal as such (the table above, 130 and 141), and pass it on by ending by the same signal, never as a number. A service the service manager starts and stops ends as its unit says; this rule is a command's. | POSIX XCU 1.4 ASYNCHRONOUS EVENTS; Cracauer, "Proper handling of SIGINT/SIGQUIT"; clig | run (P): 03-everyprogramstandard, the program entry (annex), with a run test (`prog`, piped into a reader that closes, ends by SIGPIPE) |
| CLI-123 | MUST | A | An error says what is wrong, where, and what to do; one a script may act on carries a stable code, the same in the human message and under `--json`. Where standard error is no terminal, each diagnostic line begins `PROGRAM: ` (`PROGRAM:FILE:LINE:COLUMN: ` where a place in a file is the point). | GNU Coding Standards, Formatting Error Messages; 12 Factor CLI, factor 5; CONTRIBUTING §6 | review; 26-clicontract for `atomos` |
| CLI-102 | MUST | A | One finding has one identifier and one wording in every program that reports it. | CLI-015 widened; decision 0042 | review |

### A.6 Environment and language

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-108 | MUST | A | A program's own environment variable is the counterpart of a declared flag, `<PROGRAM>_<LONG_NAME>` in upper snake case, declared with the flag so that its help names it; the flag wins over the variable, the variable over the configuration, the configuration over the default. The standard variables are read without a flag: `NO_COLOR`, `FORCE_COLOR`, `TERM`, `COLUMNS`, `TZ`, `TMPDIR`, `HOME`, `XDG_*`, `POSIXLY_CORRECT` (and, by a compatible program, the reference's own, `LS_COLORS`, `TIME_STYLE`, `LANG`, `LC_*`). No program defines a variable another program owns. | clig (precedence, "Avoid commandeering widely used names"); kubectl; coreutils | review; for `atomos` CLI-031 |
| CLI-120 | MUST | A | Every program's text for people -- its help, prompts, messages, warnings and errors -- is English, whatever the person's or the machine's language: no message catalogue, no look-up by `LANGUAGE` or `LC_MESSAGES` (the owner, D-20261227-1936-3). An own program's output depends on no locale variable: numbers with a `.`, times in RFC 3339 or in the form B3 says, sizes as CLI-029 writes them, the same bytes under every locale. A compatible program keeps its reference's behaviour by the person's locale in sorting, numbers and dates (B4, CLI-160); only its messages are English: of the locale's categories, `LC_MESSAGES` alone is not the person's (the coordinator's R89-11, the record 0413 point 6). The line "no locale-dependent output for a command" (the coordinator, 2026-12-27 20:28) says the language of messages, which this row keeps for every program. Never translated or formed by a locale in any program: the machine forms, exit statuses, codes, command and option names, the first line of `--version`. | the owner, D-20261227-1936-3; git's po/README ("Plumbing strings should not be translated"); journalctl's locale-independent `short-full` | review; the contract stage's language check |
| CLI-043 | MUST | A | Colour where standard error (for status) or standard output (for the summary) is a terminal; never under `NO_COLOR` set and not empty, nor `TERM=dumb`; where no terminal, under `FORCE_COLOR` set and not empty, colour only, never drawing; `NO_COLOR` wins over `FORCE_COLOR`; colour never carries meaning alone. | no-color.org; force-color.org; decision 0156 | run (P): the writer's tests (annex); `FORCE_COLOR` with M3.45 |
| CLI-112 | MUST | A | An own program has no flag for colour: CLI-043's conditions alone decide (Q-501), and colour is never written into a machine form (`--json`, JSON Lines, a `-z` list). A compatible program keeps the reference's `--color[=WHEN]`, read by argmatch, which wins over the variables as the reference lets it (B4). | Q-501; git (`color.ui`, porcelain "color will always be off"); ip(8) | review; for `atomos` CLI-037 |

### A.7 Asking and rehearsal

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-055 | MUST | A | A command asks only where standard input and standard error are terminals and `--yes` is not given, and only before its first step; what it would ask is checked before the first step (B4: the reference's questions during the run, `rm -i`). | decision 0028; §6b | run (P): `tests/says.rs` |
| CLI-101 | MUST | A | A program or command that changes nothing never asks, and writes nothing but the outputs its own options name and its cache. | CLI-012 widened; clig | review; for `atomos` CLI-012 |
| CLI-111 | MUST NOT | A | An own program has a counted flag, a level of verbosity, `--quiet`, `--silent` or `--no-input`: detail is added by one switch, `--verbose`; nobody being there is `--yes`; a script that wants less writes standard error elsewhere, and reads the exit status (Q-501, decision 0028). A compatible program keeps the reference's `-q`, `--quiet` and `--silent` (B4). | Q-501; decision 0028; GNU's table of long options (for B4) | review; for `atomos` CLI-037 |
| CLI-119 | MUST | A | Where a program rehearses, the option is `--dry-run`: every check made, nothing written, nothing asked, what would be done said; `-n` only where the program has no other `-n` (B4: none of its own, since GNU's `cp -n`, `ln -n` and `head -n` mean other things). B1 makes it a MUST for every command that changes state (CLI-060). | GNU's table of long options; kubectl; systemctl | review |

### A.8 Help, version and completion

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-121 | MUST | A | `--help` on every program and every command of it, `--version` on every program, at its top: on standard output, exit 0, every other argument left, the program's work not done. `-h` is `--help`, the whole help, in a suite, a utility and a status tool (B1-B3); a compatible program's `-h` is its reference's, and nothing where its reference has none (B4, CLI-164). A usage error says on standard error `PROGRAM: <what is wrong>` and `Try 'PROGRAM --help' for more information.`, and exits with the usage status. | GNU Coding Standards 4.8.1, 4.8.2; clig ("Display help when passed -h or --help"); gitcli; systemctl; cargo; kubectl; gh | review; the help of the reader of every command line (annex), whose `-h` and built-in texts by family 03-everyprogramstandard brings (annex) |
| CLI-122 | MUST | A | `--version` names the program by a constant, never by the name it was started with, then its version, then what identifies its build. An own program answers decision 0068's one line (`NAME VERSION (COMMIT DAY)`); a compatible program's first line is CLI-165's. | GNU Coding Standards 4.8.1; decision 0068 | construction (C): the one version helper (annex) |
| CLI-070 | MUST | A | Every command says what it does in one line of at most 72 columns, beginning with a capital and with no full stop -- an imperative for a command, a noun phrase for a noun -- and every argument has help. No internal identifier (a question's, a decision's, a roadmap row's) stands in help. | cargo; gh; GNU | tree (P); the identifiers by review until M14.15 rewrites the help |
| CLI-132 | MUST | A | An option's and an operand's help is written as a command's line is (CLI-070): a phrase that begins with a capital and ends with no full stop -- "Open a tab in the view VIEW", never "open a tab in the view VIEW." -- its parts, where it has several, joined by a semicolon, never a second sentence; its constant default, its choices and its variable are the model's (CLI-072), which the help writes after it, never words in the phrase. A compatible program keeps its reference's words, GNU's lower-case phrases among them (B4). | cargo; gh; systemctl's `--help`; GNU (for B4); the clarity round's finding of three help grammars (A17-10) | review; 25-climove for `atomos`, 05-uiapplication1 for the apps |
| CLI-<assigned at intake: groups> | MUST | A | Where a program declares groups for the commands of a level, `--help` lists them under the groups' headings -- each named for the job -- in the project's order: the groups in the order their first command is declared, each command in its group, and every command people see at that level in one group. The groups and their order are declared in the program's model, never written into its help text; a command suite (B1) declares groups for its top level (`atomos`'s: C.1's Group column). | gh's and cargo's help; git's "These are common Git commands used in various situations"; the clarity round of 2026-12-27 (H2: `init`, the first command a new person runs, fourth of 24 unordered) | construction (C): the model's `group` (annex), whose faults name a command without a group beside grouped ones and a group whose commands are split; for `atomos` 25-climove (M3.220) |
| CLI-<assigned at intake: value kinds> | MUST | A | An option's value is named -- in the usage, the help, the surface and the manual -- by its kind, from one closed list: `FILE`, `DIRECTORY`, `PATH` (either), `NAME`, `SIZE`, `DURATION`, `MOMENT`, `TEXT`, `HOST`, `COUNT`, `NUMBER` (a number that counts nothing: a port, a process's identifier), `SHA256`, a choice by its own word (`WHEN`), and a typed pair of two of them (`NAME=DURATION`); never the option's own name in capitals (`--cache <CACHE>`). The kind is the value's type's, declared with its reading in the model, so that the name cannot say another thing than what is read. An operand keeps its object's name (CLI-020); B4 keeps the reference's names. | GNU's `--block-size=SIZE` and `--color[=WHEN]`; the common long options of A.9; the clarity round of 2026-12-27 (H6: 68 of 97 values named for their option) | construction (C): the model's kinds (annex), each value's placeholder written from its kind; for `atomos` 25-climove (M3.220) |
| CLI-071 | MUST | A | A program's long help ends with `Examples:` and at least one example line, and every command line of the program that its help, the README, `docs/` and the manual show is one its grammar takes. | clig "Lead with examples"; gh | documented (P) for `atomos`'s lines (`$ atomos ...`); the examples' presence 01-standardsdocs (T) with M14.15 |
| CLI-072 | MUST | A | A constant default is declared in the model, so that help, completion and the manual show it; a default worked out at run time is said in the help. | GNU Coding Standards | review |
| CLI-075 | MUST | A | Options for developing the program -- where its own parts are, any test hook -- stand under the heading "Development options", declared in the model, and are shown by `--help` and completion. ~~The short help `-h`, which hides them today, leaves with 25-climove, since GNU's programs have `--help` alone.~~ Withdrawn 2026-12-28 (decision 0409): `-h` is the whole `--help` (CLI-121), which shows the heading; the sentence read D-20261223-0659-4, "one way to read options, GNU's", as a ban on `-h`, which GNU's way of reading does not say and GNU's standards do not ask. | §5b; GNU Coding Standards | construction (C): `--programs` is one definition, `arguments::Programs`, under `arguments::DEVELOPMENT`; every option under that heading hidden from `-h`, its test over every command (P) |
| CLI-129 | MUST | A | Completion is written from the model and installed with the program at its shell's own place. On an image the one shell is the atomos Shell, `aosh`, with no bash or zsh (the owner, D-20261223-0301, D-20261223-0426): a program installs `NAME.fish` in the atomos Shell's `vendor_completions.d` alone. A program for the Debian host, `atomos`, installs it for bash, zsh and fish, each at its own place: a file named for the program in bash-completion's `completionsdir`, which loads it when the program's name is first completed; zsh's `_NAME`, beginning `#compdef NAME`, in a `site-functions` directory; fish's `NAME.fish` in `vendor_completions.d`. Names the program knows are completed by asking the program through its hidden completion entry. Only a suite has a `completion <SHELL>` command (CLI-076). | bash-completion's README; fish's and zsh's completion systems; the owner, D-20261223-0301, D-20261223-0426 | review; 02-commandrole carries the scripts with each program |
| CLI-130 | MUST | A | A program's help in the terminal is its `--help`, whole; it installs no manual page. Its reference -- every command, option, operand, exit status and example -- is written from its model into the documentation on the web, never by hand (the owner, D-20261227-1912-7: "there are no manual pages; --help is the only help in the terminal"). | the owner, D-20261227-1912-7; Q-421; decision 0071 | review; the manual pages gone with M14.64 (05-manpagesout) |

### A.9 The common long options

The long options every program spells and means alike. A program has
the ones it needs; their short letters are common only where the
program's family has no other use for the letter (B4: the reference's
letters).

| Long name | Meaning | Short, where the family allows |
| --- | --- | --- |
| `--help` | The whole help, and exit 0 (CLI-121) | `-h` |
| `--version` | The program's identity, and exit 0 (CLI-122) | -- |
| `--verbose` | Everything logged, between the steps; a switch, never a count (CLI-111) | `-v` |
| `--json` | The answer as one JSON document, or JSON Lines for a stream (CLI-114, CLI-115) | -- |
| `--dry-run` | Check everything, change nothing, say what would be done (CLI-119) | `-n` |
| `--output` | Where the one file written goes (CLI-103) | `-o` |
| `--yes` | Nobody is there: every confirmation given; `--yes=<NAME>` the typed name of what is lost (CLI-056) | `-y` |
| `--null` | A list of names for a script, each ended by NUL (CLI-128) | `-z` |

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-110 | MUST | A | A long option of the table above means in every program what the table says, and no other option has its meaning; within one program, two options of one long name anywhere in its tree are one option (CLI-035). | GNU's table of long options ("consistent from program to program"); clig | review; for `atomos` CLI-035 |
| CLI-035 | MUST | A | Two flags of one long name anywhere in the tree are identical -- short name, value, help and action -- as one `static` item of the model, so that identity holds by construction; a flag of the table is spelled as its row. | GNU's table of long options; az's shared arguments | tree (P); by construction once 25-climove moves `atomos` onto the model |

### A.10 The surface

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-124 | MUST | A | Every program's whole surface -- every command, operand and option with its short name, value, type, default, variable and tier, and its exit table -- is written by the program from its model into a surface file checked in beside this page, and held golden; a change to the surface is a change to that file, read in review as such. | CLI-095 widened | surface (P) for `atomos`; 03-everyprogramstandard for every program |

## Part B. The families

### B1. Command suites

A suite is a program of commands: `<program> <verb>` or `<program> <noun>
<verb>`. Everything of Part A, and:

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-170 | MUST | B1 | A suite's command is `<program> <verb>` or `<program> <noun> <verb>`, nothing deeper; its top-level words and its nouns are closed lists on its page of this standard (Part C for `atomos`), a noun singular, the thing's own name. | gh; kubectl; clig ("Be consistent across subcommands"); CLI-001 to CLI-003 widened | review; for `atomos` CLI-001 to CLI-003 |
| CLI-171 | MUST | B1 | Every verb of every suite is a row of the one verb vocabulary below: its meaning, whether it changes state, its inverse and the words it forbids for its meaning, and the suites that use it; a new verb is a row added, argued against the rows there, and a word has one meaning in every suite. | PowerShell's approved verbs ("Synonyms to avoid"); CLI-010 widened | review; for `atomos` CLI-010 |
| CLI-172 | MUST | B1 | A context a suite finds by itself -- a project found from the working directory upward -- is said on the run's first line and named explicitly by an option, which a script gives. | kubectl's conventions ("Don't rely on context"); CLI-022 widened | review; for `atomos` CLI-022 |
| CLI-173 | MUST | B1 | Global options are taken before or after the command words, and only `--verbose`, `--yes` and `--json` of A.9 are global (CLI-038 for `atomos`). | gh; kubectl; CLI-038 widened | review; for `atomos` CLI-038 |
| CLI-005 | MUST | B1 | A subcommand where the effect differs; a flag where the same effect differs in its input, target or detail. No switch turns a command into another; a flag may add a dependent act that must happen with the command's own, said in its help. | git 2.23 (`switch`, `restore`) | review |
| CLI-013 | MUST | B1 | `create` of a name that exists is refused, never taken as `set`. | API-135 | run (P): with the first `create` |
| CLI-014 | MUST | B1 | Inverse verbs pair as `create`/`delete`, `add`/`remove`, `rotate`/`retire`: a noun that removes adds, and one that retires rotates. | builder | tree (P) |
| CLI-056 | MUST | B1 | Confirmation by what is lost. **T0**, a change the project's history undoes, or the cache: no question. **T1**, a change that reaches beyond it -- a key vouched for, rotated or retired, an approval signed, a version pushed: the consequence said, then `yes`. **T2**, what cannot be undone -- a disk written, a machine's data replaced or destroyed: what is lost named, then that name typed (Q-422), and under `--yes` given as `--yes=<NAME>` -- the device's name for `installer write`, the machine's for `install` (decision 0133, amended 2026-12-22 with this standard's acceptance). With neither a terminal nor `--yes`, the command refuses before its first step. | clig; Q-422; decision 0133 | run (P): 26-clicontract declares each command's tier in the grammar and the tree test reads it; review |
| CLI-060 | MUST | B1 | Every command whose verb changes state takes `-n/--dry-run`, and so does one whose verb is no row of the tables until it has its row: every check it would make made, what it would do said as its route and summary, nothing written, nothing asked, the exit the run's. `validate --plan` is `build --dry-run`. **Amended 2026-12-29** (M3.221; the coordinator's note on toolsgrammar2): in `cargo xtask` a command takes `--dry-run` where it acts outside the worktree -- a machine, a schedule, control groups, a release's place, a download that replaces a pinned record outside it; what it writes in the worktree is shown and undone by git, and needs none. Each command declares where it acts in the model (`atomos_arguments::Reach`, `beyond` in the surface), and the check asks the rehearsal of a command that reaches beyond (`atomos_conformance::command_line::Rehearsed::Beyond`). | clig; git; kubectl; API-143 | tree (P) |
| CLI-076 | MUST | B1 | The completion command is `completion <SHELL>`; where the object is a machine, an entry or an administrator, completion offers the project's names. | gh; kubectl | the top-level list (CLI-002) for the name; the names with M3.45 |

**The one verb vocabulary.** A verb means one thing in every suite. Its
row says whether it changes state, its inverse, the words it forbids for
its meaning (a synonym is never a second verb), and the suites whose
commands use it; the API method column is `atomos`'s (CLI-011). The tree
test holds `atomos`'s verbs to the rows that name `atomos`.

| Verb | Changes state | Meaning | Inverse | Not | Suites | API method | Summary begins |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `list` | no | The members of a collection, one row each | -- | `ls`, `get`, `enumerate` | `atomos`, `archive`, `scanner`, `disk` | `list_<kind>s` | List |
| `show` | no | One thing in full; a secret only with `--reveal` | -- | `get`, `describe`, `info`, `cat`, `display` | `atomos`, `metadata`, `pdf`, `weather` | `get_<kind>` | Show |
| `verify` | no | Hold an existing thing to what it must be: it decrypts, its signature and digests hold, a disk passes its own self-test | -- | `check`, `test`, `validate` | `atomos`, `archive`, `pdf`, `disk` | `:verify` | Verify |
| `why` | no | Explain a decision atomos made, from its inputs | -- | `explain` | `atomos` | -- | Say why |
| `create` | yes | Make a thing that does not exist; refused where it does | `delete` | `new`, `make`, `generate` | `atomos`, `archive`, `qr` | `create_<kind>` | Create |
| `delete` | yes | Destroy a thing and what belongs to it; of a file, named fields of what it says of itself, the rest left | `create` | `rm`, `destroy`, `purge`, `strip`, `scrub` | `atomos`, `metadata` | `delete_<kind>` | Delete |
| `set` | yes | Give named fields of a thing their value, the rest left; a keyed value made or replaced | -- | `edit`, `modify`, `put`, `change` | `atomos`, `metadata` | `update_<kind>` | Set |
| `rename` | yes | Give a thing whose name is local data another name | -- | `mv` | `atomos` | -- | Rename |
| `add` | yes | Put an existing thing into a collection it does not own | `remove` | `attach`, `insert`, `append` | `atomos`, `archive` | `create` of the membership | Add |
| `remove` | yes | Take a thing out of a collection it does not own | `add` | `detach`, `drop` | `atomos`, `archive` | `delete` of the membership | Remove |
| `init` | yes | Make the first, only thing of its kind in this scope | -- | `setup`, `bootstrap` | `atomos` | -- | Make |
| `rotate` | yes | Replace key material by new, the identity kept, the old one recorded as replaced | `retire` | `renew`, `regenerate`, `roll` | `atomos` | `:rotate` | Rotate |
| `retire` | yes | Remove a replaced key once nothing needs it | `rotate` | `expire`, `discard` | `atomos` | `:retire` | Retire |
| `confirm` | yes | Record a person's signed confirmation that something that happened was right | -- | `acknowledge`, `ack` | `atomos` | `:confirm` | Confirm |
| `trust` | yes | Make this computer accept what the project's authority certifies, and nothing else of the project's: its SSH client the machines' host certificates | -- | -- | `atomos` | -- | Trust |
| `update` | yes | Move what is pinned to the newest that upstream allows | -- | `upgrade`, `bump`, `refresh` | `atomos` | -- | Update |
| `write` | yes | Put an artefact onto a device | `read` | `flash`, `burn`, `dd` | `atomos`, `disk` | -- | Write |
| `read` | no | Take what a source holds out of it, as data, into a named file or standard output, the source unchanged: a disk's blocks, a picture's codes, a document's text, a scanner's pages | `write` | `scan`, `decode`, `dump`, `text`, `acquire` | `qr`, `pdf`, `scanner`, `disk` | -- | Read |
| `convert` | yes | Write a thing in another format, the original kept: a medium, a document | -- | `transcode`, `render`, `encode`, `rasterise`, `draw` | `media`, `pdf` | -- | Convert |
| `extract` | yes | Take members out of an archive into files, placed as Files places them, the archive unchanged | -- | `unpack`, `unzip`, `expand`, `decompress` | `archive` | -- | Extract |
| `solve` | no | Work out the value of an expression, or the solutions of an equation, in the Calculator's language | -- | `eval`, `evaluate`, `calc`, `compute` | `calculator` | -- | Solve |
| `sign` | yes | Put a signature by a key of the person's into a document | -- | `seal`, `certify` | `pdf` | -- | Sign |
| `mount` | yes | Attach a medium's file system to the person's tree of files | `unmount` | `attach` | `disk` | -- | Mount |
| `unmount` | yes | End a `mount` | `mount` | `umount`, `detach` | `disk` | -- | Unmount |
| `eject` | yes | End every `mount` of a medium and let it go from its drive | -- | `safely-remove`, `release` | `disk` | -- | Eject |
| `benchmark` | no | Measure how fast a thing serves, without changing what it holds | -- | `bench`, `measure`, `profile` | `disk` | -- | Benchmark |
| `clean` | yes | Empty what can be made again | -- | `purge` | `atomos` | -- | Clean |
| `prune` | yes | Collect what nothing reaches any longer | -- | `gc`, `collect` | `atomos` | -- | Prune |
| `keep` | yes | Register a root that keeps what it reaches | -- | `pin`, `hold` | `atomos` | -- | Keep |
| `restore` | yes | Put what was kept back in place of what holds it now: a backup's data in a machine's, the vault this computer wrote last in a project's | -- | `recover`, `rollback`, `revert` | `atomos` | -- | Restore |
| `accept` | yes | Make what stands now final: a restore, destroying what it replaced; a project's vault as it is, as the one this computer wrote last | -- | `commit`, `finalise` | `atomos` | -- | Accept |
| `admit` | yes | Record a thing as admitted, by its public identity, in a signed act | `revoke` | `enrol`, `register` | `atomos` | -- | Admit |
| `lock` | yes | Hold a thing back from everything it is given, until `unlock` | `unlock` | `freeze`, `suspend` | `atomos` | -- | Lock |
| `unlock` | yes | End a `lock` | `lock` | `thaw` | `atomos` | -- | Unlock |
| `revoke` | yes | Withdraw a thing's admission: refused everywhere until `lift` | `lift` | `ban`, `block` | `atomos` | -- | Revoke |
| `lift` | yes | End a `revoke`, the admission standing again | `revoke` | `unban`, `reinstate` | `atomos` | -- | Lift |
| `wipe` | yes | Log the order to wipe a locked machine, which the register then holds as to be wiped | -- | `shred` | `atomos` | -- | Wipe |

The verbs the app commands brought (decision 0409, 2026-12-28), each
argued against the rows above: `read` is the one verb for taking data out
of a source, whatever the source -- a disk's blocks into an image, the
codes a picture holds, a document's text, the pages on a scanner -- since
the four are one act with one inverse, `write`; `scan` is `atomos`'s
top-level verb (holding a bill of materials to the advisories) and cannot
mean a scanner's pages too. `extract` is an archive's own act, in every
archiver's word (`tar -x`, `7z x`, "Extract All"), and writes files where
Files would place them, so it changes state. An archive's members are
copies of files the archive does not own, so `add` and `remove` keep their
meaning there. An archive's integrity is `verify`, never `test` (`atomos
test` tests images); so is a disk's own self-test. A picture of a code is
`create`d, refused where its file exists (CLI-013). `solve` is the
Calculator's own word for what its window does. `sign` puts a person's
signature into a document; `atomos approve` signs a statement for a second
administrator and is a top-level verb. `mount`, `unmount` and `eject` are
the words every system uses for a person's media; `umount` is no word. The
session's commands (alarms, timers, the weather, the operations of a
person's long work) and the Settings' commands bring their verbs with
their blocks (08-sessioncommands, 07-settingscommand), each argued here.

**The ruled tree's verbs hold** (the coordinator's ruling of 2026-12-31
05:43 on simpler-r48 V2 (a); D-20261229-2331). Where this table and the
ruled tree's verbs ([The verbs](#the-verbs)) said one act by two words, the
ruled tree's word is the row: a thing written in another format, a
document's pages drawn as pictures among them, is `convert`, which forbids
`render`; how fast a disk serves is `benchmark`, which forbids `measure`;
the fields a file says of itself are `metadata show`, `set` and `delete`,
and the ruled `reset` forbids `unset`, so `delete` takes named fields of a
file, the rest left, as `set` gives them. The Disks function of decision
0409 is the ruled noun `disk`'s, a person's verbs, and `drive` is the drive
service's (D-20261229-2306-2). No Not cell forbids a verb the ruled tree
has: `clear`, `erase`, `export`, `join`, `move`, `open`, `resume` and
`benchmark` each say an act of their own there. A ruled verb enters the
rows that name `atomos` with the block that builds its command, as [The
tree, as ruled](#c4-the-tree-as-ruled) says; the tree test holds that no
ruled verb still to enter is such a row, that a ruled verb another suite
uses already says the same of change, and that no Not cell names a verb of
either list.

**A leaf's summary begins with its verb's word**, the last column: the
verb as an imperative, `Make` for `init` and `Say why` for `why` (CLI-070).
The tree test holds every leaf of `atomos` to its row with 25-climove
(M3.220), which writes `atomos`'s summaries anew in the model; until then
review holds it.

`trust` is the one act of an SSH host authority's on this computer: its
client made to accept the certificates the project's authority issues,
and to refuse any other key of the project's names rather than ask --
what `atomos ssh trust` writes, in place of what was written before. It is
no `write`, whose object is an artefact put onto a device, and no `admit`,
which records a key in a signed act of the project's (`ssh admit`).

`restore` is one act wherever what was kept goes back: a backup's data in
place of a machine's (`backup restore`), and the vault this computer wrote
last in place of a project's vault put back to an older one (`vault
restore`, realuse-r21-1); `revert` and `recover` are no second word for it.
`accept` is its counterpart in both: what stands now made final, a
restore's machine (`backup accept`) or a project's vault as it is in place
of the one this computer wrote last (`vault accept`, the coordinator's
ruling of 2026-12-31 on vaultputback's review), never a deletion by hand.

`check` is not a verb: `validate` checks a project, `verify` holds an
existing thing to what it must be, and a third word for the one idea is the
clutter the review found (`vault check` became `vault verify`, `settings
check` became `validate --settings`, roadmap M3.44).

### B2. Utilities on files and streams

For `transcode`, every filter, and a suite's commands that take files.
Everything of Part A, and:

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-140 | MUST | B2 | The synopsis is `NAME [OPTION]... [FILE]...`, or `NAME [OPTION]... FILE...` where a file is needed; a filter given no file reads standard input, whether or not it is a terminal. | POSIX XCU 1.4 STDIN and INPUT FILES; grep(1); coreutils' `sort -` | review |
| CLI-141 | MUST | B2 | Each operand is done in turn; a failure on one is said on standard error and the next is done; the exit status says the worst outcome. | POSIX XCU 1.4 CONSEQUENCES OF ERRORS | review |
| CLI-142 | MUST | B2 | A utility says nothing on standard error when it succeeds, but under `--verbose`, and asks nothing; CONTRIBUTING §6b's route first is a suite's and a long run's. | POSIX XCU 1.4 STDERR | review |
| CLI-143 | MUST | B2 | A file a utility writes is written whole or not at all -- beside its place, then renamed into it -- and never over an input it still reads. | atomos's own (the practice of `sed -i` and `sort -o`) | review |
| CLI-144 | SHOULD | B2 | Binary data is not written to a terminal unless asked (`-o -`). | GNU Coding Standards, User Interfaces | review |
| CLI-145 | MUST | B2 | A utility for an app's function says what the app's window says, in the window's English words: the same name for the same thing -- a preset, a format, a field -- from the same library, so that a person who knows the window knows the command. | decision 0409; the owner, D-20261227-1936-3 | review; 05-actionparity's differential tests hold the result to the window's |

### B3. Status tools

For `lsnetwork`, `resmon`'s views and atomos's `status` (decision 0302;
no `lshardware`, D-20261228-0305-7: the hardware is the resource
monitor's and its terminal form's). Everything of Part A, and:

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-150 | MUST | B3 | A status tool changes nothing and asks nothing (CLI-101), and needs no privilege it can do without: what it cannot read without one it says it left out. | the owner, D-20261223-0444; journalctl `-q` | review |
| CLI-151 | MUST | B3 | Its human form is a table or a laid-out block; its script form is `--json`, and a watching mode JSON Lines (CLI-115). Columns are chosen by `--columns=LIST`, never `-o`, which names the output file (CLI-103); no table borders in a form meant for `grep`. | 12 Factor CLI, factor 8; lsblk(8) | review |
| CLI-152 | MUST | B3 | Sizes in the human form are written as CONTRIBUTING §5d rule 55 writes them -- what is stored or sent decimal, memory binary, as the desktop writes them -- in the machine form bytes; times in the human form in the local zone, in the machine form RFC 3339 with its offset. A size given as input stays binary-prefixed as the configuration writes it (CLI-029). | lsblk `-b`; journalctl `short-iso`; CLI-029; §5d rule 55 | review |
| CLI-153 | MUST | B3 | Asked for a named thing that is not there, a status tool says so and exits 1, failed; 4 is a subject that does not hold. | lsblk's and systemctl's own "not found" statuses show the need; the five classes of CLI-117 kept | review |

### B4. Compatible programs

For the Core Commands and every program whose reference is another
established program: GNU's coreutils, findutils, grep and sed, tar and the
archivers of the commands domain; trash-cli's `trash`; xdg-utils'
`xdg-open`; POSIX `lp`. What util-linux builds for an image is
util-linux's own program, no program of this family (D-20261227-2310).
Everything of Part A but what CLI-161 lists, and:

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-160 | MUST | B4 | A compatible program does what its reference, at the version it replaces, does in everything a script or a person can observe: option letters, long names with their synonyms and prefixes, argument forms, operands' order and defaults, standard output byte for byte, exit statuses, the form of diagnostics (`prog: message`, in English, CLI-120), `POSIXLY_CORRECT`, its environment variables, its behaviour by the person's locale in sorting, numbers and dates (its messages alone English, by `LC_MESSAGES` alone, CLI-120), its questions, its terminal-dependent defaults, and its end by SIGPIPE. A difference is a defect, held by the reference's own behaviour as the oracle, compared under `LC_ALL=C` and under `de_DE.UTF-8`; and it is never slower or worse than its reference (D-20261227-0946-3). | uutils ("Differences with GNU are treated as bugs"); coreutils' manual; the owner, D-20261223-0251, D-20261227-0946-3 | run (P): 42-commandsoracle, the differential oracle against the reference |
| CLI-161 | MUST | B4 | Where Part A or C says otherwise, CLI-160 wins, and only for these: CLI-004's vocabulary and CLI-100 (names, synonyms); CLI-020, CLI-021, CLI-024, CLI-026, CLI-103, CLI-104 and CLI-106 (operands); CLI-028 and CLI-107 (negations); CLI-029 (units in names, `--bytes`); CLI-035, CLI-036 and CLI-110 (letters, and long names GNU gives another meaning, `df --output`); CLI-037, CLI-111 and CLI-112 (`--force`, `--quiet`, `--color`); CLI-055 (questions during the run); CLI-060 and CLI-119 (`-n`); CLI-070, CLI-071 and CLI-132 (help's words, no `Examples:`); CLI-117 (the reference's numbers, `timeout`'s 124 and 137 among them); CLI-121 (`--help` and `--version` as the reference takes them: GNU's `test --help` an operand, `false --help` exiting 1); CLI-122's first line; CLI-123 (the reference's diagnostics, no code); CLI-126 (progress); CLI-128's spelling of the NUL list; and CONTRIBUTING §6b's route and summary. Each departure is declared in the program's model, by its rule, so that the tree test reads it as the reference's, never as a gap. | -- | construction (C): 03-everyprogramstandard, the model's declared departures |
| CLI-162 | MUST | B4 | Its answer is the bytes its reference writes: the escaping of text another wrote (§6b) applies to its diagnostics and to nothing on standard output, which carries the data as it is; where the reference quotes (`ls` on a terminal), it quotes as the reference does. | coreutils, quoting styles | review |
| CLI-163 | MUST | B4 | What Part A asks and the reference leaves open is done the atomos way: the model and its reader, help and completion written from it, the surface file, secrets never in arguments, signals raised again after cleaning up. | -- | review |
| CLI-164 | MUST | B4 | An extension over the reference -- an option it lacks, `--json`, `--progress` -- is declared as one, takes a long name the reference's project uses in none of its programs, never a short letter, and is listed in the program's help under "Extensions". | uutils' extensions | review |
| CLI-165 | MUST | B4 | `--version`'s first line names the program and atomos as its package, `NAME (atomos) VERSION` -- never the reference's package, which would be a false claim to a script that tests for it -- and decision 0068's line, with the build's commit and day, follows on the second. | GNU Coding Standards 4.8.1 (the package in brackets); uutils | review; 41-commandsbase |

## Part C. The `atomos` tool

The rules of the one program `atomos`, its lists and its own words. Its
verbs are the rows of B1's vocabulary that name `atomos`.

### C.1 Grammar

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-001 | MUST | C | A command is `atomos <verb>` for a verb of the top-level list, or `atomos <noun> <verb>`: nothing deeper. | gh, az, kubectl's groups; API-102 | tree (P) |
| CLI-002 | MUST | C | The top-level list is closed (the table below) and acts on the project, or on the tool, as its implicit object; a new entry is a change to this page, argued. | cargo, git; Q-501 | tree (P) |
| CLI-003 | MUST | C | A noun names a kind of thing, singular, as the configuration or the API names it, from the closed noun list below; `admin` (the owner, Q-422) and `doc` (the owner's `atomos doc`, Q-318, R-69) are the two abbreviations. | Rulebook "Words"; API-103 | tree (P) |
| CLI-004 | MUST | C | Every name -- command, verb, flag -- is lower-case ASCII words joined by single hyphens, each a word of the vocabulary below: whole words, the acronyms the configuration and the API write, and the two abbreviations, `admin` and `doc`. | POSIX 12.2; Rulebook "Words" | tree (P) |

The top-level verbs and the nouns fit together as cargo's do: the project
is the object every top-level verb works on, so it is not repeated
(`atomos build`, never the noun before it, `project build`); everything else is a noun
first, so that `atomos vault --help` lists everything a vault offers and no
verb has to mean something for every noun. Noun before verb is also the
API's order, `/<collection>/<name>:<verb>`, which makes the commands
generated from the API (M6.19) one mechanical step.

| Top-level verb | Changes state | Meaning | Group |
| --- | --- | --- | --- |
| `init` | yes | Make a project, its keys and its first administrator | Start |
| `validate` | no | Check a project without building anything | Start |
| `build` | yes | Build machines' images, recording their inputs | Build and test |
| `test` | no | Test images in virtual machines against their claims | Build and test |
| `install` | yes | Install a machine onto its disks | Put on machines |
| `publish` | yes | Hand a version of the project to its machines, through the plane where there is one; where there is none, the way is the owner's open question sshc-1 (05-updatehandin) | Put on machines |
| `approve` | yes | Sign a statement a second administrator must consent to | -- |
| `scan` | no | Hold a bill of materials to the advisories | Build and test |
| `doctor` | no | Say every requirement of this host and its state (Q-318) | -- |
| `diff` | no | Show what a change of the project changes in each image, against its baseline | Build and test |
| `completion` | no | Write a shell's completion script | Shell |

| Noun | What it names | Decided by | Group |
| --- | --- | --- | --- |
| `admin` | The project's administrators | Q-422 (an abbreviation) | Keys and secrets |
| `vault` | The project's secrets | Q-422 | Keys and secrets |
| `key` | Key material of the project and its machines | Q-501 | Keys and secrets |
| `lock` | The project's lock list of pinned versions | Q-422 | Build and test |
| `cache` | What atomos keeps between builds | Q-422 | Look up |
| `installer` | The medium that installs a machine | decision 0133 | Put on machines |
| `journal` | A machine's journal shipped off it | Q-501 | -- |
| `dns` | The resolver's decisions | Q-501 | Look up |
| `brake` | The velocity brake's ledger | Q-501 | Look up |
| `backup` | A machine's backups on its hub | Q-501 | -- |
| `coverage` | How much of the surface a project declares its own tests reach (`reach` in its place in the ruled tree) | decision 0277 §9 | Look up |
| `module` | The modules atomos builds images from, and what each needs | Q-464 (roadmap M3.60) | Look up |
| `device` | A machine's standing in the admission register: admitted, locked, revoked, to be wiped | decision 0379 item 15 (roadmap M18.8) | Keys and secrets |
| `doc` | The project's release document | Q-318, R-69 (the owner kept `atomos doc`); decision 0314 | Look up |
| `protection` | Each machine's protection matrix: which layer holds each flow | Q-494 (roadmap M5.69); the coordinator's ruling of 2026-12-27 on train O's move onto R | Look up |
| `ledger` | The project ledger: the project's acts, each verified where it stands | Q-491, decision 0349 (research `project-store.md` §6.14) | Look up |
| `ssh` | The project's SSH host authority: the host keys of its machines it certifies, and this computer's trust in them | [decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md); the ruled tree, D-20261229-2331 (roadmap M3.44) | Keys and secrets |

`diff` (the owner, 2026-12-24 14:34 and 14:40: what a change does to each
image is shown before the build, in one tool with who reaches what) acts
on the project as its implicit object, as `validate` does, and answers the
difference of two states of it: the word of `git diff`, `kubectl diff` and
`nix store diff-closures`. `plan` names the build's steps already
(`validate --plan`, CLI-060), and Azure's `what-if` is two words. The
earlier state is the project's `--baseline` -- the configuration-management
word (ISO 10007, IEEE 828) for the agreed state a change is measured
against -- a directory, an earlier commit's checkout, as no crate reads a
Git repository (CONTRIBUTING §5).

`image`, in the review's noun list for `image write`, is not a noun: decision
0133 named the medium's noun `installer`, as what is written is no image as
the build left it.

**Groups.** The last column of both tables is the group `atomos --help`
lists each word under (CLI-<assigned at intake: groups>, of A.8), the
groups in this order: Start, Build and test, Put on machines, Keys and
secrets, Look up, Shell -- each named for the job, `init`, the first
command a new person runs, first. A word that leaves (`approve`, `doctor`,
`journal`) has none, and neither has a noun with no command yet
(`backup`). 25-climove declares the groups in the model as it moves
`atomos` onto it (M3.220); until then review holds them.

The words every name is made of are a closed vocabulary too: a name's word
the vocabulary lacks is a word entering the command line, argued as such in
review against the glossary, CLI-028 and CLI-029 -- never a negation, never
a unit.

| Kind | Words |
| --- | --- |
| abbreviation | `admin`, `doc` |
| acronym | `dns`, `json`, `sha256`, `ssh` |
| word | `accept`, `add`, `administrator`, `admit`, `against`, `another`, `approve`, `at`, `backup`, `baseline`, `because`, `beside`, `bill`, `blank`, `brake`, `build`, `cache`, `clean`, `commits`, `completion`, `confirm`, `coverage`, `create`, `delete`, `device`, `diff`, `directory`, `disk`, `doctor`, `dry`, `expectations`, `external`, `feeds`, `field`, `file`, `fingerprint`, `following`, `for`, `fresh`, `from`, `generate`, `identity`, `image`, `images`, `init`, `install`, `installer`, `journal`, `keep`, `key`, `keys`, `leave`, `ledger`, `length`, `lift`, `list`, `lock`, `locked`, `machine`, `mail`, `manager`, `manual`, `materials`, `memory`, `module`, `network`, `of`, `once`, `only`, `organisation`, `out`, `output`, `parallel`, `peer`, `people`, `plan`, `planned`, `pool`, `port`, `preview`, `programs`, `project`, `protection`, `prune`, `publish`, `quorum`, `recipes`, `record`, `recovery`, `remove`, `rename`, `report`, `restore`, `retire`, `reveal`, `revoke`, `right`, `risk`, `role`, `rotate`, `run`, `sandbox`, `scan`, `sector`, `set`, `settings`, `sheet`, `show`, `sign`, `site`, `size`, `subject`, `test`, `title`, `trust`, `unbroken`, `unlock`, `update`, `validate`, `vault`, `verbose`, `verify`, `version`, `why`, `wipe`, `write`, `yes` |

### C.2 Verbs

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-010 | MUST | C | Every verb is one word of the vocabulary's rows that name `atomos` (B1), with its meaning; a new verb is a row added, argued; a compound (`write-image`) is no verb. | az standard verbs | tree (P) |
| CLI-011 | MUST | C | A command generated from the API takes its verb from the `operationId` by the vocabulary's API method column and nothing else (`get_person` is `person show`, `update_person` is `person set`). | API-014; M6.19 | construction (C): M6.19 generates the commands from the table |
| CLI-012 | MUST | C | A verb that does not change state never asks, and writes nothing but the cache and the outputs its own flags name (`test --report`). | clig; API-400 | run (P): 26-clicontract, with the tiers |
| CLI-015 | MUST | C | Two commands that report one thing report it from the same code and catalogue (`validate` and `scan` show one finding with one identifier). | Rulebook "One thing, one spelling"; decision 0042 | review |

The words planned beyond these are the ruled tree's ([The tree, as
ruled](#c4-the-tree-as-ruled), D-20261229-2331): each becomes a row of these
tables with the block that builds its command, and not before; a row
without a command is a word nobody can check.
*Note 2026-12-30* (moveremoval; D-20261227-1930, D-20261227-2253): no
site is promoted by a person's command any more. Where a majority of the
sites remains, what replicates itself moves to the majority by itself; a
workload on ordinary storage, and every site's own workload, starts
elsewhere only after one administrator declares its site out of service,
which
[decision 0420](../decisions/0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
calls the site's taking *out of service* and the ruled tree spells `site
evacuate` (CLI-180); the command and its row are the block sitestart's.

The noun `device` and the verbs `admit`, `lock`, `unlock`, `revoke`, `lift`
and `wipe` came with the block that built `atomos device` (roadmap M18.8,
decision 0379 item 15), argued there: they are the admission register's own
acts, each signed and logged as its kind, and none of the list's verbs says
one of them -- `add` and `remove` change a membership, which a register of
acts never deletes; `delete` destroys, where a lock and a revocation are
ended by their inverses and the act stays logged. `admit` and `revoke` say
of an SSH host key (`atomos ssh admit`, `atomos ssh revoke`) what they say
of a machine, so those two commands depart from the list no longer. The
noun is decision 0379's word for what is admitted -- an atomos device, a
guest, a foreign device -- while `<MACHINE>` stays the object, a machine
by its name. The flags' words came with them: `--identity`, the file of
the public identity an admission names; `--subject`, what kind of thing it
is; `--role`, what it serves; `--site`, where it stands.

### C.3 Arguments

| Object | What it names |
| --- | --- |
| `<MACHINE>` | A machine of the project, by its name |
| `<ENTRY>` | An entry of the vault |
| `<NAME>` | The thing a noun's verb acts on, by its name: an administrator, a DNS name, a module |
| `<FROM>` | The name a thing has, before `rename` |
| `<TO>` | The name it is to have |
| `<DIRECTORY>` | The directory `init` makes the project in |
| `<STATEMENT>` | A statement to approve, by its digest |
| `<BILL>` | A bill of materials |
| `<IMAGE>` | An image file, where the image is the object |
| `<DEVICE>` | A block device, by its name |
| `<MANIFEST>` | A build's manifest |
| `<SHELL>` | A shell, by its name |
| `<KEY>` | A key of the project or of its administrator, by its kind: `recovery`, `pcr-policy`, `ca-root` |

| Pair | Verb |
| --- | --- |
| `<FROM> <TO>` | `rename` |

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-020 | MUST | C | A positional is the verb's object and nothing else, named for its kind from the objects above; scope, inputs, outputs and options are named flags. | Heroku, 12 Factor CLI | tree (P) |
| CLI-021 | MUST | C | One positional, or two as an ordered pair of the table above (`rename <FROM> <TO>`); none hidden, and the usage the model writes is the one shown; an optional or repeated one last. | POSIX 12.2; GNU Coding Standards | tree (P); the last clause by clap, which refuses to build another order, until 25-climove (M3.220) moves `atomos` onto the model, and then by the standard's tree test read over the model -- the model itself takes GNU cp's `SOURCE... DEST`, so it cannot hold the clause for every program |
| CLI-022 | MUST | C | The project is scope: `-p/--project <PATH>`, its file or directory; absent, the project found from the working directory upward to the repository's root, and said on the route's first line. | cargo, git | tree (P): no positional and no other flag's value is the project, `CONFIG`; the search upward with M3.41 |
| CLI-023 | MUST | C | A machine is named by its name, never by a path: positional `[MACHINE]...` where machines are the object (none meaning all), `-m/--machine <NAME>` where one is scope. | API-132 | review, and the common table's `--machine` (CLI-035) |
| CLI-024 | MUST | C | An artefact is a path flag named for its kind (`--image`, `--settings`, `--record`, `--journal`), never a positional told apart by its content. | builder; §6a | review, and the objects (CLI-020) |
| CLI-025 | MUST | C | A path the command reads is `--<noun>` or `--<noun>-file`; one it writes is `-o/--output`, or `--<noun>-output` where it writes several; no flag reads in one command and writes in another. | builder | run (P): 15-clisecrets for the recovery key's file; review |
| CLI-026 | MUST | C | `-` is standard input or output for a path flag, at most one `-` per run; nothing reads standard input otherwise. | POSIX 12.2 guideline 13 | run (P): 15-clisecrets |
| CLI-028 | MUST | B1, C | A switch names its property positively: no long name begins with `no-`, `not-`, `disable-`, `enable-` or `is-`. | API-204 | review: a word entering the vocabulary (CLI-004) |
| CLI-031 | MUST | C | An environment variable is a flag's counterpart, `ATOMOS_` and the flag's long name in upper snake case, declared in the model as the flag's `variable` so that `--help` and `atomos(1)` name it; the flag wins over the variable, the variable over the default; no variable without a flag, and a test hook is a flag of the development heading. **Amended 2026-12-28** (M14.64; the owner, D-20261227-1912-7): there is no `atomos(1)`; `--help` and the manual's command reference name it. | 12 Factor CLI; GNU | construction (C): the model's `variable`, declared for each with 25-climove (M3.220); until then no variable can be declared |
| CLI-033 | MUST | C | What can be made again goes under `$XDG_CACHE_HOME/atomos` (default `~/.cache/atomos`, relative values ignored); the administrator's key beside OpenSSH's, `~/.ssh/id_atomos`; everything else a command keeps is the project's. atomos has no configuration file of its own. | XDG 0.8; §11b | review |

### C.4 The tree, as ruled

**Ruled 2026-12-29 at 23:31** by the coordinator, under the owner's delegation of
2026-12-29 21:52 -- no heap of commands, a command line simple, easy to
understand and unified, its structure and spelling left to him -- as
D-20261229-2331, after the study clistructure, together with the rulings
made since on its parts: the fleet's state by command
(D-20261229-2312-7), `network` (D-20261229-2312-8), `drive`
the drive service's (D-20261229-2306-2), one noun `disk` for a machine's
storage (the rulings of 2026-12-29 23:31 and 23:52), the privacy command
(D-20261229-2353), an update from a file (D-20261229-2358-4), a version
handed to a machine with no plane (D-20261230-0028, open as the owner's
question sshc-1) and two programs (D-20261230-0533).
Each was told to the owner, who may object. The record is [decision
0285](../decisions/0285-the-command-line-standard.md) as amended
2026-12-30; the row, roadmap M3.371.

The lists above were closed, but nothing said when a word may enter them:
the queued blocks planned 53 top-level words, 27 program names of
atomos's own beside `atomos` and about 60 words outside the vocabulary,
with up to nine commands for one act. The tree keeps every function asked
for -- what a window can do, a command can do (D-20261227-1526-25,
D-20261229-2152-25) -- and
gives each one command, under one name, in one form, with a new word only
for a new thing.

**Two kinds of list, one tree.** The tables of the parts above are the
lists the tree test holds the grammar to (decision 0285, point 2): what is
built. The tables of this part are what is ruled. A ruled word enters the
lists above -- its row, the tree test's constant in
`atomos_cli::command_line::standard` and the end of the gap rows it mends
-- in the commit of the block that builds its command, and not before; each
ruled row names that block in its last column. A word the lists above hold
and this part does not leaves with the block named for it here. The tree
test reads this part's tables beside those above, each kind of row once:
the top-level verbs ruled are the list above with the words that enter and
without those that leave, as many as the sentence naming them says; the
nouns the list above holds are the ruled nouns whose state is `built`,
`held` or `leaves`, a `built` or leaving one a noun of the grammar and a
`held` one none; every verb a ruled noun names, but an *italic* one, is a
row of the vocabulary (B1) or a ruled verb; the verbs of one act are rows
of `atomos`'s; a ruled verb that enters is no row of `atomos`'s yet, and
where another suite's row has its word already, says the same of change;
and no Not cell of the vocabulary forbids a verb of either list.

#### Its rules

R2, one grammar, is kept as it stands: CLI-001, the closed verb table and
CLI-010, a new verb a row argued against the synonyms it forbids. The
other seven are these:

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-174 | MUST | C | **One name** (R1). Every command of atomos's own is `atomos ...`. An image carries another name only for (a) a program whose interface a standard or the platform's reference tool defines -- GNU's core commands, `tar`, `zip`, `unzip`, `gzip`, POSIX `lp`, `lpstat` and `cancel`, freedesktop's `xdg-open`, OpenSSH's, OpenZFS's `zfs` and `zpool` (D-20261223-0422); (b) an app, as its window or, for a full-screen terminal app, by its name (`resmon`, D-20261223-0415); (c) a name a foreign program calls by name or path: a credential helper, an askpass, a desktop entry's `Exec=`. A tool that is neither a standard nor the platform's reference is not shipped under names of its own (trash-cli's five: GNOME's own is `gio trash`). | GNOME's `gio`, which replaced 17 `gvfs-*` tools (GLib 2.50); Fuchsia's command-line guidelines ("a single point of discovery"); git, cargo, kubectl | review; the names an image lays with 02-commandrole's program table |
| CLI-175 | MUST | C | **A noun names a thing** (R3): a kind the configuration or the management API names (Q-331), or a thing an app's window shows -- a file, an archive, a document, an alarm, a forecast; where an app's function has no thing of its own, the app's word (`calculator`). A state (`out-of-service`), an activity (`release`, `export`, `debug`), or a service's or a product's name (`identity`, `plane`) is no noun: it is a verb, a flag, a category of `status`, or its thing's noun. The project is no noun either: it is the top-level verbs' object (CLI-002). No noun is a verb of the table but `lock`, argued below; a new function is a verb or a flag of a noun that exists. | API-103; the study clistructure, R3 | review; that no noun but `lock` is a verb of the table, tree (P) with 25-climove (M3.220) |
| CLI-176 | MUST | C | **Values are preferences** (R4): every value a person or the machine chooses at run time -- a declared preference at its level, a program's own, and the machine's two selections: its keyboard and its time zone -- is a name of `preference`, shown with its level and its source (atomos's default, the project's, locked by it, the person's own). A noun of the area *This machine* exists only for acts on things (`wifi join`, `bluetooth pair`), and a value that belongs to a thing attached and comes and goes with it -- a display's mode, a sound device's level -- is set on its noun (`display set`, `sound set`); no command is made per page of the Settings. | gsettings; macOS `defaults`; nmcli's `setting.property`; Windows' Policy CSP | review |
| CLI-177 | MUST | C | **One live view** (R5): how a machine stands -- its health, what is wrong and what is to be done -- is `status [CATEGORY]`, of this computer, of a machine with `-m/--machine <NAME>`, of the project's machines or a site's from the source Grafana reads, without an evaluation of its own (D-20261229-2312-7); what happened on it is `logs` at the same targets. A noun's `list` and `show` read its things -- a register's entries, the configuration, or a thing of this machine as it is now (`network`, `wifi`, `disk`) -- and judge nothing. | D-20261223-0322, -0343, -0423 (the owner); talosctl's `-n`, systemd's `-H` | review |
| CLI-178 | MUST | C | **Areas, listed as usable and as carried** (R6): every command people see belongs to one of the eight areas of the table below; `--help` lists in full the areas usable where it runs, and every other area in one line of its words and what it needs; a command whose program the image does not carry does not exist there, and its word answers with that line, naming where it is carried; `atomos --help --json` writes the whole model -- commands, areas, operands, flags, types, choices, examples -- as one document. The model is the one source of `--help`, completion and the manual's command reference. | gh's and cargo's groups in help; Fuchsia's guidelines; D-20261227-1912-7 (`--help` alone) | review, until 01-commandareas builds the areas into `atomos-arguments`' model |
| CLI-179 | MUST | C | **A wrong word is answered, never aliased** (R7): an unknown command exits 2 naming the nearest commands, by spelling and by the table of synonyms below, which is held with the vocabulary; no synonym is ever taken (CLI-082). | Furnas et al., CACM 1987: people choose the same word for a thing less than 20 % of the time; fish's answers to familiar commands (D-20261223-0338) | review, until 01-commandareas builds the answer |
| CLI-180 | MUST | C | **One verb for one act** (R8): an act has one verb across every noun -- the verbs below, each forbidding its synonyms -- and a verb one sense: a noun's verb spelt as a top-level verb does that verb's act on its noun (`lock update`, `self install`, `doc diff`), and an act on a noun that is another takes its own verb (`disk verify`, never `disk test`; `scanner read`, never `scanner scan`). | Kubernetes' `drain` and `out-of-service`; OpenStack Nova's `evacuate`; the mobile device managers' `lock` and `wipe` | review; that each is a word of the verb table, tree (P) by CLI-010 |

**`lock`, argued once.** `lock` is the one word that is a noun and a verb:
the noun is the project's lock list of pinned versions, the word of cargo's
`Cargo.lock` and every lock file; the verb holds a device or an
administrator back from what it is given, the word of the mobile device
managers (Apple's, Microsoft Intune's, Google Workspace's). Each is its
field's word, and neither has a synonym as plain. A noun and a verb of one
spelling never meet in one command: the noun `lock` takes `update` alone,
and `lock` the verb belongs to `device` and `admin`.

#### Areas

| Area | Its words | Where it is usable |
| --- | --- | --- |
| Project | `init`, `format`, `validate`, `diff`, `build`, `test`, `run`, `scan`, `publish`, `install`, `set`; `admin`, `key`, `vault`, `lock`, `cache`, `module`, `doc`, `ledger`, `reach`, `protection`, `installer` | where the project and fleet program is carried: an administrator's computer, atomos on a foreign system, a development environment |
| Fleet | `machine`, `site`, `device`, `disk`'s machine's verbs, `pool`, `workload`, `service`, `database-cluster`, `backup`, `ssh`, `printer`, `incident`, `privacy`'s officer's verbs, and the kinds the management API generates (`person`, `group`, ...; M6.19) | likewise; the acts at the machine the owner names -- the disk replacement (D-20261223-0346) -- also on the machine, where 05-diskacts' signed procedure runs there |
| State | `status`, `logs`, `trace` | everywhere; `status -m` and `-p` with the project and fleet program |
| This machine | `preference`, `network`, `wifi`, `bluetooth`, `display`, `sound`, `grant`, `credential`, `privacy`'s person's verbs | on an image, as its programs are carried |
| Files | `file`, `archive`, `media`, `metadata`, `pdf`, `qr`, `trash`, `disk`'s person's verbs, `drive`, `scanner`, `operation` | on an image that carries its apps' commands |
| Everyday | `calculator`, `weather`, `alarm`, `timer` | likewise |
| Development | `environment` | where its program is carried ([decision 0298](../decisions/0298-development-environments.md)) |
| This tool | `login`, `update`, `completion`, `self` | everywhere; `login` with the project and fleet program |

The commands not for people, `__sandbox` and `__language-server`, are in no
area and nowhere in help (CLI-006).

**Two programs, one command** (D-20261230-0533). Every image carries the
root `atomos`: `status`, `logs`, `trace`, `preference`, `network`, the
person's acts, `completion`, `update`, `self` and the dispatcher, without
OpenSSL and jemalloc. The Project and Fleet areas, `login` and `status`'s
`-m` and `-p` are one program of their own, carried by configuration --
an administrator's computer, the archive on a foreign system, a
development environment. An app's command is the app's program, carried
with it. The root reaches each by replacing itself with it (CONTRIBUTING
§15.21, 04-commanddispatch), so that a person types one command; each
program is compiled once and laid identically wherever it is laid
(D-20261223-0852-2).

#### The top-level verbs

Sixteen: `init`, `format`, `validate`, `diff`, `build`, `test`, `run`,
`scan`, `publish`, `install`, `set`, `status`, `logs`, `login`, `update`,
`completion`. Against the list above:

| Ruled top-level change | Area | Changes state | Meaning | Decided by | Built by |
| --- | --- | --- | --- | --- | --- |
| `format` enters | Project | yes | Put the project's files in their one form | M3.183; D-20261229-2331 | 03-yamlformat (M3.183) |
| `run` enters | Project | yes | Start the project's machines as virtual machines on this computer, their disks kept between starts | Q-584 | M3.64 |
| `set` enters | Project | yes | Write the project file's own fields | Q-518; D-20261229-2331, confirmed by the coordinator on 2026-12-30 | 47-assistantcommands (M3.61) |
| `status` enters | State | no | Say how this computer, a machine, a site or the project stands, and what is to be done | [decision 0302](../decisions/0302-what-a-machine-says-of-itself.md); D-20261229-2312-7 | M17.46 (04-machinecli); 05-statusscopes |
| `logs` enters | State | no | Show the records of this computer or a machine, at the targets `status` takes | D-20261223-0340 | M24.54 |
| `login` enters | This tool | yes | Take an administrator's short-lived session certificate | Q-354 | M18.18 |
| `update` enters | This tool | yes | Move this installation of atomos to the newest version allowed | D-20261225-0919; D-20261229-2358-4 | 05-hoststore; on a machine 04-updatefetch2 |
| `approve` leaves | -- | -- | No act needs a second administrator | D-20261227-1912 | 01-onepermbrake |
| `doctor` leaves | -- | -- | A part of `status` | D-20261223-0343 | M17.53 |
| `restore` leaves the top level | -- | -- | `backup restore`, and `backup accept` for its `--confirm` | Q-501; decision 0285 | M3.41 (26-clicontract) |

**`update` has one sense everywhere:** move this installation of atomos to
the newest version allowed -- on an administrator's computer the tool
(D-20261225-0919), on a machine the machine's image, which carries the
tool. On a machine, `update` given a file -- a signed release, from
a stick for example -- hands it to the machine's one update writer, which
checks its signature chain as it checks any version it fetches -- no list
of names on the machine (D-20261229-2358-5) -- applies it at the next
restart, and refuses an older version: never a downgrade. It is an
administrator's act (D-20261229-2358-4), built by 04-updatefetch2. The
flag that names the file is named for its artefact's kind (CLI-024,
CLI-025): `--from`, the reading the brief carried, is no noun; the word
is `--release <FILE>`, confirmed by the coordinator on 2026-12-30. Given
no file, on a machine, it names `status update`, as the machine
fetches by itself. `lock update` moves the pins in the same sense, and
`status update` is a topic.

**`publish`** hands a version of the project to its machines, through the
plane where there is one (D-20261229-2152-3, D-20261229-1913): none is
pushed where a plane decides. How it reaches a machine where there is
none, a machine it names -- over SSH (D-20261230-0028) or by a receiver
of atomos's own -- is open, the owner's question sshc-1; 05-updatehandin
waits for it.

#### The nouns

The verbs after each noun are its ruled verbs; *italic* ones are argued by
the block that builds them, by CLI-180, before they are built. A noun's
state says where it stands against the list above, which says what a noun
it holds names: `built`, held there, its command in the grammar; `held`,
held there, its command still to be built; `leaves`, held there until the
block named takes it out; `ruled`, a word that enters the list with the
block that builds its command.

| Ruled noun | State | Area | Its verbs | What it names | Decided by | Built by |
| --- | --- | --- | --- | --- | --- | --- |
| `admin` | built | Project | `add init list remove set confirm lock unlock` | as above | Q-422 | built; `confirm` as 01-onepermbrake leaves it; `lock`, `unlock` 47-lostdevice |
| `key` | built | Project | `create rotate retire export` | as above | Q-501 | built; `export` 05-keyescrow |
| `vault` | built | Project | `init list show set rename delete verify restore accept` | as above: the project's secrets alone -- a machine's is `machine recover`, a person's has no command (D-20261225-0846) | Q-422 | built |
| `lock` | built | Project | `update` | as above | Q-422 | built |
| `cache` | built | Project | `show clean prune keep` | as above | Q-422 | built |
| `module` | built | Project | `list show add remove` | as above | Q-464 | built; `add`, `remove` 47-assistantcommands |
| `doc` | built | Project | `show verify create diff export` | as above | Q-318, R-69 | built `show`; 09-docsjson, 46-auditevidence, 10-docdiff, 02-fleettransparency |
| `ledger` | built | Project | `list show verify` | The project's signed records of acts, the brake's and the journal's seals among them | D-20261229-2331 | built `list`; `show`, `verify` 03-sealer |
| `reach` | ruled | Project | `show` | How much of the surface the project's own tests reach, the word of [decision 0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md) as amended 2026-12-26 ("flows" for the protection matrix); `coverage` leaves for it | decision 0277 | train P |
| `protection` | built | Project | `show` | as above | Q-494 | built |
| `installer` | built | Project | `write` | as above | [decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) | built |
| `machine` | ruled | Fleet | `list show drain evacuate resume stop replace forfeit create set delete` *`recover setup`* | A machine of the project | M5.30; D-20261229-2331 | 47-plannedmove2 to 4, 47-sitestart, 47-machinereplace, 01-vaultgivenup, 47-assistantcommands, 05-recovervault, 07-setupoverself; `list`, `show` no brief yet |
| `site` | ruled | Fleet | `list show drain evacuate resume restore choose create set delete` | A site of the project | M5.30; D-20261229-2331 | 47-sitestart, 47-plannedmove2 to 4, 47-clusterrestore, 47-assistantcommands; `list`, `show` no brief yet |
| `device` | built | Fleet | `list show admit lock unlock revoke lift wipe` | as above | [decision 0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md) item 15 | built but `list`, `show`: 06-assignedperson, 00-devicerightsrecord; `lock --lost` 47-lostdevice; the plane's admission 09-planekeys |
| `disk` | ruled | Fleet; Files | the machine's `add replace repair clear remove` *`wipe`*; a person's `list mount unmount eject benchmark verify read write` | Storage attached to a machine, sticks included | D-20261229-2331 (the rulings of 2026-12-29 23:31 and 23:52) | 05-diskacts; 07-diskcommand |
| `pool` | ruled | Fleet | `move admit` | A machine's ZFS pool | D-20261229-2331 | 05-poolmove |
| `database-cluster` | ruled | Fleet | `repair` | A database cluster of a site, its instance named: the configuration's `database_clusters` (CLI-003) | D-20261229-2331 | 48-platformdatabaserows |
| `service` | ruled | Fleet | `debug` | A service of a machine's configuration | D-20261229-2331 | 07-interactivedebug |
| `workload` | ruled | Fleet | `move` | A workload of a site's cluster | D-20261229-2331 | 47-plannedmove1 |
| `backup` | held | Fleet | `list restore accept` | A machine's backups on its hub | Q-501 | `restore`, `accept` M3.41 (26-clicontract), the project's store 06-storeoffsite; `list` no brief yet |
| `ssh` | built | Fleet | `admit revoke trust add` | as above | [decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | built; `add` 47-adminseed |
| `printer` | ruled | Fleet | `list show admit` | A printer the project admits | D-20261229-2331 | 05-printkey, 05-printadministration |
| `incident` | ruled | Fleet | `open record close list show verify` | An incident and its signed timeline | [decision 0083](../decisions/0083-the-incident-assistant.md) | 05-incidentverbs |
| `privacy` | ruled | This machine; Fleet | a person's `show export erase`; the officer's `list answer` | What atomos holds of a person, and the requests about it | D-20261229-2353 | 03-personaldatamachine, 04-personaldataplane |
| `person`, `group`, ... | ruled | Fleet | the API's, by CLI-011, and a person's `invite` | The management API's kinds | Q-354, Q-356 | M6.19; `invite` 08-identityinvite |
| `trace` | ruled | State | `create show` | A recording of what programs did, for diagnosis | D-20261229-2331 | 04-debugtrace |
| `preference` | ruled | This machine | `list show set reset restore` | A value a person or the machine chooses at run time (CLI-176) | D-20261229-2331 | 05-preferencenoun; the kept value 04-prefsimage |
| `network` | ruled | This machine | `list show` | A network of this machine, read only: addresses, routes, connections, the firewall's counts, WireGuard | D-20261229-2312-8 | 46-lsnetwork |
| `wifi` | ruled | This machine | `list join forget` | A wireless network | [decision 0340](../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md) | 07-settingscommand |
| `bluetooth` | ruled | This machine | `list pair forget` | A Bluetooth device near or paired | decision 0340 | 07-settingscommand |
| `display` | ruled | This machine | `list set` | A display attached | decision 0340 | 07-settingscommand |
| `sound` | ruled | This machine | `list set` | A sound device | decision 0340 | 07-settingscommand |
| `grant` | ruled | This machine | `list revoke lift` | A permission given to an app; given only in a window, and `lift` asks for it there, through the protected dialog | [decision 0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md); decision 0340 | 07-settingscommand |
| `credential` | ruled | This machine | *its verbs* | A person's stored credential | D-20261229-2331 | 31-credentialcli |
| `file` | ruled | Files | `find` | A file, found by the names index | D-20261229-2331 | 05-searchcommand |
| `archive` | ruled | Files | `list extract create verify add remove` | An archive file | D-20261229-2331 | 49-archivecommand |
| `media` | ruled | Files | `convert` | A sound or video file | D-20261229-2331 | 07-transcodecommand |
| `metadata` | ruled | Files | `show set delete` | What a file says of itself | D-20261229-2331 | 05-metadatacommand |
| `pdf` | ruled | Files | `convert verify sign` | A PDF document | D-20261229-2331 | 07-pdfcommand |
| `qr` | ruled | Files | `read create` | A QR code | D-20261229-2331 | 05-qrcommand |
| `trash` | ruled | Files | `add list restore delete` | The person's trash | D-20261229-2331 | 04-trashcommand |
| `drive` | ruled | Files | *the drive service's* | The project's own drive: a person's folders kept in step and shared | D-20261229-2306-2, D-20261229-2242-7 | 40-drivemodel and the blocks after it |
| `scanner` | ruled | Files | `list read` | A scanner | D-20261229-2331 | 06-scannercommand |
| `operation` | ruled | Files | `list cancel resume` | A long file operation of the person's | D-20261229-2331 | no brief yet |
| `calculator` | ruled | Everyday | `solve` | The calculator | D-20261229-2331 | 03-calculatorcommand |
| `weather` | ruled | Everyday | `show` | A place's forecast | D-20261229-2331 | 08-sessioncommands |
| `alarm` | ruled | Everyday | `list add remove` | An alarm of the clock | D-20261229-2331 | 08-sessioncommands |
| `timer` | ruled | Everyday | `list start cancel` | A timer of the clock | D-20261229-2331 | 08-sessioncommands |
| `environment` | ruled | Development | `create list enter delete run stop` | A development environment | decision 0298 | 22-envrunner |
| `self` | ruled | This tool | `install list delete verify export import` | This installation of atomos on a foreign system | D-20261225-0919 | 05-hoststore, 06-hostmachine, 06-hostoffline |
| `brake` | leaves | -- | -- | `ledger list` for its records, `status security` for what it holds now | D-20261229-2331 | 03-treemerges |
| `journal` | leaves | -- | -- | `ledger verify` | D-20261229-2331 | 03-sealer |
| `dns` | leaves | -- | -- | No command explains (D-20261227-2120-2); `dns why` goes | D-20261227-0747 | 03-treemerges |
| `coverage` | leaves | -- | -- | `reach show` | decision 0277 | train P |

No noun `folder`: the drive service's command is `drive`
(D-20261229-2306-2), and every disk is `disk`. No noun `plane` and no
noun `project`.

**The `disk` verbs, one authority each.** The noun is one; its verbs keep
a person's acts and the machine's apart, and no verb stands twice. A
person's verb refuses a disk that belongs to a pool or holds the system,
in words, naming the act that would do it; `disk list` shows both kinds
and says which is which; a destroying verb names the disk by its model,
size and serial before it asks. The table is held by the tree's model, a
verb written once, and by a test that each command's program agrees with
its row (07-diskcommand item 2); each row enters the lists above with the
block that builds it.

| `disk` verb | Authority | Area | Built by |
| --- | --- | --- | --- |
| `add` | an administrator's signed act | Fleet | 05-diskacts |
| `replace` | an administrator's signed act | Fleet | 05-diskacts |
| `repair` | an administrator's signed act | Fleet | 05-diskacts |
| `clear` | an administrator's signed act | Fleet | 05-diskacts |
| `remove` | an administrator's signed act | Fleet | 05-diskacts |
| `wipe` | an administrator's signed act, `full`'s | Fleet | 05-diskacts |
| `list` | a person, through Disks' broker | Files | 07-diskcommand |
| `mount` | a person, through Disks' broker | Files | 07-diskcommand |
| `unmount` | a person, through Disks' broker | Files | 07-diskcommand |
| `eject` | a person, through Disks' broker | Files | 07-diskcommand |
| `benchmark` | a person, through Disks' broker | Files | 07-diskcommand |
| `verify` | a person, through Disks' broker | Files | 07-diskcommand |
| `read` | a person, through Disks' broker | Files | 07-diskcommand |
| `write` | a person, through Disks' broker | Files | 07-diskcommand |

`retire` is no verb of a disk: a disk is removed, then wiped (the ruling
of 2026-12-29 23:52, its "cleared" read as `wipe`, confirmed by the
coordinator on 2026-12-30: `clear` erases nothing). **Two writers of a stick:**
`installer write` lays out the installer for its destination (decision
0133), `disk write` puts an image on it as it is; one verb, "put an
artefact onto a device", two objects, each help saying so.

#### The verbs

**Verbs of one act** (CLI-180), already rows of the verb table, and what
each forbids:

| Verb of one act | Its act across nouns | Forbids |
| --- | --- | --- |
| `lock`, `unlock` | Hold a device or an administrator back from what it is given, and end that | `suspend`, `reinstate`, `disable`, `enable`, `block` |
| `revoke`, `lift` | Withdraw an admission or a grant, and end that | `withdraw`, `ban`, `unban` |
| `wipe` | Destroy what a thing holds, beyond recovery: a locked device by its order; a removed disk | `sanitise`, `purge`, `destroy`, `erase` (a person's data alone, `privacy erase`) |
| `admit` | Record a thing as admitted, by its public identity, in a signed act: a device, the plane's machine, a printer, an SSH key, a pool carried from another machine | `enrol`, `register`, `adopt`, `join` (a network's), `add --authenticator`, `onboard` |
| `restore` | Put back what was kept: a backup's data in place of a machine's or of the project's store, a site's cluster state from its backup, a file out of the trash, a preference's value before its last change | `rollback`, `undo`, `revert`, `recover` (a machine's vault alone, `machine recover`), `untrash` |
| `verify` | Hold an existing thing to what it must be; for a disk, its health by its own self-test | `check`, `test` (the top-level word alone), `fsck`, `scrub` |
| `remove`, `add` | Take a thing out of a collection it does not own, and put one in: a disk from its pool, a file into the trash or an archive, an alarm | `detach`, `attach`, `insert` |

**Verbs that enter** with the blocks that build them:

| Ruled verb | Changes state | Meaning | Forbids | Built by |
| --- | --- | --- | --- | --- |
| `drain` | yes | Move a running machine's or site's work away as planned; nothing new arrives there until `resume` (D-20261226-1644) | `maintenance`, `cordon`, `evict` | 47-plannedmove2 to 4 |
| `evacuate` | yes | Declare a machine or site gone after a failure and start its work elsewhere, loss accepted where the configuration allows (D-20261227-2253) | `out-of-service`, `failover`, `fence` | 47-sitestart |
| `resume` | yes | Take up again what `drain`, `evacuate` or a pause stopped | `in-service`, `uncordon`, `continue` | 47-sitestart; the operations' |
| `stop` | yes | Bring a running thing to an end: a drained machine powered off, an environment | `power-off`, `shutdown`, `halt` | 47-plannedmove2 to 4; 22-envrunner |
| `start` | yes | Set going a thing that runs until it ends or is stopped: a timer | `begin`, `launch` | 08-sessioncommands |
| `cancel` | yes | Abandon what was asked before it is done, saying what it left | `abort`, `kill` | 08-sessioncommands; the operations' |
| `move` | yes | Put a thing in another place, its identity kept: a workload to another machine, a pool to another machine | `migrate`, `transfer`, `relocate` | 47-plannedmove1, 05-poolmove |
| `replace` | yes | Put a new thing in a failed or departing one's place, its role taken over: a machine, a disk | `swap`, `substitute` | 47-machinereplace, 05-diskacts |
| `repair` | yes | Bring a present thing back in line with the plan from what its own system holds: a disk's boot region and its place in its pool, a database cluster's diverged replica cloned anew | `fix`, `heal`, `reconcile`, `resilver`, `rebuild` | 05-diskacts, 48-platformdatabaserows |
| `clear` | yes | Reset a thing's recorded faults and take it back into use -- a disk's error counts, a faulted disk, a suspended pool resumed -- nothing it holds erased (not the "clear" of NIST SP 800-88, which erases) | `dismiss`, `acknowledge` (the configuration's, for a finding) | 05-diskacts |
| `reset` | yes | Give a value its default back, the person's own choice removed | `unset`, `default` | 05-preferencenoun |
| `join` | yes | Connect this machine to a network by its name, its credentials kept | `connect`, `associate` | 07-settingscommand |
| `pair` | yes | Bind a device to this machine by a key both sides confirm | `bond`, `connect` | 07-settingscommand |
| `forget` | yes | Drop what this machine keeps of a network or a paired device, so that it does not connect by itself again | `unpair`; `remove` and `delete` of a kept network or a paired device | 07-settingscommand |
| `mount` | yes | Make a disk's file system readable at a place | `attach` | 07-diskcommand |
| `unmount` | yes | End a `mount` | `umount`, `detach` | 07-diskcommand |
| `eject` | yes | Unmount every file system of a removable disk and power it off, so that it can be taken out | `power-off`, `safely-remove` | 07-diskcommand |
| `benchmark` | no | Measure how fast a thing serves, without changing what it holds | `bench`, `measure`, `test` | 07-diskcommand |
| `read` | no | Take a thing's content out as data into a file: a disk's blocks into an image, a page through a scanner into a picture, a code's text from a picture | `dump`, `decode`, `scan` (the top-level word alone), `acquire` | 07-diskcommand, 06-scannercommand, 05-qrcommand |
| `extract` | yes | Write an archive's members out as files | `unpack`, `unzip`, `decompress` | 49-archivecommand |
| `convert` | yes | Write a thing in another format, the original kept: a medium, a document | `transcode`, `render`, `encode` | 07-transcodecommand, 07-pdfcommand |
| `export` | yes | Write a thing out of atomos's keeping into a file for use elsewhere, the act recorded | `dump`, `mirror`, `show --reveal` (for a key) | 05-keyescrow, 05-hoststore, 03-personaldatamachine |
| `import` | yes | Take into atomos's keeping what an `export` wrote | `load` | 06-hostoffline |
| `invite` | yes | Ask a person to join, giving what they need to accept (`person invite`) | `enrol`; `add` of a person not yet in | 08-identityinvite |
| `open` | yes | Begin a thing that stays open until `close`: an incident | `declare`; `create` and `start` of an incident | 05-incidentverbs |
| `record` | yes | Add a signed entry to an open thing: an incident's timeline | `log`, `note` | 05-incidentverbs |
| `close` | yes | End an `open` | `resolve`, `finish` | 05-incidentverbs |
| `find` | no | Name the things that match words, from an index | `search`, `locate`, `query` | 05-searchcommand |
| `sync` | yes | Keep a thing the same in two places, both ways | `upload`, `download`, `mirror` | the drive's blocks |
| `share` | yes | Give another person a part of something of one's own | `grant` (a permission, a noun), `publish` (a version) | the drive's blocks |
| `solve` | no | Work out a calculation's answer | `calc`, `compute`, `eval` | 03-calculatorcommand |
| `enter` | no | Open a session inside a development environment | `attach`, `shell`, `exec` | 22-envrunner |
| `erase` | yes | Erase a person's data as the right to erasure asks, that act alone | `delete`, `forget` and `wipe` of a person's data | 03-personaldatamachine |
| `answer` | yes | Give a request the answer its argument names, signed | `approve`, `refuse`, `respond` | 03-personaldatamachine, 04-personaldataplane |
| `choose` | yes | Decide which of the alternatives a fork left stands, the others set aside and kept readable | `select`, `pick`, `elect` | 47-sitestart |
| `diff` | no | Show how two states of a thing differ (the top-level verb's act, on a noun) | `compare` | 10-docdiff |
| `run` | yes | Set a thing going where it runs: a command inside an environment, as the top-level `run` sets the project's machines going on this computer | `exec`, `execute` | 22-envrunner |
| `debug` | yes | Stop, step and read a running program of a thing under a debugger, on a machine made for testing | `attach`, `inspect` | 07-interactivedebug |
| `forfeit` | yes | Give up a machine's vault that is lost, for a new and empty one, what it held named first | `give-up`, `abandon` | 01-vaultgivenup |
| `sign` | yes | Add the person's signature to a thing: a PDF document | `seal`, `certify` | 07-pdfcommand |
| `install` | yes | Put a thing where it runs: a machine onto its disks (the top-level verb), atomos onto this computer (`self install`) | `setup`, `deploy` | 05-hoststore |

The inverse pairs grow by `mount`/`unmount`, `open`/`close`, `pair`/`forget`
and `join`/`forget` (CLI-014); `start` is answered by `cancel` (a timer) and
`stop` by `resume` (a drained machine).

`scan` and `test` are top-level words whose acts no noun's verb repeats
(CLI-180): a scanner's page is `scanner read`, a disk's health `disk
verify`. `why` leaves with `dns why`.

**The ordered pair `<NAME> <VALUE>`** is `preference set`'s
(05-preferencenoun): `<NAME>` the preference by its name
(`appearance.style`), `<VALUE>` its value in the rulebook's form. A
preference is named by `<NAME>`, never `<KEY>`, which names key material
alone.

#### Words the briefs left to this record

Each planned form a brief left to the tree, spelt by its rules: an
existing verb where the act is one already named, a new row where it is
not, argued against its synonyms.

| Planned | Brief | Spelt | Why |
| --- | --- | --- | --- |
| `site choose` | 47-sitestart | `site choose` | After a fork, one of two certified lines is chosen to stand and the other set aside, kept readable: no verb of the table says a decision between alternatives; `select`, `pick` and `elect` are its synonyms, `resolve` says nothing of which |
| `pool adopt` or `admit` | 05-poolmove | `pool admit` | A pool carried from another machine is recorded in a signed act and taken into this machine's keys: an admission, and every admission is `admit` (CLI-180); `adopt` and `import` forbidden |
| `doc diff` | 10-docdiff | `doc diff` | How two release documents differ is `diff`'s one act on a document, as the top-level `diff` is on the project (CLI-180) |
| the plane's admission | 09-planekeys, 47-planesigner, 47-cahost | `device admit` of the plane's machine, its `--role` naming the plane | The act admits a machine's TPM-born key in the register: a device's admission; `plane` is no noun (CLI-175); `enrol` forbidden |
| `environment run`, `stop` | 22-envrunner, 26-envexports | `environment run`, `environment stop` | `run` sets a command going inside the environment, `stop` ends its init: the words of Fedora's toolbox beside `create list enter delete`; `exec` and `shutdown` forbidden |
| `device lost` | 47-lostdevice | `device lock --lost` | Its act is the register's `lock`, with a reported time and the wipe that follows after the project's days: a flag adding a dependent act (CLI-005), its right in its help -- the device's holder may lock it so; `lost` is no verb, and `--because` stays free text |
| the debugger's attach | 07-interactivedebug | `service debug`, its machine by `-m` | The thing is a service of the machine's configuration (CLI-175), and `debug` is the activity, a verb (CLI-175): stop, step and read a running program; `attach` forbidden (`mount`'s and `enter`'s) |
| a preference's previous value | 04-prefsimage | `preference restore <NAME>` | Puts back the value kept before the person's last change: `restore`'s act (CLI-180); `undo` and `revert` forbidden; `reset` keeps its own, the default |
| a signed export of the bill of materials | 02-fleettransparency | `doc export` | Writes an image's bill of materials and VEX documents with a signed manifest, every read recorded: `export`'s act; `show` writes nothing |
| the purge of a removed disk | 05-diskacts | `disk wipe` | Destroys what a removed disk holds beyond recovery: `wipe`'s act on a disk as on a device (CLI-180), `full`'s, braked; `clear` erases nothing, and the 23:52 ruling's "`wipe` stays a device's" parts it from `privacy erase`, while a disk is a device's storage. The 23:52 ruling's "removed, then cleared" is read "removed, then wiped", confirmed by the coordinator on 2026-12-30 |
| `database rebuild` | 48-platformdatabaserows | `repair` of the database cluster's noun, its instance named | A diverged replica is cloned anew from its own cluster in a signed act: `repair`'s act, as a disk is brought back from its pool; the noun is the configuration's `database_clusters` kind, spelt by CLI-003 by the block that builds it |
| `config` edits | 02-writtenfiles | the assistant's verbs on the YAML's things (below) | `config` is no thing (CLI-175); the project's files are edited through the things they declare |
| `device forfeit` | 01-vaultgivenup | `machine forfeit` | Giving up a machine's lost vault for a new, empty one is no verb of the table (`delete`, `create`, `restore` and `wipe` each say another act), so `forfeit` enters; its noun is the one that holds a machine's vault, beside `machine recover` (the study's ruling on `vault`), not `device`, a machine's standing in the register |
| `project recover` | 06-storeoffsite | `backup restore` of the project's store | The off-site copy is a backup, and putting it in place is `restore` (CLI-180); `project` is no noun; its object's flag is 06-storeoffsite's, by CLI-020 and CLI-024 |
| the assistant's edits | 47-assistantcommands (M3.61) | `machine create`, `machine set`, `machine delete`, `site create`, `site set`, `site delete`, `module add`, `module remove`; a network's edits as `machine set` or `site set` of the machine or site that holds it | The YAML's own things with the table's verbs (CLI-011's meanings); `network` stays read only (D-20261229-2312-8). `project set`: the project is no noun, so the project's own fields are written by a sixteenth top-level verb, `set`, as cargo's `add` and `remove` edit its implicit package, the function kept (Q-518); confirmed by the coordinator on 2026-12-30 |

#### Synonyms, answered

The words people type for a command atomos says otherwise, and the
commands they are answered with; never taken. A word typed after `atomos`
is answered by `atomos` itself (CLI-179); a program typed at the shell
that no image carries -- `ip`, `nmcli`, `gsettings`, trash-cli's names --
by the shell's answers to familiar commands (D-20261223-0338), which this
table extends.

| Typed | Answered with |
| --- | --- |
| `upgrade` | `update` (atomos itself), `publish` (a version to the machines) |
| `deploy`, `push`, `release`, `rollout` | `publish`; its plan `publish --dry-run` |
| `check`, `lint` | `validate` (the project), `<noun> verify` (a thing that exists) |
| `plan` | `validate --plan` |
| `doctor`, `health`, `info` | `status` |
| `journal` | `ledger verify` (its seals), `logs` (its records) |
| `journalctl`, `log` | `logs` |
| `settings`, `config`, `gsettings`, `defaults` | `preference` |
| `ip`, `ss`, `ifconfig`, `netstat`, `lsnetwork`, `nmcli` | `network`; `wifi` to join |
| `timedatectl` | `status time`; the time zone a `preference` |
| `enrol`, `enroll`, `register` | `device admit` |
| `sanitise`, `sanitize`, `purge` | `device wipe`; a removed disk's `disk wipe` |
| `suspend`, `reinstate` | `device lock`, `device unlock`, `admin lock`, `admin unlock` |
| `cordon`, `maintenance` | `machine drain`, `site drain` |
| `failover`, `out-of-service` | `machine evacuate`, `site evacuate`; `test` rehearses a failure |
| `uncordon`, `in-service` | `machine resume`, `site resume` |
| `power-off`, `shutdown` | `machine stop` |
| `migrate` | `workload move`, `pool move` |
| `restore` | `backup restore` |
| `transcode` | `media convert` |
| `trash-put`, `trash-list`, `trash-restore`, `trash-rm`, `trash-empty` | `trash add`, `trash list`, `trash restore`, `trash delete` (one file, or every file) |
| `search`, `locate` | `file find` |
| `debug` | `trace create`, `logs --timeline`, `service debug` |
| `print`, `lpr` | `lp` |
| `mount`, `eject`, `udisksctl` (after `atomos`) | `disk mount`, `disk eject` |
| `uninstall` | `self delete` |

### C.5 Common flags: one meaning, one spelling

| Flag | Short | Value | Global | Meaning |
| --- | --- | --- | --- | --- |
| `--verbose` | `-v` | -- | yes | Everything logged, between the steps; a switch, never a count (§6b) |
| `--yes` | `-y` | `<NAME>` | yes | Nobody is there: every confirmation given, every answer from an argument, a file or `-`; `--yes=<NAME>` confirms writing over the device of that name (decision 0133) |
| `--json` | -- | -- | yes | The answer as one JSON document on standard output (CLI-041) |
| `--dry-run` | `-n` | -- | no | Check everything, change nothing, say what would be done (CLI-060) |
| `--project` | `-p` | `<PATH>` | no | The project (CLI-022) |
| `--machine` | `-m` | `<NAME>` | no | A machine as scope (CLI-023) |
| `--output` | `-o` | `<PATH>` | no | Where the one artefact goes (CLI-025) |

Beside the table, these keep one meaning wherever they are, from one
`static` item of the model (clap's `flatten` until 25-climove): `--report <FORMAT>=<FILE>` (a report for
another tool), `--programs <DIRECTORY>` (where atomos's image programs are,
under the development heading, CLI-075), `--cache <DIRECTORY>` and
`--cache-size <SIZE>`, `--keys <DIRECTORY>`, `--settings <FILE>`,
`--fingerprint <SHA256:...>` (a key vouched for), `--because <TEXT>` (a
reason, as the YAML's `because`).

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-036 | MUST | C | The short names are the table's, and no others. | builder | tree (P) |
| CLI-038 | MUST | C | `-v/--verbose`, `-y/--yes[=<NAME>]` and `--json` are global, given once at the top for every command, before or after its words; nothing else is global, at the top or below it. `--yes` takes its name only with `=`, so that the word after it is never taken for one. | decision 0028, decision 0133; gh, kubectl | tree (P) |
| CLI-037 | MUST NOT | B1, C | A flag is counted or a switch unsets: there is no `--force`, `--quiet`, level of verbosity, `--color` or `--no-input`; `--yes` is the one answer to "nobody is there", and a refusal a person may override is a named flag for that condition. | decision 0028; §11b | tree (P) |

### C.6 Output and exit

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-042 | MUST | C | From 1.0, `--json`'s schema changes compatibly within its version; the human form is no interface. | API-10xx; gh | not before 1.0 (decision 0082) |
| CLI-049 | MUST | C | A table in a command's answer names its columns from the moment it is begun, in sentence case as every title of a summary; each column before the last is as wide as its widest cell wherever the table then takes fewer lines than with the room shared by need -- "crowd" is measured in lines (decision 0028, 2026-12-28) -- and shares the room by need where it does not; nothing is cut, and a command to copy is a block of its own, never wrapped (decision 0028). | go-gh's and systemd's tables; decision 0028 | construction (C): `atomos-output`'s `Summary::table` -- a row of more than a name and its value compiles only in a table begun with its columns' names (a `compile_fail` doc test and its compiling twin) |
| CLI-050 | MUST | C | Every exit is a variant of one `enum` of `atomos-cli`, the table of A.5; where several outcomes meet, the highest of 4, 3 and 1 wins. ~~Nothing else exits but `atomos-output`'s 141.~~ Struck 2026-12-28 (decision 0409): 141 is no exit status of atomos's (CLI-118). | sysexits(3)'s separation; Terraform, gh | construction (C): 26-clicontract (M3.42) |
| CLI-051 | MUST | C | The table is written once, in the code, and `atomos(1)`'s EXIT STATUS, the manual and the surface file are generated from it; a command's help says which codes it gives, never what they mean. **Amended 2026-12-28** (M14.64; the owner, D-20261227-1912-7): there is no `atomos(1)`; the manual and the surface file are generated from it. | GNU; clig | construction (C): 26-clicontract (M3.42) |
| CLI-052 | -- | -- | Withdrawn 2026-12-16 (Q-501): exit 3 for "nothing changed" was a non-zero success; 3 is "no verdict" alone. | -- | -- |

### C.7 Outcomes

A person in a hurry reads how something came out in one vocabulary,
wherever atomos says it: each claim of `atomos test` as its answer
arrives, each hardware claim of `cargo xtask machine`, a summary's rows
and title, the end of a step's line on the route. Each word has one
meaning, written once in `atomos_output` -- `Outcome` for a check,
`Concluded` for a run of checks, `StepOutcome` for a step -- from which
the lines are drawn and the [table at the end of this page](#outcomes-every-word)
is generated. The formats a run is written in keep their own words, as
their specifications or schemas say them: the test record's
(`not_asked`, `held_while_broken`, decision 0277), CTRF's (`passed`,
`skipped`, `other`), JUnit's and TAP's, the test daemons' answer lines
(`ok`, `elsewhere`, `unbuilt`), the hardware harness's records (`unmet`),
the timeline's and the build record's (`ran`, `unanswered`). Each is
mapped onto the vocabulary where it is read, by one total `match` --
`report::Answer::told`, `Given::told`, `Broken::told` and the record's
`record::Outcome::told` (JUnit's and TAP's reasons) in `atomos test`,
`hardware::record::Verdict::told` in the CI's driver and the harness's
own copy in its evidence -- so that an outcome a format adds cannot
reach a person through those maps unnamed: the match does not compile
until it says which word is read. A word a person reads is the
vocabulary's `Display`; a format's spelling is its `word()`.

A machine's status judges on a scale of its own -- fine, notice,
warning, unknown, fault ([decision
0302](../decisions/0302-what-a-machine-says-of-itself.md)) -- of a live
state rather than of a check asked; the table relates the two, and no
word of one is a word of the other: `failed` is never `fault`, and
`unknown` is the status's alone, a source that could not be read. The
scan says a finding nobody has rated `not rated` for the same reason
(decision 0075 as amended 2026-12-28), its formats keeping `unknown`.

A state another program says is said in what it means, its own word
beside it for the one who searches for it: systemd's
`failed` is "stopped with an error: ... (systemd: failed)", a service's
result `exit-code` "its process exited with an error, an exit code other
than nought (systemd: exit-code)", ZFS's `DEGRADED` "running without its
full redundancy: a device of it is missing or failing, and enough copies
remain to go on (ZFS: DEGRADED)". Each meaning is the source's own
documentation's sentence, shortened -- systemd 257's table of unit
states and `systemd.exec(5)`'s of service results, OpenZFS 2.3's
`zpoolconcepts(7)` -- and lives beside the word in the runtime
catalogue's table of the source's states (`atomos_catalogue::runtime`),
with the verdict and what to do; a service's results, which no check
judges, in a table of their meanings alone. A word a table does not
name is "a word atomos does not know", never guessed.

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-045 | MUST | C | Every outcome a person reads -- of a check, a run of checks or a step -- is a word of the one vocabulary (`atomos_output::Outcome`, `Concluded`, `StepOutcome`) with the meaning the table at the end of this page states; a format's own words are mapped onto it where they are read, by one total `match` each, and a word the mark alone does not say is written beside it (`- vault:sealed: not built: ...`). | decision 0028; decision 0277 §6; the clarity review, round 1 (S-6) | construction (C): the types and their total matches, which hold the maps named above -- a word written by hand outside them is held by review and the tests alone; run (P): `atomos-output`'s and `atomos-cli`'s tests; the table by `cargo xtask validate generated outcomes` |
| CLI-046 | MUST | C | One word, one sense: a word said of a check, a run and a step means one thing (`failed`: what rests on it does not hold), and no word of the vocabulary is a word of the status's verdicts; the scan's rating nobody gave is `not rated`. | decision 0028; decision 0302; the clarity review, round 6 (T6) | run (P): `atomos-output`'s `every_word_a_person_reads_names_one_sense_and_no_verdict`, `atomos-scan`'s rating test |
| CLI-047 | MUST | C | A step that asked another and got nothing it could use, while the command goes on without it and says so in its answer, ends `no answer after` its time, in the colour of a warning; `failed` and the colour of a failure stand only where the command fails with the step. | the clarity review, round 6 (O12); CONTRIBUTING §6b as amended 2026-12-28 | construction (C): `Route::ask`; run (P): `atomos-output`'s and `atomos dns why`'s tests |
| CLI-048 | MUST | C | A state another program says is shown in what it means, as its documentation defines it, its own word beside it (`(systemd: failed)`, `(ZFS: DEGRADED)`); a word the list does not name is said as a word atomos does not know, never guessed. | the clarity review, rounds 1 (S-3) and 12 (X5) | construction (C): `atomos_catalogue::runtime::Meant`, made by `States::of` and `results::Meanings::of`, a state's `meaning` a field every state has; run (P): its tests against systemd's and OpenZFS's documentation |

### C.8 Help and the manual

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-073 | MUST | C | The manual pages and the manual's command reference are generated from the grammar (decision 0071); no table of options is written by hand anywhere. **Amended 2026-12-24** (M3.46): there is no command reference written by hand beside them: the brain's page of the commands is gone. What a command is, does and takes is said once, in its help in the grammar (`atomos_cli::command_line`) and its examples (`atomos_cli::examples`), from which `--help`, its manual page `atomos-<command>(1)` (`atomos __manual`), its page of the manual's command reference (`atomos-manual-build`) and `surface.txt` (CLI-095) are made; a concept or a walk through a task is said once, in the manual's explanation and guide pages. **Amended 2026-12-28** (M14.64; the owner, D-20261227-1912-7): atomos has no manual pages, and `atomos __manual` is gone; `--help` is the help at a terminal, and it, the shell completion, the manual's command reference and `surface.txt` are what is made from the grammar. | decision 0071; D-20261223-0311; D-20261227-1912-7 | run (P): the manual's own tests -- every command people see has a page, every option and operand on it (`atomos-manual-build`'s `commands::missing`) |
| CLI-074 | MUST | C | British English, ASCII, the glossary's words, in help as in code. Confirmed 2026-12-27 by [decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md) point 6 (the owner, D-20261227-1936-3): every command speaks English whatever the session's language, its help and its messages untranslated; the means for every program in a terminal: a command-line session sets `LC_MESSAGES=C.UTF-8` and clears `LANGUAGE`, nothing else, its dates, numbers and sorting the person's (built by 04-commandlinelocale). | §1; §5d | review; the contract stage's language check; run (P): 04-commandlinelocale's claims on a running machine (an SSH login, `run0`'s session and the Console's shell: English messages, the person's formats) |

### C.9 Renames

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-080 | -- | -- | Withdrawn 2026-12-16 (Q-452, decision 0082): no former spelling is kept or translated before 1.0; a rename is plain. | -- | -- |
| CLI-081 | -- | -- | Withdrawn with CLI-080. | -- | -- |
| CLI-082 | MUST | C | A command or a flag has one name and no alias. A command word is taken only whole. A long name is taken by any prefix that names one flag alone, as GNU's getopt_long takes it, except a flag that confirms an irreversible act or lifts a safeguard -- `--yes`, and every flag of an irreversible tier -- which is taken only whole, as GNU's rm takes `--no-preserve-root`; everything atomos writes names every flag whole. | GNU getopt_long; GNU rm; the owner, 2026-12-23 (D-20261223-0659-4) | tree (P): aliases, and command words taken by a prefix; the long names' prefixes, `whole` and the transcript check that everything atomos writes names each flag whole by `atomos-arguments`' reader once 25-climove (M3.220) moves `atomos` onto it |

### C.10 One language with the configuration and the API

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-090 | MUST | C | ~~A noun is the configuration's block or the API's kind;~~ a flag that sets a field the YAML has carries the field's name kebab-cased; a value is in the rulebook's form. **Amended 2027-01-01** (climovefields, M3.220; simpler-r35): what a noun is, is CLI-175's alone, which took this rule's first clause in and widened it to a thing an app's window shows; one rule says it. | Q-331; API-200..209 | review |
| CLI-091 | MUST | C | An error is §6's, with its catalogue code once errors have codes, the same code the API's problem carries. | §6; API-502 | review |
| CLI-092 | MUST | C | The command line on a device (M9.14) is the one tree; what a place carries and shows of it is its image's (CLI-178). A verb that would make persistent local state outside configuration and runtime data is refused there; a person's own preferences and the machine's selections, which the window writes at the device too, are no such state. **Amended 2026-12-30** (D-20261229-2331): "the same tree" read as one tree, listed by what each place carries. | Q-354; D-20261229-2331 | run (P): with M9.14 |

### C.11 The surface is reviewed as a whole

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-095 | MUST | C | The whole surface -- every command, positional and flag with its short name, value name, type, default, environment variable and tier, and the exit table -- is written by the program from the model into [`surface.txt`](surface.txt) and checked in; a change to the surface is a change to that file, read in review as such. | builder; Q-501 | surface (P) for the commands, positionals and flags with their short names, value names, defaults and choices; the type from the model's kinds and `FromArgument`, and the variables, with 25-climove (M3.220), the tier (26-clicontract) and the exit table (M3.42) when each exists in the grammar |

The identifier CLI-095 is new: the review of 2026-12-16 gave the surface
the number CLI-090, which the standard of 2026-12-13 had given to the
language rule above, and an identifier names one rule.

### C.12 What the tree cannot see, and who holds it

Four rules are properties of a run, not of the grammar, and are held by
run tests of the blocks named, never by a row of the gaps list:

| Rule | Held by |
| --- | --- |
| A secret atomos made reaches only a terminal or a named file (CLI-044) | 15-clisecrets |
| A secret comes from a terminal, a named file or `-`, never by an implicit line protocol on standard input (CLI-026, CLI-030) | 15-clisecrets |
| A T2 act asks the typed name, and `--yes` carries it as `--yes=<NAME>` (CLI-056) | 26-clicontract |
| Every command's `--json` answer is one valid document of its published schema (CLI-041) | 26-clicontract |

Two departures stand outside the grammar and are named here rather than
in the gaps list: `atomos` reads `ATOMOS_ADMIN_KEY`, `ATOMOS_CACHE_SIZE`,
`ATOMOS_BUILD_VERSION` and `ATOMOS_TEST_CLOCK` from its environment with
no flag declared beside them (CLI-031, M3.41); and `atomos lock update`
exits 3 when nothing changed (`lock::UNCHANGED`), where the exit table,
adopted with Q-501, has a no-op exit 0 (CLI-052 withdrawn) -- M3.42 makes
it 0 with the exit enum.

### C.13 `cargo xtask`, the workspace's own tasks

`cargo xtask` -- the CI's driver and every task of the repository, decision
0200 -- follows this standard too (roadmap M3.221): its tree is declared as
data in `atomos_task_grammar`, a crate of its own beside the driver (decision
0200, amended 2026-12-31), read by `atomos-arguments`, and held by
the same checks, `atomos_conformance::command_line::CHECKS`, which every
program hands its tree and its own closed lists (`atomos_ci::task::standard`).
`atomos-manual-build`, which links the product's parts the driver does not,
reads the same tree: its commands are declared there, beside the others,
and the driver hands them on. The repository is its project: the object
every top-level verb works on. It departs from the standard in four
places: the verbs `doctor` and `format`, which the book's tree names
`status` and `tidy`, and two exits -- a wrong command line ends with 3
and a run that passed in part with 2, where A.5 has 2 and 3. The block
26-clicontract2 ends all four (the coordinator, 2027-01-01, R174-2).
No list excepts another: the tree test fails any other departure (the
coordinator's note of 2026-12-29). The tree is held in stage 2
(`affected`, whenever atomos-ci changes); every
`cargo xtask` line of `docs/` but its records, of `CONTRIBUTING.md`, the
README, `fuzz/README.md` and of every command's examples is one the tree
takes (the tests of `atomos_ci::task`, CLI-071), and every command of the
tree has its runner, which a test walks the tree for.

| Top-level verb | Changes state | Meaning |
| --- | --- | --- |
| `validate` | no | Alone, stage 1, the commit tier: the tree read and held to its rules, nothing compiled; `validate <what>` judges one thing of the tree |
| `test` | no | Alone, stage 2, the feature tier: compiled, and the tests of what changed; `test <stage>...` runs a stage of the CI alone, in no tier, as its stage runs it; `--record RUN --only TEST` runs a test of a run's record again, with `--condition ROW` under a row of the flakes stage's conditions; `--first` gives the change's first answer, the tests it affects nearest first, ended at the first red |
| `publish` | yes | Stage 3, the release tier: everything over the whole tree, the images booted |
| `build` | yes | `build <what>` writes what is generated from the tree: the golden files, the generated files, the derived files, the bindings, the manual, the release, the programs |
| `doctor` | no | Say every tool of `ci/tools.tsv` this host lacks (Q-318) |
| `setup` | yes | Alone, install what this host lacks and configure the fold's merge drivers; `setup corpus` lays the PDF corpus's files a gate reads offline |
| `format` | yes | Put the files the change touches, or those named, in the lint stage's form, then rustfmt them |

`validate`, `build` and `setup` hold the things they act on as commands
beneath, each named by its noun (`validate generated`, `build manual`,
`setup corpus`), as the coordinator ruled for M3.221 (2026-12-28):
a command that judges is `validate <what>`, one that writes something
generated from the tree is `build <what>`. CLI-001 holds -- nothing is
deeper than two words -- and CLI-002's list is closed as before; what the
book's grammar adds for them is that the word beneath such a verb is a
noun of the list (CLI-003), and the verb's meaning is the top-level
verb's, which says whether the command changes state (CLI-060). The book's
`atomos build` and `atomos validate` act on the project whole, and so do
`cargo xtask validate` and `setup` with nothing beneath named; `build` has
no whole, as the repository has no one thing to build. A command that
judges a thing that exists apart from the tree -- a release, a trend, a
history, a run, an adopted component, a manifest of Rust --
keeps the book's `verify` below its noun: `validate` is a check of the
project, `verify` of an existing thing (the part on verbs above).

`test <stage>` keeps the CI's stages as the words a person and the
coordination's scripts name them by -- `coverage`, `docbuild`, `effect`
and every other -- as `ci <stage>` named them: a stage named runs alone,
in no tier, kept under the tier the stage belongs to. The programs a stage
runs in its jobs are hidden commands (`__claims counted`, `__coverage`,
`__acceptance`, CLI-006), and the record of stage 1's runs is a noun,
`history`, with `show` and `add`. The bench's two measurements are
the nouns `scenario` and `budget`, each with `verify`, on the one table of
budgets, `ci/budgets.tsv`; the bench stage itself is `test bench`.

| Noun | What it names |
| --- | --- |
| `stage` | A stage of the pipeline, and the tiers that run it |
| `suite` | The tests a set of stages runs alike |
| `history` | A machine's history of the stages' times: `add` keeps a run's time, `show` says stage 1's bound, `verify` judges it as its runs were |
| `deadline` | The deadline a job is held to |
| `run` | The runs of the effect stage's parts |
| `evidence` | What a run keeps for a person to read, every secret withheld |
| `base` | The change's base, as the driver's one resolver says it |
| `fold` | A fold of a line of blocks: the merge of its files |
| `component` | Adopted code and the upstream releases it follows |
| `schedule` | The jobs a build machine's timers run |
| `units` | A scheduled job's systemd units, written for the place it runs on |
| `release` | Two releases' builds compared |
| `campaign` | The router's long-running fuzzing and mutation jobs: `prune` strikes the survivors of code that is gone from their table; their runs are judged by the upstream watch, as every scheduled job's |
| `trace`, `animation`, `latency`, `frame` | The desktop's fluidity harness: a trace, and what it is judged by |
| `machine` | A machine under test and its hardware's claims |
| `compositor` | The compositor of a machine under test, started headless and held to the render node it draws on |
| `trend` | A machine's records of its claims, held against another desktop's |
| `scenario`, `budget` | A scenario of the bench, and a budget of `ci/budgets.tsv` measured alone |
| `layout` | The repository's layout and its move |
| `manual`, `site`, `oracle`, `protocol`, `corpus`, `compliance`, `rust-release`, `sysroot`, `intrusion-rules` | What `atomos-manual-build` pins and verifies: the manual's pictures, the website's claims, the oracles' packages, the Wayland protocols, the PDF engine's corpus, the BSI's compendium, a release of Rust by its signed manifest, the sysroot the programs link against, and the ET Open rule set the intrusion detection's tests read |
| `landing` | A tree moved onto develop: `landing verify` says whether runs prove it for the landing's tier (decision 0424) |

| Thing held | Beneath |
| --- | --- |
| `derived`, `generated`, `golden`, `features`, `fold`, `layout`, `schedule`, `times`, `manual`, `compliance`, `sysroot`, `declaration` | `validate` |
| `binding`, `branch`, `corpus`, `coverage-gaps`, `derived`, `desktop`, `features`, `generated`, `golden`, `layout`, `manual`, `oracles`, `part-times`, `programs`, `release`, `seeds`, `site`, `synthetic`, `sysroot`, `unicode`, `units` | `build` |
| `corpus` | `setup` |

Beside the book's verbs, `cargo xtask` has four of its own below a noun,
each a row of its own list:

| Verb | Changes state | Meaning |
| --- | --- | --- |
| `run` | yes | Start a job now, as its timer would |
| `install` | yes | Put a definition in place on this host: the schedule's units |
| `merge` | yes | Merge the two sides of a fold's file |
| `restart` | yes | Restart a machine under test |

The book's `update` keeps its one meaning, moving what is pinned to the
newest upstream allows (`oracle update`, `protocol update`, `site update`,
`manual update`, `corpus update`, `compliance update`); writing again from
the tree what a program of the tree writes is `build`.

An operand names one of the kinds `STAGE`, `HISTORY`, `TRACE`, `CRATE`,
`GENERATOR`, `CLAIM`, `TOPIC`, `TARGET`, `RUN`, `JOB`, `COMMIT`, `CHECK`,
`FILE`, `MANIFEST` and `ROW`, or the pair `FROM TO` (CLI-021); the commands no person types begin with `__` and are hidden
(CLI-006): they keep the operands of the scripts that call them, but
where a script handed words by their place that are no object of the
command, each is now an option by its name: `__deadlines`'s five
(`--history`, `--tier`, `--floor`, `--unmeasured`, `--counted`), and of
`validate times` its history, its tier and its tree (`--history`,
`--tier`, `--tree`), and its two files, the run's records and the
phases' history (`--records`, `--phases`), which go together. The common
flags it has are `-v/--verbose`, `--json` -- answered by `stage list` and
`doctor`, refused by every other command until M3.19 -- `-n/--dry-run` and
`-o/--output`; `--yes`, `--project` and `--machine` are `atomos`'s, for a
project and its machines the repository is not. CLI-082 is held for it by
construction: the model has no alias, and the reader takes a command word
only whole. Its exit codes stay decision 0424's -- 3 for a usage error, 2
for a run whose every failure was classified, 4 for one in which a check
did not run -- until 26-clicontract's exit enum turns them to the table
above (roadmap M3.221 names their readers). A former spelling is refused as any word the tree does not
know: before 1.0 nothing is read or warned of as former (decision 0082).

| Kind | Words of `cargo xtask`'s names beside the vocabulary above |
| --- | --- |
| word | `acceptance`, `accepted`, `adopted`, `advisories`, `affected`, `after`, `again`, `ancestor`, `animation`, `app`, `archive`, `atomos`, `attention`, `bad`, `base`, `baseline`, `before`, `began`, `binding`, `bisect`, `bond`, `bound`, `branch`, `budget`, `buffer`, `bus`, `by`, `campaign`, `candidate`, `ceiling`, `checkout`, `checksums`, `claims`, `commit`, `compliance`, `component`, `compositor`, `condition`, `conservation`, `continuous`, `control`, `corpus`, `counted`, `cycles`, `date`, `deadline`, `deadlines`, `declaration`, `delays`, `derived`, `descriptors`, `desktop`, `develop`, `draft`, `driver`, `drop`, `duration`, `elapsed`, `end`, `ended`, `enter`, `environment`, `evidence`, `feature`, `features`, `files`, `first`, `flakes`, `floor`, `fold`, `format`, `frame`, `gaps`, `gating`, `generated`, `going`, `golden`, `good`, `group`, `groups`, `harness`, `held`, `history`, `home`, `host`, `hosts`, `ignored`, `import`, `impressum`, `input`, `ins`, `into`, `intrusion`, `job`, `jobs`, `jobserver`, `kind`, `known`, `laid`, `landing`, `latency`, `lay`, `layout`, `measured`, `measurements`, `merge`, `message`, `messages`, `mutation`, `name`, `network`, `onto`, `oracle`, `oracles`, `ours`, `overdue`, `package`, `pages`, `part`, `parts`, `phases`, `ports`, `processors`, `program`, `programs`, `protocol`, `ran`, `reason`, `recorded`, `records`, `reference`, `refresh`, `release`, `repository`, `request`, `restart`, `result`, `results`, `revision`, `rollback`, `room`, `rounds`, `rules`, `runner`, `rust`, `samples`, `scale`, `scenario`, `schedule`, `scope`, `seconds`, `seed`, `seeds`, `select`, `settled`, `setup`, `shares`, `shell`, `signature`, `site`, `slack`, `spool`, `stage`, `stale`, `store`, `strict`, `structure`, `suite`, `suites`, `synthetic`, `sysroot`, `target`, `targets`, `temporary`, `tested`, `tests`, `theirs`, `tier`, `times`, `timings`, `trace`, `tracefs`, `tree`, `trend`, `trigger`, `umask`, `unchanged`, `unicode`, `units`, `unjudged`, `unmeasured`, `upstream`, `url`, `verdict`, `warm`, `within`, `workspace`, `yield`, `zone` |

## Annex: atomos's bindings

How atomos's own programs meet Part A. Part A names none of these, so
that another project can follow it with its own.

- **One reader of command lines, `atomos-arguments`** (D-20261223-0659-4):
  the model -- `Program` with its tree, its usage status (`Program::usage`)
  and its exit table (`Program::exits`); a flag's `Abbreviation::Whole`,
  its `Heading::Development`, its typed reading `FromArgument` and
  argmatch -- from which the reader (CLI-113), the help (CLI-121,
  CLI-132), the completion -- the atomos Shell's on an image; bash's,
  zsh's and fish's on the Debian host (CLI-129) -- and the surface
  (CLI-124) are written. The family a program declares (`Program::family`),
  with it the reader's `-h` and its built-in help texts by family
  (CLI-121, CLI-132), and the program entry -- the signals' default
  actions, SIGPIPE's from the first instruction, the signal raised again
  after cleaning up (CLI-118) -- are 03-everyprogramstandard's.
- **One writer, `atomos-output`** (CONTRIBUTING §6b): the answer on
  standard output and everything else on standard error (CLI-040), the
  route and its progress (CLI-126), colour by CLI-043's conditions, and
  another's text escaped (CLI-128). `atomos-commands-common` is the
  compatible family's writer alone, for its reference's forms (B4).
- **One version helper, `atomos-version`** (decision 0068): every own
  program's `--version` (CLI-122).
- **The exit table** of A.5 is every own program's (CLI-117); a
  compatible program declares its reference's in its model.
- **The one shape of `--json`.** Every own program's document is one
  envelope, CLI-041's, below. `atomos-output`'s `envelope` module writes
  `{"result", "findings"}` today (roadmap M3.19), which is not CLI-041's
  shape: which of the two is the one, and the other's removal, is
  05-clijson's, which builds JSON Lines (CLI-115) beside it.

| Id | Level | Scope | Rule | Source | Check |
| --- | --- | --- | --- | --- | --- |
| CLI-041 | MUST | B1, B2, B3 of atomos's | Under `--json` every command answers one document, `{"command", "result", "warnings", "notices"}` or `{"command", "problem": {"code", "title", "detail", "location"}}`, the exit code unchanged; names and values as the API standard's; a warning by its catalogue identifier; the schema of each `result` generated from its Rust type and published. Before 1.0 the document has no version member. Every own program answers in this one shape (decision 0409), and a compatible program's `--json` extension too (CLI-164). | M3.19; API standard | run (P): 26-clicontract; 05-clijson |

## Where this standard departs from its sources

- **Kept against a source, on the owner's adopted Q-501:** no `--quiet`
  and no `--color` in an own program (CLI-111, CLI-112), though GNU's
  table, systemd, cargo and clig have them -- one switch for detail, and
  colour by the person's and the job's variables; `NO_COLOR` wins over
  `FORCE_COLOR` (CLI-043), where force-color.org's sample lets the job's
  variable win; one envelope for every own program's `--json` (CLI-041).
- **Decided here** (decision 0409): a compatible program's `--version`
  names atomos as its package (CLI-165); a status tool's "not found"
  exits 1, as a failure, with no sixth class (CLI-153); names are whole
  words with no length rule (CLI-100), where POSIX's guideline 1 asks for
  two to nine characters; the help of an option is a capitalised phrase
  with no full stop (CLI-132); no manual page, the help being `--help`
  and the reference on the web (CLI-130, the owner's D-20261227-1912-7),
  where man-pages(7) and GNU expect one; an own program's `--version`
  keeps decision 0068's line (CLI-122), which puts the build after the
  version, where GNU's 4.8.1 wants the version after the last space.
- **The owner's, against the industry's mixed practice:** English,
  without a catalogue, for every program's messages (CLI-120,
  D-20261227-1936-3), where GNU's programs translate. A compatible
  program keeps its reference's behaviour by the person's locale in
  sorting, numbers and dates, its messages alone English (CLI-120,
  CLI-160, the coordinator's ruling of 2026-12-28): the line "no
  locale-dependent output for a command" (2026-12-27 20:28) was the
  coordinator's for the language of messages, and a GNU-compatible
  `sort` or `ls` that ignored `LC_COLLATE` or `LC_TIME` would differ from
  GNU's; the oracle compares under `LC_ALL=C` and under `de_DE.UTF-8`.
- **The study's verbs renamed** to keep one word one meaning (B1): `archive
  test` and a disk's `test` are `verify`, `metadata remove --personal` is
  `metadata delete`, `pdf text` is `read`, `qr write` is `create`,
  `scanner scan` is `read`, and a disk's speed is `benchmark` -- the ruled
  tree's words where the vocabulary of 2026-12-28 had `unset` and
  `measure` (the coordinator's ruling of 2026-12-31 05:43).
- **Withdrawn:** the exit statuses 130 and 141 (A.5, CLI-118), which a
  program must not fake -- a departure from the table of the review the
  owner adopted (Q-501), in the mechanism alone: a shell still says 130
  and 141, and only a caller that is no shell sees the signal; `-h` leaving (CLI-075), which GNU does not ask.
- **atomos's own, ahead of the sources:** the tree test with breakers,
  the gaps list that only shrinks, the golden surface (CLI-124), every
  documented command line parsed (CLI-071), the typed name of what is lost
  (CLI-056), secrets never in arguments or variables (CLI-030), "no
  verdict" apart from "failed" and "does not hold" (A.5), another's text
  escaped before a terminal (CLI-128).

## The review checklist

What no check holds yet, asked of every change to a program's command
line:

1. Which family is the program, and does it follow Part A and its
   family's part? A compatible program: is each departure one of
   CLI-161's, declared?
2. Is the verb a row of the vocabulary (B1), with this suite named, and
   the noun the configuration's or the API's word for the thing?
3. Does a flag change the effect (CLI-005)? Then it is a command.
4. Is the operand what the command acts on (CLI-103, CLI-104; for
   `atomos` CLI-020)?
5. Is the confirmation's tier right (CLI-056), and does `--dry-run` say
   the whole effect?
6. Does every error say where, what and what to do (CLI-123), and exit
   with its class's status (CLI-117)?
7. Are the examples the ones a person types?
8. Is the surface file's diff the change meant, and the roadmap row
   honest?
9. Does the change add a function to an app's window? Then it adds the
   function's command and its row of [the parity table](parity.md), or
   the row's reason why no command makes sense (decision 0409; CONTRIBUTING
   §10).
10. Is every word the ruled tree's -- the command in its area (CLI-178), a
    noun a thing (CLI-175), the verb the one of its act (CLI-180) -- or
    argued as a new row of [The tree, as ruled](#c4-the-tree-as-ruled)?

<!-- @generated by `cargo xtask build generated outcomes` from atomos_output's vocabulary of outcomes, from here to the end; never edited by hand. -->

## Outcomes: every word

Each word a person reads of how something came out, its mark and what it means. A word said in two tables is said in one sense.

### How a check came out

| Word | Mark | Fails the run | What it means |
| --- | --- | --- | --- |
| `held` | `✓` | no | It was asked, and what it claims holds. |
| `failed` | `✗` | yes | It did not come out as it must: a check's claim does not hold; a run holds an outcome that fails it -- failed, held while broken, not mended or not judged; or a step could not do its work, and the command stops there and says why. |
| `held while broken` | `✗` | yes | It held while its breaker broke it, which proves nothing: the claim is not shown able to fail. |
| `not mended` | `✗` | yes | Its breaker broke it, as it should, and it did not hold again once the breaker mended what it broke. |
| `not judged` | `✗` | yes | It was to be asked, and what came before it left the machine unfit to judge it: no pass, and the run fails. |
| `not asked` | `?` | no | It was to be asked and nobody asked it, and why: a gap of the run, never a pass. |
| `invalid` | `?` | no | It was measured, and the measurement cannot be trusted -- events lost, a clock's error too large: it says nothing of the machine and is made again. |
| `undecided` | `?` | no | It was measured, and its samples decide its bound neither way at the confidence it is held to: it is made again, and the runs are judged together. |
| `not built` | `-` | no | It is about what atomos does not build yet, and why. |
| `not breakable` | `-` | no | Nothing breaks it yet, and why: it is not shown able to fail. |
| `not applicable` | `-` | no | What it needs is not there now -- a machine on mains power for a battery's drain -- so it was not asked: neither held nor failed. |
| `recorded` | `-` | no | It was measured and kept for the trend, with no bound to hold it to yet. |

### How a run of checks concluded

| Its summary's title says | What it means |
| --- | --- |
| `Test passed` | The run holds no outcome that fails it: each check held, or came out as a gap its summary lists -- not asked, invalid, undecided, not built, not breakable, not applicable or recorded. |
| `Test FAILED` | It did not come out as it must: a check's claim does not hold; a run holds an outcome that fails it -- failed, held while broken, not mended or not judged; or a step could not do its work, and the command stops there and says why. |

### How a step of a route ended

| Its line says | The timeline and the build record say | What it means |
| --- | --- | --- |
| `✓` and the time it took | `ran` | The step did its work; its line says the time it took. |
| `✓` and `cached` | `cached` | The step's result was kept from an earlier run, and nothing was redone. |
| `no answer after` the time it took | `unanswered` | The step asked another -- a resolver, a server, a feed -- and got nothing it could use; the command goes on without it, and its answer says what it lacks. |
| `failed after` the time it took | `failed` | It did not come out as it must: a check's claim does not hold; a run holds an outcome that fails it -- failed, held while broken, not mended or not judged; or a step could not do its work, and the command stops there and says why. |

### Another scale: how a machine stands

The verdicts of a machine's status ([decision 0302](../decisions/0302-what-a-machine-says-of-itself.md)) judge a machine's live state, never a check asked: no word above is one of them.

| Verdict | What it means |
| --- | --- |
| `fine` | As wanted: within every expectation. |
| `notice` | Worth knowing, no risk now: an update staged for the next start, a recommendation. |
| `warning` | A risk or a degradation, to be acted on within days: redundancy lost, a backup late, a certificate expiring. |
| `unknown` | Not assessable: the source could not be read, or what was read is older than its bound. |
| `fault` | What should hold does not: a service lost, data at risk, integrity broken; to be acted on now. |
