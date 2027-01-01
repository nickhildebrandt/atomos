# 0285 -- The command-line standard, written and held by the grammar

**Date:** 2026-12-22 · **Status:** amended 2026-12-31 by 0457 (the verb
vocabulary's effect: six words, a verb's effect the floor of a command's,
raised by its flags and keys), 2026-12-28 by 0409 (the standard every
program's: Parts A, B and C, a scope on every rule; the exit statuses 130
and 141 and CLI-075's sentence on `-h` withdrawn);
accepted 2026-12-22 at the
coordinator's intake (the standardscli block; R12-3); amended 2026-12-24
(D-20261223-0659-4, roadmap M3.219): CLI-082 rewritten after GNU's
getopt_long, and the rules that named clap name `atomos-arguments`' model;
amended 2026-12-26 (roadmap M3.43, M3.113): the verb `confirm` in place of
`acknowledge`, and the recovery key's blank sheet a flag of the commands
that show its words; amended 2026-12-29 (roadmap M3.221): a top-level verb
may hold the project's things by their nouns;
amended 2026-12-30 (D-20261229-2331, roadmap
M3.371): the command line's tree written ·
**Amends:**
[0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md)'s `install`
clause: `--yes=<machine>` (CLI-056);
[0071](0071-the-command-reference-from-the-grammar.md): the grammar is
`atomos_cli::command_line`, and the library holds the whole run;
[0060](0060-the-administrators-keys.md)'s blank sheet: `--blank-sheet-output
<file>` of the commands that show a recovery key's words, in place of
`admin recovery-key --blank-sheet <file>` (roadmap M3.43) ·
**Paragraphs:** §5d "A crate" rule 4,
§6b, §10 · roadmap M3.39, M3.40 · **Relates:** Q-422, Q-501, Q-452, decision 0028,
decision 0071, decision 0082, decision 0133, decision 0259, decision 0279 (draft) ·
**Amended by:** [0302](0302-what-a-machine-says-of-itself.md) (proposed: `status` in, `doctor` out of the top-level list);
[0409](0409-what-a-window-can-do-a-command-can-do.md) (every program's standard: Parts A, B and C; 130, 141 and `-h`);
[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md) (the verb vocabulary's effect, six words, a verb's the floor)

> **Amended 2026-12-31** by [decision 0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
> (the owner's D-20261231-1818: every action declared once, serving menu,
> shortcut, command and tool alike; the coordinator's ruling Q2 of
> 2026-12-31 19:2x on the study 00-aiinterface), amending the book as 0409
> amended it: the one verb vocabulary (B1) gains a column, the verb's
> **effect**, one of six words -- `reads`, `changes`, `destroys`, `sends`,
> `grants`, `pays` -- derived from what the verb means and kept once, in
> the commands' model that every face reads (`--help --json`, help,
> completion, the AI interface), never a second time beside it. A verb's
> effect is the floor of its commands': a flag or a key that raises it
> declares so on itself (`--force` overwriting, a sync's `--delete`:
> `destroys`); a command that reaches any network destination is at least
> `sends`; one whose change sets up a later send or run -- a forwarding
> rule, an autostart, a shell's start file, a hook, a key, a proxy, a
> search engine, an AI client's own configuration -- is `grants`. A
> person asked to confirm a command is shown its exact argv with its
> operands resolved, never a dry run's text: many programs have none, and
> its words are the program's (the study's second correction). CLI-060's
> `--dry-run` is unchanged. The column and the model's fields are built by
> 00-clidescribe (roadmap M3.410).

> **Amended 2026-12-28** by [decision 0409](0409-what-a-window-can-do-a-command-can-do.md)
> (the owner, 2026-12-27 15:26, D-20261227-1526-25: the commands follow
> our standard, which follows the industry's): the book is the standard of
> every program atomos makes, not of `atomos` alone. Part A holds for every
> program, Part B for its family -- command suites, utilities on files,
> status tools, compatible programs -- and Part C for `atomos`; every rule
> has a scope, and no identifier is renumbered: a rule made wider is a new
> one from CLI-100 upward. The exit statuses 130 and 141 are withdrawn as
> statuses (CLI-118: a program ends by the signal itself), and so is
> CLI-075's sentence that `-h` leaves. The verbs are one vocabulary of every
> suite (B1), `atomos`'s its rows that name it; the tree test of point 2
> reads them so. Point 3's gaps list, point 4's surface and point 5's
> parsed lines are held for every program once 03-everyprogramstandard
> reads every program's model.

> **Amended 2026-12-23** by [decision 0302](0302-what-a-machine-says-of-itself.md)
> (proposed; the owner, voice, 2026-12-23 03:43, D-20261223-0343): the record
> the details below wait for is written. CLI-002's top-level list gains
> `status` and loses `doctor`; the table in docs/cli/standard.md is held to
> the grammar, so it changes with the code -- `status` with roadmap M17.46,
> `doctor`'s removal with M17.53.

> **Amended 2026-12-24** (the owner's decision of 2026-12-23 06:59,
> D-20261223-0659-4: one way to read options in all of atomos, GNU's;
> built by roadmap M3.219): CLI-082 is rewritten. A command word is taken
> only whole; a long option is taken by any unambiguous prefix, as GNU's
> getopt_long takes it; a `whole` flag -- one that confirms an
> irreversible act or lifts a safeguard -- is taken only whole. The rules
> that named clap -- CLI-021, CLI-027, CLI-031, CLI-035, CLI-070, CLI-072,
> CLI-075 and CLI-095 -- name the model of `atomos-arguments` instead.
> Their checks move with `atomos` onto that model in roadmap M3.220
> (25-climove); until then the tree test reads clap's grammar, as below.

> **Amended 2026-12-24** (roadmap M3.46, the block clireference): `docs/cli.md`
> is not rewritten as `docs/cli/README.md` -- it is gone. The command
> reference is the grammar's alone, as CLI-073 now says: `--help`, the
> manual pages, the manual's generated command pages and `surface.txt`;
> its concepts are the manual's explanation pages, and its links point
> there. The sentence on `docs/cli/README.md` below is the plan of its day.

> **Amended 2026-12-26** (the keynoun block, roadmap M3.43; M3.113, the
> owner's word of 2026-12-20 23:12): the verb table's `acknowledge` is
> `confirm`. The owner renamed the word for a use of the recovery key
> before this record wrote its table: a second, independently admitted
> administrator *confirms* a use, and `acknowledge` means only the
> configuration's -- a finding the configuration knows it raises. A table
> accepted at intake does not overrule the owner's word, so the row is
> `confirm`, "record a person's signed confirmation that something that
> happened was right", and the command is `atomos admin confirm`. And
> [decision 0060](0060-the-administrators-keys.md)'s blank sheet is no
> act of its own: `--blank-sheet-output <file>`, one definition (CLI-035),
> of each command that shows a recovery key's words writes it before them.

> **Amended 2026-12-29** (roadmap M3.221, the block toolsgrammar2; the
> coordinator's ruling on its review, finding 6): a top-level verb of
> CLI-002 may *hold* the things of the project it acts on, each a command
> beneath it named by its noun -- `cargo xtask build manual`, `cargo xtask
> validate generated` -- and may run alone over the whole project, as
> `cargo xtask validate` runs stage 1 (`atomos-arguments`' `alone`,
> REQ-ARG-3). Beneath such a verb a word is a noun of CLI-003's list, and
> the verb is the top-level verb's: `build manual` builds the manual, as
> `manual build` would, and no third word is asked for. The standard's
> checks read a program's holding verbs from its `Standard`
> (`atomos_conformance::command_line::Standard::holding`), an empty list
> for `atomos` and `build` and `validate` for `cargo xtask`; a command
> that judges the tree is `validate <what>`, one that writes what is
> generated from it `build <what>`, and a thing that exists apart from
> the tree keeps its noun and the book's `verify` (docs/cli/standard.md,
> "cargo xtask"). The reason: the ruled names of 2026-12-28 for `cargo
> xtask` are of this form, and the verb-noun table read literally refuses
> them; a model of the form, one list and its tests, says it once where
> some forty rows of gaps would have excepted it command by command.

> **Amended 2026-12-30** (the coordinator's ruling D-20261229-2331, under
> the owner's delegation of 2026-12-29 21:52 -- no heap of commands, one
> simple and understandable command line, its structure and spelling left
> to the coordinator; with D-20261229-2312-7, D-20261229-2312-8,
> D-20261229-2306-2, the rulings of 2026-12-29 23:31 and 23:52 on the
> noun `disk`, D-20261229-2353, D-20261229-2358-4, D-20261230-0028 and
> D-20261230-0533, each told to the owner, who may object; the study
> clistructure; roadmap M3.371): **the command line's tree is written.**
> The lists were closed, but no rule said when a word may enter them, and
> the queued blocks planned 53 top-level words, 27 program names of
> atomos's own beside `atomos` and up to nine commands for one act. Eight
> rules hold the tree now, in the standard's part "The tree, as ruled":
> R1 one name, CLI-174; R2 one grammar, CLI-001 and CLI-010 as they stand;
> R3 a noun names a thing, CLI-175; R4 values are preferences, CLI-176;
> R5 one live view, CLI-177; R6 areas, listed as usable and as carried,
> and `--help --json`, CLI-178; R7 a wrong word answered with the nearest
> names, never aliased, CLI-179; R8 one verb for one act, CLI-180. Their
> ids follow the command-parity record's CLI-100 to CLI-173, which is
> handed and not on this tree, so that neither takes the other's. The
> top-level list ruled is sixteen verbs -- `init`, `format`, `validate`,
> `diff`, `build`, `test`, `run`, `scan`, `publish`, `install`, `set`,
> `status`, `logs`, `login`, `update`, `completion` (`set` confirmed by
> the coordinator on 2026-12-30); `approve` leaves with
> 01-onepermbrake (D-20261227-1912), `doctor` with M17.53, the top-level
> `restore` with M3.41 (`backup restore`, `backup accept`). The apps'
> commands are `atomos <noun>`, each its app's own program, which `atomos`
> reaches by replacing itself with it (CONTRIBUTING §15.21); trash-cli's
> names are not shipped; `atomos drive` is the drive service's command, and
> every disk of a machine, sticks included, is the one noun `disk`, a
> person's verbs and the machine's never the same; the command-parity
> record, handed and not on this tree, is amended so where it lands (its
> point 6: these names; its point 7: a command reached as `atomos <noun>`,
> not laid in `/usr/bin`). Every image carries the
> root `atomos`; the Project and Fleet areas, `login` and `status`'s `-m`
> and `-p` are a program of their own, carried by configuration
> (D-20261230-0533; [decision 0302](0302-what-a-machine-says-of-itself.md)
> as amended the same day). `publish` hands a version of the project to its
> machines, through the plane where there is one (D-20261229-2152-3,
> D-20261229-1913); how it reaches a machine where there is none -- over
> SSH (D-20261230-0028) or by a receiver of atomos's own -- is open, the
> owner's question sshc-1, and 05-updatehandin waits for it; `update`
> keeps one sense everywhere, the newest version allowed for this
> installation, and on a machine takes a signed release from a file,
> `--release <FILE>` (D-20261229-2358-4; `--from` is no noun, CLI-025;
> the word confirmed by the coordinator, 2026-12-30). CLI-092 reads "the same tree" as
> one tree, listed by what each place carries; the model is the one source
> of `--help`, completion and the manual's command reference.
> **What the tree test holds stays the grammar.** The book's tables
> `Top-level verb`, `Noun`, `Verb` and `Kind` are held equal to the tree
> test's constants and the grammar to them (point 2), so the ruled words
> stand in tables of their own, and each enters the held tables, the
> constants and the end of its gap rows in the commit of the block that
> builds its command -- the block each ruled row names in its last column
> (format: 03-yamlformat; status: 04-machinecli; the nouns of the disk:
> 05-diskacts and 07-diskcommand; and so on, row by row). The gaps list
> gains no row (Q-501). The words the briefs left open are spelt there;
> three the coordinator confirmed on 2026-12-30 (decisions-r31 N1): the
> purge of a removed disk is `disk wipe`, the project's own fields are
> written by a sixteenth top-level verb, `set`, and `update`'s file is
> named by `--release`.

> **Note 2026-12-30** (moveremoval; the owner's D-20261227-1930 and
> D-20261227-2253): the verb `promote` the Decision below plans for sites
> (M5.30) names no act the owner decided. Between sites, where a majority
> remains, what replicates itself moves to the majority by itself; a
> workload on ordinary storage, and every site's own workload, starts
> elsewhere only after one administrator declares its site out of service,
> which
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
> calls `atomos site out-of-service` (and its return `atomos site
> in-service`) and the tree as ruled spells `site evacuate` (CLI-180). The
> command, and the verb's row argued for it, are the block sitestart's.

## Context

The owner asked on 2026-12-13 for one uniform command line, by a written
standard and a check in CI ([Q-422](../QUESTIONS.md)), and on 2026-12-16
adopted the review that completes it "as proposed", the enforcement first
([Q-501](../QUESTIONS.md)). Neither the standard nor its check existed on
`develop` six days later: the records cited `docs/cli/standard.md`, which
no commit had written, and roadmap rows M3.39 and M3.40 stood at 0 %.

Measured on `develop` (`73472ece6`, the architecture review's fifth round):
40 commands, 150 flag declarations under 68 long names, 24 of the 28 names
used on more than one command with help texts that differ, the project
named in five ways, ten commands with hidden positionals and a usage line
written by hand, `--json` on two commands as a flag of their own. And the
grammar's tests read help as data: `tests/says.rs` found the commands by
scraping `--help`, with a floor of ten.

## Decision

1. **The book.** [`docs/cli/standard.md`](../cli/standard.md) is the
   standard: each rule with a stable identifier, `CLI-<n>`, its level, its
   source and its check with the check's class (decision 0279, draft, §1
   and §2); the closed lists -- top-level verbs, nouns, verbs, the objects
   a positional names and their ordered pair, the vocabulary every name is
   made of, the common flags -- as tables; the exit-code table;
   the review checklist for what no check holds. The identifiers continue
   the review's; a withdrawn rule keeps its row.
2. **The tree test.** `atomos_cli::command_line::standard` holds the
   book's lists as constants and its mechanical rules as `Check`s over the
   grammar, `atomos_cli::command_line::command()`: thirteen checks over
   eighteen rules. Each check declares the rules it verifies (its
   `verifies`, the trace decision 0259 writes `Verifies:` on every test,
   which the tests here carry too) and its class --
   positive, a property of the whole tree, or for CLI-030 a security
   invariant with its reason -- and the grammars that break it, each with
   every departure it must find there and no other; a test proves every
   check on them and on one grammar that keeps every rule. A second test
   holds the book's tables and the constants equal, and the book's `tree`
   rules exactly the checks' rules, with their class.
3. **The gaps list.** `ci/cli-standard-gaps.tsv` names every departure of
   today's grammar, in decision 0279's debt-row form; the tree test fails
   a departure not listed and a row no departure needs, so the list only
   shrinks.
4. **The surface file.** `docs/cli/surface.txt`, every command, positional
   and flag with its form, written from the grammar and held by a golden
   test (`ATOMOS_BLESS=1` writes it), so that a change to the command line
   is a diff of that file and two branches changing one command meet there.
5. **Every command line shown is parsed.** Every `$ atomos ...` line of
   `docs/` (the records of decisions, measurements and plans aside), of the
   manual and of every command's help is read as a shell reads it and
   parsed by the grammar (`tests/documented.rs`); the README's commands are
   read by the same reader (`tests/readme.rs`); `tests/says.rs` walks the
   grammar for its commands.
6. **The program's run is the library's.** `src/main.rs` parses and hands
   over to `atomos_cli::program::run`; the command modules are the
   library's, the grammar is `atomos_cli::command_line`. §5d's rule 4 of
   "A crate" says so for a command-line tool, ahead of the program shape
   (M3.85).

**Details decided here.** `doctor` is a top-level verb (Q-318 names
`atomos doctor`) -- **changed 2026-12-23** (Nick, voice, 03:43,
D-20261223-0343): `atomos doctor` becomes a part of `atomos status`, so
`doctor` stays a verb only until the studies corecommands and statusview
write that record. `restore` is the verb of the noun `backup` (`backup
restore`, `backup accept`), as the adopted review's details have it.
`installer` is a noun (decision 0133), and `image` is none. `check` is no
verb: `vault check` becomes `vault verify`, `settings check` becomes
`validate --settings`. A positional names its object from a closed list of
twelve, and two positionals are the one ordered pair `<FROM> <TO>`. A
name's words come from a closed vocabulary -- words, five acronyms and
`admin` -- so that CLI-004 is a property of every name and a new word is
a change review reads against the glossary and CLI-028 and CLI-029
(no negation, no unit), which no list of forbidden words could hold. A
verb no table has counts as changing state, and so must rehearse, until
it has its row. `promote` and `replace` (M5.30) and the nouns `site` and
`machine` come with the blocks that build their commands. The surface rule is CLI-095: the review's CLI-090 collided with
the 2026-12-13 language rule of that number. CLI-031 is a construction of
M3.41's: clap's `env` feature is off, so no variable can be declared
beside its flag yet. `docs/cli.md` stays where it is until M3.46
rewrites it from real runs as `docs/cli/README.md`: moving it now would
change some seventy links for a page about to be rewritten.

## Alternatives not taken

- **A text lint in stage 1** (M3.40's "`lint` check", the review's "no
  `override_usage`, no `hide = true`, no `alias`" over the sources). The
  owner, 2026-12-22: no check that something is not written. Each such
  rule is a property of the built grammar the tree test reads: a hidden
  positional, an alias, a prefix the parser takes.
- **The book generated from the constants, or the constants read from the
  book at run time.** Generated prose loses the reasons; a book read by
  the program puts a Markdown parser into it. Both are written, and a test
  holds them equal.
- **Lists of forbidden words** (negations, units, secrets) as positive
  checks. A list of what must not appear is a symptom scan; the
  vocabulary states what a name is made of. CLI-030 alone keeps such a
  list, declared a security invariant with its reason: a value on the
  command line is readable by every user from `/proc/<pid>/cmdline`.
- **A gaps row per rule, not per place.** One row for "no command takes
  `--dry-run`" would have to grow back into rows as each command is
  mended; a row per place shrinks with each.
- **Moving `docs/cli.md` under `docs/cli/` now** (M3.39): above.

## Consequences

- Every block that adds or changes a command meets the tree test: a
  departure is mended, or the review reads a new row.
- 15-clisecrets, 26-clicontract, 27-clilayers and 29-findingsmodel cite
  these identifiers and take the rows they mend out of the list; the four
  rules of a run (CLI-026/030, CLI-041, CLI-044, CLI-056) are theirs to
  hold by run tests.
- 01-standardsregistry reads each check's declared rules and class; until
  it lands, the book's check column is the registry.
