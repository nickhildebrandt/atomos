# The atomos command-line standard

One written standard for the `atomos` command line, modelled on the
command lines of renowned projects (cargo, git, gh, kubectl,
systemctl) and on the written guidelines behind them: the Command Line
Interface Guidelines (clig.dev), POSIX.1-2024's Utility Syntax Guidelines
(XBD 12.2), the GNU Coding Standards on `--help` and `--version`,
no-color.org and force-color.org, and the XDG Base Directory
Specification. The owner asked for it on 2026-12-13
([Q-422](../QUESTIONS.md): one uniform command line, a written standard and
a check in CI, `admin` the one abbreviation, every irreversible act
confirmed by the typed name of what is lost) and adopted the review that
completes it on 2026-12-16 ([Q-501](../QUESTIONS.md): central verbosity,
`--yes`, a global `--json`, one exit-code table, checked continuously, the
enforcement first). The roadmap rows are [M3.39 and
M3.40](../planning/roadmap.md); the record is [decision
0285](../decisions/0285-the-command-line-standard.md).

**Status.** Written 2026-12-22. The grammar is held to it by the tree test
from this day on; what the grammar departs from today is the gaps list, a
schedule the roadmap's blocks M3.41 to M3.45 work down. A rule whose check
is not built yet binds review until it is, and its row names the block that
builds it. Since 2026-12-24 the rules name the model of `atomos-arguments`,
atomos's one reader of command lines, which reads every word as GNU's
getopt_long does (the owner's decision of 2026-12-23, D-20261223-0659-4;
[decision 0071](../decisions/0071-the-command-reference-from-the-grammar.md)
as amended); `atomos` keeps its grammar declared to clap, and the tree test
reads that grammar, until 25-climove (roadmap M3.220) moves it onto the
model.

## How to read this standard

Each rule has a stable identifier, `CLI-<n>`, never reused or renumbered: a
rule withdrawn keeps its row and says why (decision 0279, draft, §1). The
level is RFC 2119's: **MUST**, **MUST NOT**, **SHOULD**. The last column
names the check that holds the rule, and its class (decision 0279, draft,
§2: **P** positive, a property of the whole thing; **C** construction, the
wrong state unrepresentable; **T** a property of the tests' inventory;
**S** a security invariant, with its reason):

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
CLI-095 (below). It lists every departure the tree test finds today, a row
each, in the form of the debt rows of decision 0279 §5: an identifier, the
departure (`CLI-022 atomos vault set`), why, the decision or question, the
roadmap row that mends it, and the day it is mended by. The tree test fails
a departure the list does not name -- naming the rule, the command and what
to build, never a row to add -- and a row no departure needs any longer. That
no row is added is held by the debt table of decision 0279 §5, which
compares every debt list with its base by one mechanism (standardsdebt
builds it); until it lands, by the intake's review.

## Grammar

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-001 | MUST | A command is `atomos <verb>` for a verb of the top-level list, or `atomos <noun> <verb>`: nothing deeper. | gh, az, kubectl's groups; API-102 | tree (P) |
| CLI-002 | MUST | The top-level list is closed (the table below) and acts on the project, or on the tool, as its implicit object; a new entry is a change to this page, argued. | cargo, git; Q-501 | tree (P) |
| CLI-003 | MUST | A noun names a kind of thing, singular, as the configuration or the API names it, from the closed noun list below; `admin` (the owner, Q-422) and `doc` (the owner's `atomos doc`, Q-318, R-69) are the two abbreviations. | Rulebook "Words"; API-103 | tree (P) |
| CLI-004 | MUST | Every name -- command, verb, flag -- is lower-case ASCII words joined by single hyphens, each a word of the vocabulary below: whole words, the acronyms the configuration and the API write, and the two abbreviations, `admin` and `doc`. | POSIX 12.2; Rulebook "Words" | tree (P) |
| CLI-005 | MUST | A subcommand where the effect differs; a flag where the same effect differs in its input, target or detail. No switch turns a command into another; a flag may add a dependent act that must happen with the command's own, said in its help. | git 2.23 (`switch`, `restore`) | review |
| CLI-006 | MUST | A command not for people begins with `__` and is hidden; nothing else is hidden. | builder | tree (P) |

The top-level verbs and the nouns fit together as cargo's do: the project
is the object every top-level verb works on, so it is not repeated
(`atomos build`, never `atomos project build`); everything else is a noun
first, so that `atomos vault --help` lists everything a vault offers and no
verb has to mean something for every noun. Noun before verb is also the
API's order, `/<collection>/<name>:<verb>`, which makes the commands
generated from the API (M6.19) one mechanical step.

| Top-level verb | Changes state | Meaning |
| --- | --- | --- |
| `init` | yes | Make a project, its keys and its first administrator |
| `validate` | no | Check a project without building anything |
| `build` | yes | Build machines' images, recording their inputs |
| `test` | no | Test images in virtual machines against their claims |
| `install` | yes | Install a machine onto its disks |
| `publish` | yes | Push a version to the machines that run it |
| `approve` | yes | Sign a statement a second administrator must consent to |
| `scan` | no | Hold a bill of materials to the advisories |
| `doctor` | no | Say every requirement of this host and its state (Q-318) |
| `diff` | no | Show what a change of the project changes in each image, against its baseline |
| `completion` | no | Write a shell's completion script |

| Noun | What it names | Decided by |
| --- | --- | --- |
| `admin` | The project's administrators | Q-422 (an abbreviation) |
| `vault` | The project's secrets | Q-422 |
| `key` | Key material of the project and its machines | Q-501 |
| `lock` | The project's lock list of pinned versions | Q-422 |
| `cache` | What atomos keeps between builds | Q-422 |
| `installer` | The medium that installs a machine | decision 0133 |
| `journal` | A machine's journal shipped off it | Q-501 |
| `dns` | The resolver's decisions | Q-501 |
| `brake` | The velocity brake's ledger | Q-501 |
| `backup` | A machine's backups on its hub | Q-501 |
| `coverage` | How much of the surface a project declares its own tests reach | decision 0277 §9 |
| `module` | The modules atomos builds images from, and what each needs | Q-464 (roadmap M3.60) |
| `device` | A machine's standing in the admission register: admitted, locked, revoked, wiped | decision 0379 item 15 (roadmap M18.8) |
| `doc` | The project's release document | Q-318, R-69 (the owner kept `atomos doc`); decision 0314 |
| `protection` | Each machine's protection matrix: which layer holds each flow | Q-494 (roadmap M5.69); the coordinator's ruling of 2026-12-27 on train O's move onto R |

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

The words every name is made of are a closed vocabulary too: a name's word
the vocabulary lacks is a word entering the command line, argued as such in
review against the glossary, CLI-028 and CLI-029 -- never a negation, never
a unit.

| Kind | Words |
| --- | --- |
| abbreviation | `admin`, `doc` |
| acronym | `dns`, `json`, `sha256`, `ssh` |
| word | `accept`, `add`, `administrator`, `admit`, `against`, `another`, `approve`, `at`, `backup`, `baseline`, `because`, `beside`, `bill`, `blank`, `brake`, `build`, `cache`, `clean`, `commits`, `completion`, `confirm`, `coverage`, `create`, `delete`, `device`, `diff`, `directory`, `disk`, `doctor`, `dry`, `escrow`, `expectations`, `external`, `feeds`, `file`, `fingerprint`, `for`, `fresh`, `from`, `generate`, `identity`, `image`, `images`, `init`, `install`, `installer`, `journal`, `keep`, `key`, `keys`, `leave`, `length`, `lift`, `list`, `lock`, `locked`, `machine`, `mail`, `manual`, `materials`, `memory`, `module`, `of`, `once`, `only`, `organisation`, `out`, `output`, `parallel`, `peer`, `people`, `plan`, `planned`, `pool`, `port`, `programs`, `project`, `proprietary`, `protection`, `prune`, `publish`, `quorum`, `recipes`, `record`, `recovery`, `remove`, `rename`, `render`, `report`, `restore`, `retire`, `reveal`, `revoke`, `right`, `risk`, `role`, `rotate`, `run`, `sandbox`, `scan`, `sector`, `set`, `settings`, `sheet`, `show`, `sign`, `site`, `size`, `subject`, `test`, `title`, `trust`, `unbroken`, `unlock`, `update`, `validate`, `vault`, `verbose`, `verify`, `why`, `wipe`, `write`, `yes` |

## Verbs

| Verb | Changes state | Meaning | API method |
| --- | --- | --- | --- |
| `list` | no | The members of a collection, one row each | `list_<kind>s` |
| `show` | no | One thing in full; a secret only with `--reveal` | `get_<kind>` |
| `verify` | no | Hold an existing thing to what it must be: it decrypts, its signature and digests hold | `:verify` |
| `why` | no | Explain a decision atomos made, from its inputs | -- |
| `create` | yes | Make a thing that does not exist; refused where it does | `create_<kind>` |
| `delete` | yes | Destroy a thing and what belongs to it | `delete_<kind>` |
| `set` | yes | Give named fields of a thing their value, the rest left; a keyed value made or replaced | `update_<kind>` |
| `rename` | yes | Give a thing whose name is local data another name | -- |
| `add` | yes | Put an existing thing into a collection it does not own | `create` of the membership |
| `remove` | yes | Take a thing out of a collection it does not own | `delete` of the membership |
| `init` | yes | Make the first, only thing of its kind in this scope | -- |
| `rotate` | yes | Replace key material by new, the identity kept, the old one recorded as replaced | `:rotate` |
| `retire` | yes | Remove a replaced key once nothing needs it | `:retire` |
| `confirm` | yes | Record a person's signed confirmation that something that happened was right | `:confirm` |
| `update` | yes | Move what is pinned to the newest that upstream allows | -- |
| `write` | yes | Put an artefact onto a device | -- |
| `clean` | yes | Empty what can be made again | -- |
| `prune` | yes | Collect what nothing reaches any longer | -- |
| `keep` | yes | Register a root that keeps what it reaches | -- |
| `restore` | yes | Put a backup's data in place of a machine's | -- |
| `accept` | yes | Make a restore final, destroying what it replaced | -- |
| `admit` | yes | Record a thing as admitted, by its public identity, in a signed act | -- |
| `lock` | yes | Hold a thing back from everything it is given, until `unlock` | -- |
| `unlock` | yes | End a `lock` | -- |
| `revoke` | yes | Withdraw a thing's admission: refused everywhere until `lift` | -- |
| `lift` | yes | End a `revoke`, the admission standing again | -- |
| `wipe` | yes | Order a locked machine to destroy what it holds | -- |

The words the roadmap plans beyond these -- `promote` and `replace` for
sites and machines (M5.30), the nouns `site` and `machine` -- become rows
of these tables with the block that builds their commands, argued there; a
row without a command is a word nobody can check.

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

`check` is not a verb: `validate` checks a project, `verify` holds an
existing thing to what it must be, and a third word for the one idea is the
clutter the review found (`vault check` became `vault verify`, `settings
check` became `validate --settings`, roadmap M3.44).

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-010 | MUST | Every verb is one word of the table above, with its meaning; a new verb is a row added, argued; a compound (`write-image`) is no verb. | az standard verbs | tree (P) |
| CLI-011 | MUST | A command generated from the API takes its verb from the `operationId` by the table's last column and nothing else (`get_person` is `atomos person show`, `update_person` is `atomos person set`). | API-014; M6.19 | construction (C): M6.19 generates the commands from the table |
| CLI-012 | MUST | A verb that does not change state never asks, and writes nothing but the cache and the outputs its own flags name (`test --report`). | clig; API-400 | run (P): 26-clicontract, with the tiers |
| CLI-013 | MUST | `create` of a name that exists is refused, never taken as `set`. | API-135 | run (P): with the first `create` |
| CLI-014 | MUST | Inverse verbs pair as `create`/`delete`, `add`/`remove`, `rotate`/`retire`: a noun that removes adds, and one that retires rotates. | builder | tree (P) |
| CLI-015 | MUST | Two commands that report one thing report it from the same code and catalogue (`validate` and `scan` show one finding with one identifier). | Rulebook "One thing, one spelling"; decision 0042 | review |

## Arguments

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

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-020 | MUST | A positional is the verb's object and nothing else, named for its kind from the objects above; scope, inputs, outputs and options are named flags. | Heroku, 12 Factor CLI | tree (P) |
| CLI-021 | MUST | One positional, or two as an ordered pair of the table above (`rename <FROM> <TO>`); none hidden, and the usage the model writes is the one shown; an optional or repeated one last. | POSIX 12.2; GNU Coding Standards | tree (P); the last clause by clap, which refuses to build another order, until 25-climove (M3.220) moves `atomos` onto the model, and then by the standard's tree test read over the model -- the model itself takes GNU cp's `SOURCE... DEST`, so it cannot hold the clause for every program |
| CLI-022 | MUST | The project is scope: `-p/--project <PATH>`, its file or directory; absent, the project found from the working directory upward to the repository's root, and said on the route's first line. | cargo, git | tree (P): no positional and no other flag's value is the project, `CONFIG`; the search upward with M3.41 |
| CLI-023 | MUST | A machine is named by its name, never by a path: positional `[MACHINE]...` where machines are the object (none meaning all), `-m/--machine <NAME>` where one is scope. | API-132 | review, and the common table's `--machine` (CLI-035) |
| CLI-024 | MUST | An artefact is a path flag named for its kind (`--image`, `--settings`, `--record`, `--journal`), never a positional told apart by its content. | builder; §6a | review, and the objects (CLI-020) |
| CLI-025 | MUST | A path the command reads is `--<noun>` or `--<noun>-file`; one it writes is `-o/--output`, or `--<noun>-output` where it writes several; no flag reads in one command and writes in another. | builder | run (P): 15-clisecrets for the recovery key's file; review |
| CLI-026 | MUST | `-` is standard input or output for a path flag, at most one `-` per run; nothing reads standard input otherwise. | POSIX 12.2 guideline 13 | run (P): 15-clisecrets |
| CLI-027 | MUST | A structured value -- an enumeration, `KEY=VALUE`, a right -- is read by the model's typed reading, `FromArgument`, and a choice as gnulib's argmatch reads it, so that a wrong one exits 2, `--help` lists the choices and completion offers them; a boolean is one switch, or one flag taking `true` or `false` where "unchanged" is a third state. | gnulib argmatch; Rulebook "Yes, no, or one of several" | review; run (P): 26-clicontract for `--right` and `--disk` |
| CLI-028 | MUST | A switch names its property positively: no long name begins with `no-`, `not-`, `disable-`, `enable-` or `is-`. | API-204 | review: a word entering the vocabulary (CLI-004) |
| CLI-029 | MUST | A quantity is written as the configuration writes it (`--memory 4GiB`, `--valid-for 365d`); no long name ends in a unit. A count is a bare number. | Rulebook "Values"; API-209 | review: a word entering the vocabulary (CLI-004) |
| CLI-030 | MUST NOT | A flag or a variable carries a secret's value: a flag naming a passphrase, password, secret or token names its file (`--passphrase-file`), and a secret comes from a terminal, a file or `-`. | clig; Rulebook "Secrets" | tree (S): a value on the command line is read by every user of the machine from `/proc/<pid>/cmdline` and kept in the shell's history; the variables and the protocol run (P): 15-clisecrets |
| CLI-031 | MUST | An environment variable is a flag's counterpart, `ATOMOS_` and the flag's long name in upper snake case, declared in the model as the flag's `variable` so that `--help` and `atomos(1)` name it; the flag wins over the variable, the variable over the default; no variable without a flag, and a test hook is a flag of the development heading. **Amended 2026-12-28** (M14.64; the owner, D-20261227-1912-7): there is no `atomos(1)`; `--help` and the manual's command reference name it. | 12 Factor CLI; GNU | construction (C): the model's `variable`, declared for each with 25-climove (M3.220); until then no variable can be declared |
| CLI-033 | MUST | What can be made again goes under `$XDG_CACHE_HOME/atomos` (default `~/.cache/atomos`, relative values ignored); the administrator's key beside OpenSSH's, `~/.ssh/id_atomos`; everything else a command keeps is the project's. atomos has no configuration file of its own. | XDG 0.8; §11b | review |

## Common flags: one meaning, one spelling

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

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-035 | MUST | Two flags of one long name anywhere in the tree are identical -- short name, value, help and action -- as one `static` item of the model, so that identity holds by construction; a flag of the table is spelled as its row. | GNU's table of long options; az's shared arguments | tree (P); by construction once 25-climove moves `atomos` onto the model |
| CLI-036 | MUST | The short names are the table's, and no others. | builder | tree (P) |
| CLI-037 | MUST NOT | A flag is counted or a switch unsets: there is no `--force`, `--quiet`, level of verbosity, `--color` or `--no-input`; `--yes` is the one answer to "nobody is there", and a refusal a person may override is a named flag for that condition. | decision 0028; §11b | tree (P) |
| CLI-038 | MUST | `-v/--verbose`, `-y/--yes[=<NAME>]` and `--json` are global, given once at the top for every command, before or after its words; nothing else is global, at the top or below it. `--yes` takes its name only with `=`, so that the word after it is never taken for one. | decision 0028, decision 0133; gh, kubectl | tree (P) |

## Output

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-040 | MUST | Standard output carries the answer and nothing else -- the summary, a listing, a rendered file, a script, a secret asked for with `--reveal`, or under `--json` one JSON document; the route, the log, notes, warnings, questions and errors go to standard error, through `atomos-output`. | decision 0028; clig | run (P): the contract stage's print check; 29-findingsmodel for every command's answer |
| CLI-041 | MUST | Under `--json` every command answers one document, `{"command", "result", "warnings", "notices"}` or `{"command", "problem": {"code", "title", "detail", "location"}}`, the exit code unchanged; names and values as the API standard's; a warning by its catalogue identifier; the schema of each `result` generated from its Rust type and published. Before 1.0 the document has no version member. | M3.19; API standard | run (P): 26-clicontract |
| CLI-042 | MUST | From 1.0, `--json`'s schema changes compatibly within its version; the human form is no interface. | API-10xx; gh | not before 1.0 (decision 0082) |
| CLI-043 | MUST | Colour where standard error (for status) or standard output (for the summary) is a terminal; never under `NO_COLOR` set and not empty, nor `TERM=dumb`; where no terminal, under `FORCE_COLOR` set and not empty, colour only, never drawing; `NO_COLOR` wins over `FORCE_COLOR`; colour never carries meaning alone. | no-color.org; force-color.org; decision 0156 | run (P): `atomos-output`'s tests; `FORCE_COLOR` with M3.45 |
| CLI-044 | MUST | A secret atomos made and keeps nowhere -- the recovery key -- is written only to a terminal or to the file its `--<noun>-output` names; otherwise the command refuses before its first step. | clig | run (P): 15-clisecrets |
| CLI-049 | MUST | A table in a command's answer names its columns from the moment it is begun, in sentence case as every title of a summary; each column before the last is as wide as its widest cell wherever the table then takes fewer lines than with the room shared by need -- "crowd" is measured in lines (decision 0028, 2026-12-28) -- and shares the room by need where it does not; nothing is cut, and a command to copy is a block of its own, never wrapped (decision 0028). | go-gh's and systemd's tables; decision 0028 | construction (C): `atomos-output`'s `Summary::table` -- a row of more than a name and its value compiles only in a table begun with its columns' names (a `compile_fail` doc test and its compiling twin) |

## Exit codes

| Code | Means |
| --- | --- |
| 0 | Done, and what was asked holds; a no-op is 0 (`lock update` with nothing to raise says so in `--json`) |
| 1 | Failed: atomos could not do what was asked -- the environment, the network, a fault of atomos |
| 2 | Usage: the command line is wrong or lacks what a run without a person needs; nothing was done |
| 3 | Incomplete: a check that reached no verdict on all it was given -- never a pass, never a failure (decisions 0075, 0095) |
| 4 | Done, and the subject does not hold: a configuration error at its line, a claim that failed, a signature or seal that does not verify, a finding that holds an image back |
| 130 | Interrupted (SIGINT), after cleaning up |
| 141 | The reader of standard output went away (SIGPIPE) |

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-050 | MUST | Every exit is a variant of one `enum` of `atomos-cli`, the table above; where several outcomes meet, the highest of 4, 3 and 1 wins; nothing else exits but `atomos-output`'s 141. | sysexits(3)'s separation; Terraform, gh | construction (C): 26-clicontract (M3.42) |
| CLI-051 | MUST | The table is written once, in the code, and `atomos(1)`'s EXIT STATUS, the manual and the surface file are generated from it; a command's help says which codes it gives, never what they mean. **Amended 2026-12-28** (M14.64; the owner, D-20261227-1912-7): there is no `atomos(1)`; the manual and the surface file are generated from it. | GNU; clig | construction (C): 26-clicontract (M3.42) |
| CLI-052 | -- | Withdrawn 2026-12-16 (Q-501): exit 3 for "nothing changed" was a non-zero success; 3 is "no verdict" alone. | -- | -- |

## Outcomes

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

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-045 | MUST | Every outcome a person reads -- of a check, a run of checks or a step -- is a word of the one vocabulary (`atomos_output::Outcome`, `Concluded`, `StepOutcome`) with the meaning the table at the end of this page states; a format's own words are mapped onto it where they are read, by one total `match` each, and a word the mark alone does not say is written beside it (`- vault:sealed: not built: ...`). | decision 0028; decision 0277 §6; the clarity review, round 1 (S-6) | construction (C): the types and their total matches, which hold the maps named above -- a word written by hand outside them is held by review and the tests alone; run (P): `atomos-output`'s and `atomos-cli`'s tests; the table by `cargo xtask validate generated outcomes` |
| CLI-046 | MUST | One word, one sense: a word said of a check, a run and a step means one thing (`failed`: what rests on it does not hold), and no word of the vocabulary is a word of the status's verdicts; the scan's rating nobody gave is `not rated`. | decision 0028; decision 0302; the clarity review, round 6 (T6) | run (P): `atomos-output`'s `every_word_a_person_reads_names_one_sense_and_no_verdict`, `atomos-scan`'s rating test |
| CLI-047 | MUST | A step that asked another and got nothing it could use, while the command goes on without it and says so in its answer, ends `no answer after` its time, in the colour of a warning; `failed` and the colour of a failure stand only where the command fails with the step. | the clarity review, round 6 (O12); CONTRIBUTING §6b as amended 2026-12-28 | construction (C): `Route::ask`; run (P): `atomos-output`'s and `atomos dns why`'s tests |
| CLI-048 | MUST | A state another program says is shown in what it means, as its documentation defines it, its own word beside it (`(systemd: failed)`, `(ZFS: DEGRADED)`); a word the list does not name is said as a word atomos does not know, never guessed. | the clarity review, rounds 1 (S-3) and 12 (X5) | construction (C): `atomos_catalogue::runtime::Meant`, made by `States::of` and `results::Meanings::of`, a state's `meaning` a field every state has; run (P): its tests against systemd's and OpenZFS's documentation |

## Interactivity, confirmation, rehearsal

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-055 | MUST | A command asks only where standard input and standard error are terminals and `--yes` is not given, and only before its first step; what it would ask is checked before the first step. | decision 0028; §6b | run (P): `tests/says.rs` |
| CLI-056 | MUST | Confirmation by what is lost. **T0**, a change the project's history undoes, or the cache: no question. **T1**, a change that reaches beyond it -- a key vouched for, rotated or retired, an approval signed, a version pushed: the consequence said, then `yes`. **T2**, what cannot be undone -- a disk written, a machine's data replaced or destroyed: what is lost named, then that name typed (Q-422), and under `--yes` given as `--yes=<NAME>` -- the device's name for `installer write`, the machine's for `install` (decision 0133, amended 2026-12-22 with this standard's acceptance). With neither a terminal nor `--yes`, the command refuses before its first step. | clig; Q-422; decision 0133 | run (P): 26-clicontract declares each command's tier in the grammar and the tree test reads it; review |
| CLI-060 | MUST | Every command whose verb changes state takes `-n/--dry-run`, and so does one whose verb is no row of the tables until it has its row: every check it would make made, what it would do said as its route and summary, nothing written, nothing asked, the exit the run's. `validate --plan` is `build --dry-run`. **Amended 2026-12-29** (M3.221; the coordinator's note on toolsgrammar2): in `cargo xtask` a command takes `--dry-run` where it acts outside the worktree -- a machine, a schedule, control groups, a release's place, a download that replaces a pinned record outside it; what it writes in the worktree is shown and undone by git, and needs none. Each command declares where it acts in the model (`atomos_arguments::Reach`, `beyond` in the surface), and the check asks the rehearsal of a command that reaches beyond (`atomos_conformance::command_line::Rehearsed::Beyond`). | clig; git; kubectl; API-143 | tree (P) |

## Help, manual and completion

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-070 | MUST | Every command says what it does in one line of at most 72 columns, beginning with a capital and with no full stop -- an imperative for a command, a noun phrase for a noun -- and every argument has help. No internal identifier (a question's, a decision's, a roadmap row's) stands in help. | cargo; gh; GNU | tree (P); the identifiers by review until M14.15 rewrites the help |
| CLI-071 | MUST | A command's long help ends with `Examples:` and at least one `$ atomos ...` line, and every `$ atomos ...` line of the help, the README, `docs/` and the manual is one the grammar takes. | clig "Lead with examples"; gh | documented (P) for the lines; the examples' presence 01-standardsdocs (T) with M14.15 |
| CLI-072 | MUST | A constant default is declared in the model, so that help, completion and the manual show it; a default worked out at run time is said in the help. | GNU Coding Standards | review |
| CLI-073 | MUST | The manual pages and the manual's command reference are generated from the grammar (decision 0071); no table of options is written by hand anywhere. **Amended 2026-12-24** (M3.46): there is no command reference written by hand beside them -- `docs/cli.md` is gone. What a command is, does and takes is said once, in its help in the grammar (`atomos_cli::command_line`) and its examples (`atomos_cli::examples`), from which `--help`, its manual page `atomos-<command>(1)` (`atomos __manual`), its page of the manual's command reference (`atomos-manual-build`) and `surface.txt` (CLI-095) are made; a concept or a walk through a task is said once, in the manual's explanation and guide pages. **Amended 2026-12-28** (M14.64; the owner, D-20261227-1912-7): atomos has no manual pages, and `atomos __manual` is gone; `--help` is the help at a terminal, and it, the shell completion, the manual's command reference and `surface.txt` are what is made from the grammar. | decision 0071; D-20261223-0311; D-20261227-1912-7 | run (P): the manual's own tests -- every command people see has a page, every option and operand on it (`atomos-manual-build`'s `commands::missing`) |
| CLI-074 | MUST | British English, ASCII, the glossary's words, in help as in code. | §1; §5d | review; the contract stage's language check |
| CLI-075 | MUST | Options for developing atomos -- `--programs`, and any test hook -- stand under the heading "Development options", declared in the model, and are shown by `--help`, the manual's command reference and completion. The short help `-h`, which hides them today, leaves with 25-climove, since GNU's programs have `--help` alone. | §5b; GNU Coding Standards | construction (C): `--programs` is one definition, `arguments::Programs`, under `arguments::DEVELOPMENT`; every option under that heading hidden from `-h`, its test over every command (P) |
| CLI-076 | MUST | The completion command is `completion <SHELL>`; where the object is a machine, an entry or an administrator, completion offers the project's names. | gh; kubectl | the top-level list (CLI-002) for the name; the names with M3.45 |

## Renames

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-080 | -- | Withdrawn 2026-12-16 (Q-452, decision 0082): no former spelling is kept or translated before 1.0; a rename is plain. | -- | -- |
| CLI-081 | -- | Withdrawn with CLI-080. | -- | -- |
| CLI-082 | MUST | A command or a flag has one name and no alias. A command word is taken only whole. A long name is taken by any prefix that names one flag alone, as GNU's getopt_long takes it, except a flag that confirms an irreversible act or lifts a safeguard -- `--yes`, and every flag of an irreversible tier -- which is taken only whole, as GNU's rm takes `--no-preserve-root`; everything atomos writes names every flag whole. | GNU getopt_long; GNU rm; the owner, 2026-12-23 (D-20261223-0659-4) | tree (P): aliases, and command words taken by a prefix; the long names' prefixes, `whole` and the transcript check that everything atomos writes names each flag whole by `atomos-arguments`' reader once 25-climove (M3.220) moves `atomos` onto it |

## One language with the configuration and the API

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-090 | MUST | A noun is the configuration's block or the API's kind; a flag that sets a field the YAML has carries the field's name kebab-cased; a value is in the rulebook's form. | Q-331; API-200..209 | review |
| CLI-091 | MUST | An error is §6's, with its catalogue code once errors have codes, the same code the API's problem carries. | §6; API-502 | review |
| CLI-092 | MUST | The command line on a device (M9.14) is the same tree; a verb that would make persistent local state outside configuration and runtime data is refused there. | Q-354 | run (P): with M9.14 |

## The surface is reviewed as a whole

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-095 | MUST | The whole surface -- every command, positional and flag with its short name, value name, type, default, environment variable and tier, and the exit table -- is written by the program from the model into [`surface.txt`](surface.txt) and checked in; a change to the surface is a change to that file, read in review as such. | builder; Q-501 | surface (P) for the commands, positionals and flags with their short names, value names, defaults and choices; the type from the model's kinds and `FromArgument`, and the variables, with 25-climove (M3.220), the tier (26-clicontract) and the exit table (M3.42) when each exists in the grammar |

The identifier CLI-095 is new: the review of 2026-12-16 gave the surface
the number CLI-090, which the standard of 2026-12-13 had given to the
language rule above, and an identifier names one rule.

## `cargo xtask`, the workspace's own tasks

`cargo xtask` -- the CI's driver and every task of the repository, decision
0200 -- follows this standard too (roadmap M3.221): its tree is declared as
data in `atomos_ci::task::grammar`, read by `atomos-arguments`, and held by
the same checks, `atomos_conformance::command_line::CHECKS`, which every
program hands its tree and its own closed lists (`atomos_ci::task::standard`).
`atomos-manual-build`, which links the product's parts the driver does not,
reads the same tree: its commands are declared there, beside the others,
and the driver hands them on. The repository is its project: the object
every top-level verb works on. It has no departure, and no list excepts
one: the tree test fails any (the coordinator's note of 2026-12-29). The
tree is held in stage 2 (`affected`, whenever atomos-ci changes); every
`cargo xtask` line of `docs/` but its records, of `CONTRIBUTING.md`, the
README, `fuzz/README.md` and of every command's examples is one the tree
takes (the tests of `atomos_ci::task`, CLI-071), and every command of the
tree has its runner, which a test walks the tree for.

| Top-level verb | Changes state | Meaning |
| --- | --- | --- |
| `validate` | no | Alone, stage 1, the commit tier: the tree read and held to its rules, nothing compiled; `validate <what>` judges one thing of the tree |
| `test` | no | Alone, stage 2, the feature tier: compiled, and the tests of what changed; `test <stage>...` runs a stage of the CI alone, in no tier, as its stage runs it; `--record RUN --only TEST` runs a test of a run's record again; `--first` gives the change's first answer, the tests it affects nearest first, ended at the first red |
| `publish` | yes | Stage 3, the release tier: everything over the whole tree, the images booted |
| `build` | yes | `build <what>` writes what is generated from the tree: the golden files, the generated files, the derived files, the bindings, the manual, the release, the programs |
| `doctor` | no | Say every tool of `ci/tools.tsv` this host lacks (Q-318) |
| `setup` | yes | Alone, install what this host lacks and configure the fold's merge drivers; `setup control-groups` lays what a run of acceptance tests needs on this host |
| `format` | yes | Put the files the change touches, or those named, in the lint stage's form, then rustfmt them |

`validate`, `build` and `setup` hold the things they act on as commands
beneath, each named by its noun (`validate generated`, `build manual`,
`setup control-groups`), as the coordinator ruled for M3.221 (2026-12-28):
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
history, a run, a campaign, an adopted component, a manifest of Rust --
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
| `release` | Two releases' builds compared |
| `campaign` | The router's long-running fuzzing and mutation jobs |
| `trace`, `animation`, `latency`, `frame` | The desktop's fluidity harness: a trace, and what it is judged by |
| `machine` | A machine under test and its hardware's claims |
| `trend` | A machine's records of its claims, held against another desktop's |
| `scenario`, `budget` | A scenario of the bench, and a budget of `ci/budgets.tsv` measured alone |
| `layout` | The repository's layout and its move |
| `manual`, `site`, `oracle`, `protocol`, `corpus`, `compliance`, `rust-release`, `sysroot`, `intrusion-rules` | What `atomos-manual-build` pins and verifies: the manual's pictures, the website's claims, the oracles' packages, the Wayland protocols, the PDF engine's corpus, the BSI's compendium, a release of Rust by its signed manifest, the sysroot the programs link against, and the ET Open rule set the intrusion detection's tests read |
| `landing` | A tree moved onto develop: `landing verify` says whether runs prove it for the landing's tier (decision 0424) |

| Thing held | Beneath |
| --- | --- |
| `derived`, `generated`, `golden`, `features`, `fold`, `layout`, `schedule`, `times`, `manual`, `compliance`, `sysroot` | `validate` |
| `binding`, `branch`, `corpus`, `coverage-gaps`, `derived`, `desktop`, `features`, `generated`, `golden`, `layout`, `manual`, `oracles`, `part-times`, `programs`, `release`, `seeds`, `site`, `synthetic`, `sysroot`, `unicode` | `build` |
| `control-groups` | `setup` |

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
| word | `acceptance`, `accepted`, `adopted`, `advisories`, `after`, `again`, `ancestor`, `animation`, `archive`, `atomos`, `base`, `baseline`, `before`, `binding`, `bond`, `bound`, `branch`, `budget`, `buffer`, `by`, `campaign`, `candidate`, `ceiling`, `checkout`, `checksums`, `claims`, `commit`, `compliance`, `component`, `conservation`, `continuous`, `control`, `corpus`, `counted`, `cycles`, `date`, `deadline`, `deadlines`, `derived`, `desktop`, `draft`, `driver`, `duration`, `elapsed`, `end`, `enter`, `environment`, `evidence`, `feature`, `features`, `files`, `first`, `flakes`, `floor`, `fold`, `format`, `frame`, `gaps`, `gating`, `generated`, `going`, `golden`, `group`, `groups`, `harness`, `held`, `history`, `host`, `hosts`, `ignored`, `import`, `impressum`, `input`, `into`, `intrusion`, `job`, `jobs`, `jobserver`, `kind`, `known`, `landing`, `latency`, `lay`, `layout`, `measured`, `merge`, `message`, `messages`, `name`, `network`, `onto`, `oracle`, `oracles`, `ours`, `package`, `pages`, `part`, `parts`, `phases`, `ports`, `processors`, `program`, `programs`, `protocol`, `ran`, `reason`, `recorded`, `records`, `reference`, `refresh`, `release`, `repository`, `request`, `restart`, `result`, `results`, `revision`, `rollback`, `room`, `rounds`, `rules`, `runner`, `rust`, `samples`, `scale`, `scenario`, `schedule`, `seconds`, `seed`, `seeds`, `select`, `setup`, `shares`, `shell`, `signature`, `site`, `slack`, `stage`, `stale`, `store`, `strict`, `structure`, `suite`, `suites`, `synthetic`, `sysroot`, `target`, `targets`, `tested`, `tests`, `theirs`, `tier`, `times`, `timings`, `trace`, `tracefs`, `tree`, `trend`, `trigger`, `umask`, `unchanged`, `unicode`, `unjudged`, `unmeasured`, `upstream`, `url`, `verdict`, `warm`, `within`, `workspace`, `zone` |

## What the tree cannot see, and who holds it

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
exits 3 when nothing changed (`lock::UNCHANGED`), where the exit table
above, adopted with Q-501, has a no-op exit 0 (CLI-052 withdrawn) -- M3.42
makes it 0 with the exit enum.

## The review checklist

What no check holds yet, asked of every change to the command line:

1. Is the verb's meaning the table's, and the noun the configuration's or
   the API's word for the thing?
2. Does a flag change the effect (CLI-005)? Then it is a command.
3. Is the positional the verb's object (CLI-020)?
4. Is the confirmation's tier right (CLI-056), and does `--dry-run` say
   the whole effect?
5. Does every error say where, what and what to do (§6), and exit with its
   code?
6. Are the examples the ones a person types?
7. Is the surface file's diff the change meant, and the roadmap row honest?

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

The verdicts of `atomos status` ([decision 0302](../decisions/0302-what-a-machine-says-of-itself.md)) judge a machine's live state, never a check asked: no word above is one of them.

| Verdict | What it means |
| --- | --- |
| `fine` | As wanted: within every expectation. |
| `notice` | Worth knowing, no risk now: an update staged for the next start, a recommendation. |
| `warning` | A risk or a degradation, to be acted on within days: redundancy lost, a backup late, a certificate expiring. |
| `unknown` | Not assessable: the source could not be read, or what was read is older than its bound. |
| `fault` | What should hold does not: a service lost, data at risk, integrity broken; to be acted on now. |
