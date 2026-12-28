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
model. Since 2026-12-29 the command line's whole tree is ruled
(D-20261229-2331; written 2026-12-30, roadmap M3.371): the part [The tree, as
ruled](#the-tree-as-ruled) holds its rules, CLI-174 to CLI-180, and every
word the tree is to have, each with the block that builds it; the lists of
the parts before it stay what the grammar is today.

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
| `publish` | yes | Hand a version of the project to its machines, through the plane where there is one; where there is none, the way is the owner's open question sshc-1 (05-updatehandin) |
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
| `coverage` | How much of the surface a project declares its own tests reach (`reach` in its place in the ruled tree) | decision 0277 §9 |
| `module` | The modules atomos builds images from, and what each needs | Q-464 (roadmap M3.60) |
| `device` | A machine's standing in the admission register: admitted, locked, revoked, wiped | decision 0379 item 15 (roadmap M18.8) |
| `doc` | The project's release document | Q-318, R-69 (the owner kept `atomos doc`); decision 0314 |
| `protection` | Each machine's protection matrix: which layer holds each flow | Q-494 (roadmap M5.69); the coordinator's ruling of 2026-12-27 on train O's move onto R |
| `ledger` | The project ledger: the project's acts, each verified where it stands | Q-491, decision 0349 (research `project-store.md` §6.14) |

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
| word | `accept`, `add`, `administrator`, `admit`, `against`, `another`, `approve`, `at`, `backup`, `baseline`, `because`, `beside`, `bill`, `blank`, `brake`, `build`, `cache`, `clean`, `commits`, `completion`, `confirm`, `coverage`, `create`, `delete`, `device`, `diff`, `directory`, `disk`, `doctor`, `dry`, `escrow`, `expectations`, `external`, `feeds`, `file`, `fingerprint`, `for`, `fresh`, `from`, `generate`, `identity`, `image`, `images`, `init`, `install`, `installer`, `journal`, `keep`, `key`, `keys`, `leave`, `ledger`, `length`, `lift`, `list`, `lock`, `locked`, `machine`, `mail`, `manual`, `materials`, `memory`, `module`, `of`, `once`, `only`, `organisation`, `out`, `output`, `parallel`, `peer`, `people`, `plan`, `planned`, `pool`, `port`, `programs`, `project`, `proprietary`, `protection`, `prune`, `publish`, `quorum`, `recipes`, `record`, `recovery`, `remove`, `rename`, `render`, `report`, `restore`, `retire`, `reveal`, `revoke`, `right`, `risk`, `role`, `rotate`, `run`, `sandbox`, `scan`, `sector`, `set`, `settings`, `sheet`, `show`, `sign`, `site`, `size`, `subject`, `test`, `title`, `trust`, `unbroken`, `unlock`, `update`, `validate`, `vault`, `verbose`, `verify`, `why`, `wipe`, `write`, `yes` |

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

The words planned beyond these are the ruled tree's ([The tree, as
ruled](#the-tree-as-ruled), D-20261229-2331): each becomes a row of these
tables with the block that builds its command, and not before; a row
without a command is a word nobody can check.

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

## The tree, as ruled

**Ruled 2026-12-29 at 23:31** by the coordinator, under the owner's delegation of
2026-12-29 21:52 -- no heap of commands, a command line simple, easy to
understand and unified, its structure and spelling left to him -- as
D-20261229-2331, after the study clistructure, together with the rulings
made since on its parts: the fleet's state by command
(D-20261229-2312-7), `atomos network` (D-20261229-2312-8), `atomos drive`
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
`atomos_cli::command_line::standard` and the end of the gap rows it mends --
in the commit of the block that builds its command, and not before; each
ruled row names that block in its last column. A word the lists above
hold and this part does not leaves with the block named for it here.

### Its rules

R2, one grammar, is kept as it stands: CLI-001, the closed verb table and
CLI-010, a new verb a row argued against the synonyms it forbids. The
other seven are these:

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-174 | MUST | **One name** (R1). Every command of atomos's own is `atomos ...`. An image carries another name only for (a) a program whose interface a standard or the platform's reference tool defines -- GNU's core commands, `tar`, `zip`, `unzip`, `gzip`, POSIX `lp`, `lpstat` and `cancel`, freedesktop's `xdg-open`, OpenSSH's, OpenZFS's `zfs` and `zpool` (D-20261223-0422); (b) an app, as its window or, for a full-screen terminal app, by its name (`resmon`, D-20261223-0415); (c) a name a foreign program calls by name or path: a credential helper, an askpass, a desktop entry's `Exec=`. A tool that is neither a standard nor the platform's reference is not shipped under names of its own (trash-cli's five: GNOME's own is `gio trash`). | GNOME's `gio`, which replaced 17 `gvfs-*` tools (GLib 2.50); Fuchsia's command-line guidelines ("a single point of discovery"); git, cargo, kubectl | review; the names an image lays with 02-commandrole's program table |
| CLI-175 | MUST | **A noun names a thing** (R3): a kind the configuration or the management API names (CLI-090), or a thing an app's window shows -- a file, an archive, a document, an alarm, a forecast; where an app's function has no thing of its own, the app's word (`calculator`). A state (`out-of-service`), an activity (`release`, `export`, `debug`), or a service's or a product's name (`identity`, `plane`) is no noun: it is a verb, a flag, a category of `status`, or its thing's noun. The project is no noun either: it is the top-level verbs' object (CLI-002). No noun is a verb of the table but `lock`, argued below; a new function is a verb or a flag of a noun that exists. | API-103; the study clistructure, R3 | review; that no noun but `lock` is a verb of the table, tree (P) with 25-climove (M3.220) |
| CLI-176 | MUST | **Values are preferences** (R4): every value a person or the machine chooses at run time -- a declared preference at its level, a program's own, and the machine's two selections: its keyboard and its time zone -- is a name of `atomos preference`, shown with its level and its source (atomos's default, the project's, locked by it, the person's own). A noun of the area *This machine* exists only for acts on things (`wifi join`, `bluetooth pair`), and a value that belongs to a thing attached and comes and goes with it -- a display's mode, a sound device's level -- is set on its noun (`display set`, `sound set`); no command is made per page of the Settings. | gsettings; macOS `defaults`; nmcli's `setting.property`; Windows' Policy CSP | review |
| CLI-177 | MUST | **One live view** (R5): how a machine stands -- its health, what is wrong and what is to be done -- is `atomos status [CATEGORY]`, of this computer, of a machine with `-m/--machine <NAME>`, of the project's machines or a site's from the source Grafana reads, without an evaluation of its own (D-20261229-2312-7); what happened on it is `atomos logs` at the same targets. A noun's `list` and `show` read its things -- a register's entries, the configuration, or a thing of this machine as it is now (`network`, `wifi`, `disk`) -- and judge nothing. | D-20261223-0322, -0343, -0423 (the owner); talosctl's `-n`, systemd's `-H` | review |
| CLI-178 | MUST | **Areas, listed as usable and as carried** (R6): every command people see belongs to one of the eight areas of the table below; `--help` lists in full the areas usable where it runs, and every other area in one line of its words and what it needs; a command whose program the image does not carry does not exist there, and its word answers with that line, naming where it is carried; `atomos --help --json` writes the whole model -- commands, areas, operands, flags, types, choices, examples -- as one document. The model is the one source of `--help`, completion and the manual's command reference. | gh's and cargo's groups in help; Fuchsia's guidelines; D-20261227-1912-7 (`--help` alone) | review, until 01-commandareas builds the areas into `atomos-arguments`' model |
| CLI-179 | MUST | **A wrong word is answered, never aliased** (R7): an unknown command exits 2 naming the nearest commands, by spelling and by the table of synonyms below, which is held with the vocabulary; no synonym is ever taken (CLI-082). | Furnas et al., CACM 1987: people choose the same word for a thing less than 20 % of the time; fish's answers to familiar commands (D-20261223-0338) | review, until 01-commandareas builds the answer |
| CLI-180 | MUST | **One verb for one act** (R8): an act has one verb across every noun -- the verbs below, each forbidding its synonyms -- and a verb one sense: a noun's verb spelt as a top-level verb does that verb's act on its noun (`lock update`, `self install`, `doc diff`), and an act on a noun that is another takes its own verb (`disk verify`, never `disk test`; `scanner read`, never `scanner scan`). | Kubernetes' `drain` and `out-of-service`; OpenStack Nova's `evacuate`; the mobile device managers' `lock` and `wipe` | review; that each is a word of the verb table, tree (P) by CLI-010 |

**`lock`, argued once.** `lock` is the one word that is a noun and a verb:
the noun is the project's lock list of pinned versions, the word of cargo's
`Cargo.lock` and every lock file; the verb holds a device or an
administrator back from what it is given, the word of the mobile device
managers (Apple's, Microsoft Intune's, Google Workspace's). Each is its
field's word, and neither has a synonym as plain. A noun and a verb of one
spelling never meet in one command: the noun `lock` takes `update` alone,
and `lock` the verb belongs to `device` and `admin`.

### Areas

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

### The top-level verbs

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
tool. On a machine, `atomos update` given a file -- a signed release, from
a stick for example -- hands it to the machine's one update writer, which
checks its signature chain as it checks any version it fetches -- no list
of names on the machine (D-20261229-2358-5) -- applies it at the next
restart, and refuses an older version: never a downgrade. It is an
administrator's act (D-20261229-2358-4), built by 04-updatefetch2. The
flag that names the file is named for its artefact's kind (CLI-024,
CLI-025): `--from`, the reading the brief carried, is no noun; the word
is `--release <FILE>`, confirmed by the coordinator on 2026-12-30. Given
no file, on a machine, it names `atomos status update`, as the machine
fetches by itself. `lock update` moves the pins in the same sense, and
`status update` is a topic.

**`publish`** hands a version of the project to its machines, through the
plane where there is one (D-20261229-2152-3, D-20261229-1913): none is
pushed where a plane decides. How it reaches a machine where there is
none, a machine it names -- over SSH (D-20261230-0028) or by a receiver
of atomos's own -- is open, the owner's question sshc-1; 05-updatehandin
waits for it.

### The nouns

The verbs after each noun are its ruled verbs; *italic* ones are argued by
the block that builds them, by CLI-180, before they are built. A noun the
lists above hold is marked built, and what it names is said there.

| Ruled noun | Area | Its verbs | What it names | Decided by | Built by |
| --- | --- | --- | --- | --- | --- |
| `admin` | Project | `add init list remove set confirm lock unlock` | built | Q-422 | built; `confirm` as 01-onepermbrake leaves it; `lock`, `unlock` 47-lostdevice |
| `key` | Project | `create rotate retire export` | built | Q-501 | built; `export` 05-keyescrow |
| `vault` | Project | `init list show set rename delete verify` | built: the project's secrets alone -- a machine's is `machine recover`, a person's has no command (D-20261225-0846) | Q-422 | built |
| `lock` | Project | `update` | built | Q-422 | built |
| `cache` | Project | `show clean prune keep` | built | Q-422 | built |
| `module` | Project | `list show add remove` | built | Q-464 | built; `add`, `remove` 47-assistantcommands |
| `doc` | Project | `show verify create diff export` | built | Q-318, R-69 | built `show`; 09-docsjson, 46-auditevidence, 10-docdiff, 02-fleettransparency |
| `ledger` | Project | `list show verify` | The project's signed records of acts, the brake's and the journal's seals among them | D-20261229-2331 | 03-sealer |
| `reach` | Project | `show` | How much of the surface the project's own tests reach, the word of [decision 0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md) as amended 2026-12-26 ("flows" for the protection matrix); `coverage` leaves for it | decision 0277 | train P |
| `protection` | Project | `show` | built | Q-494 | built |
| `installer` | Project | `write` | built | [decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) | built |
| `machine` | Fleet | `list show drain evacuate resume stop replace forfeit create set delete` *`recover setup`* | A machine of the project | M5.30; D-20261229-2331 | 47-plannedmove2 to 4, 47-sitestart, 47-machinereplace, 01-vaultgivenup, 47-assistantcommands, 05-recovervault, 07-setupoverself; `list`, `show` no brief yet |
| `site` | Fleet | `list show drain evacuate resume restore choose create set delete` | A site of the project | M5.30; D-20261229-2331 | 47-sitestart, 47-plannedmove2 to 4, 47-clusterrestore, 47-assistantcommands; `list`, `show` no brief yet |
| `device` | Fleet | `list show admit lock unlock revoke lift wipe` | built | [decision 0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md) item 15 | built but `list`, `show`: 06-assignedperson, 00-devicerightsrecord; `lock --lost` 47-lostdevice; the plane's admission 09-planekeys |
| `disk` | Fleet; Files | the machine's `add replace repair clear remove` *`wipe`*; a person's `list mount unmount eject benchmark verify read write` | Storage attached to a machine, sticks included | D-20261229-2331 (the rulings of 2026-12-29 23:31 and 23:52) | 05-diskacts; 07-diskcommand |
| `pool` | Fleet | `move admit` | A machine's ZFS pool | D-20261229-2331 | 05-poolmove |
| `database-cluster` | Fleet | `repair` | A database cluster of a site, its instance named: the configuration's `database_clusters` (CLI-003) | D-20261229-2331 | 48-platformdatabaserows |
| `service` | Fleet | `debug` | A service of a machine's configuration | D-20261229-2331 | 07-interactivedebug |
| `workload` | Fleet | `move` | A workload of a site's cluster | D-20261229-2331 | 47-plannedmove1 |
| `backup` | Fleet | `list restore accept` | built | Q-501 | built; `restore`, `accept` M3.41 (26-clicontract), the project's store 06-storeoffsite; `list` no brief yet |
| `ssh` | Fleet | `admit revoke trust add` | built, though no noun of the list above yet (cli-gap-005, M3.44) | [decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | built; `trust` as cli-gap-016 mends it (M3.44); `add` 47-adminseed |
| `printer` | Fleet | `list show admit` | A printer the project admits | D-20261229-2331 | 05-printkey, 05-printadministration |
| `incident` | Fleet | `open record close list show verify` | An incident and its signed timeline | [decision 0083](../decisions/0083-the-incident-assistant.md) | 05-incidentverbs |
| `privacy` | This machine; Fleet | a person's `show export erase`; the officer's `list answer` | What atomos holds of a person, and the requests about it | D-20261229-2353 | 03-personaldatamachine, 04-personaldataplane |
| `person`, `group`, ... | Fleet | the API's, by CLI-011; `person invite` | The management API's kinds | Q-354, Q-356 | M6.19; `invite` 08-identityinvite |
| `trace` | State | `create show` | A recording of what programs did, for diagnosis | D-20261229-2331 | 04-debugtrace |
| `preference` | This machine | `list show set reset restore` | A value a person or the machine chooses at run time (CLI-176) | D-20261229-2331 | 05-preferencenoun; the kept value 04-prefsimage |
| `network` | This machine | `list show` | A network of this machine, read only: addresses, routes, connections, the firewall's counts, WireGuard | D-20261229-2312-8 | 46-lsnetwork |
| `wifi` | This machine | `list join forget` | A wireless network | [decision 0340](../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md) | 07-settingscommand |
| `bluetooth` | This machine | `list pair forget` | A Bluetooth device near or paired | decision 0340 | 07-settingscommand |
| `display` | This machine | `list set` | A display attached | decision 0340 | 07-settingscommand |
| `sound` | This machine | `list set` | A sound device | decision 0340 | 07-settingscommand |
| `grant` | This machine | `list revoke lift` | A permission given to an app; given only in a window, and `lift` asks for it there, through the protected dialog | [decision 0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md); decision 0340 | 07-settingscommand |
| `credential` | This machine | *its verbs* | A person's stored credential | D-20261229-2331 | 31-credentialcli |
| `file` | Files | `find` | A file, found by the names index | D-20261229-2331 | 05-searchcommand |
| `archive` | Files | `list extract create verify add remove` | An archive file | D-20261229-2331 | 49-archivecommand |
| `media` | Files | `convert` | A sound or video file | D-20261229-2331 | 07-transcodecommand |
| `metadata` | Files | `show set delete` | What a file says of itself | D-20261229-2331 | 05-metadatacommand |
| `pdf` | Files | `convert verify sign` | A PDF document | D-20261229-2331 | 07-pdfcommand |
| `qr` | Files | `read create` | A QR code | D-20261229-2331 | 05-qrcommand |
| `trash` | Files | `add list restore delete` | The person's trash | D-20261229-2331 | 04-trashcommand |
| `drive` | Files | *the drive service's* | The project's own drive: a person's folders kept in step and shared | D-20261229-2306-2, D-20261229-2242-7 | 40-drivemodel and the blocks after it |
| `scanner` | Files | `list read` | A scanner | D-20261229-2331 | 06-scannercommand |
| `operation` | Files | `list cancel resume` | A long file operation of the person's | D-20261229-2331 | no brief yet |
| `calculator` | Everyday | `solve` | The calculator | D-20261229-2331 | 03-calculatorcommand |
| `weather` | Everyday | `show` | A place's forecast | D-20261229-2331 | 08-sessioncommands |
| `alarm` | Everyday | `list add remove` | An alarm of the clock | D-20261229-2331 | 08-sessioncommands |
| `timer` | Everyday | `list start cancel` | A timer of the clock | D-20261229-2331 | 08-sessioncommands |
| `environment` | Development | `create list enter delete run stop` | A development environment | decision 0298 | 22-envrunner |
| `self` | This tool | `install list delete verify export import` | This installation of atomos on a foreign system | D-20261225-0919 | 05-hoststore, 06-hostmachine, 06-hostoffline |
| `brake` leaves | -- | -- | `ledger list` for its records, `status security` for what it holds now | D-20261229-2331 | 03-treemerges |
| `journal` leaves | -- | -- | `ledger verify` | D-20261229-2331 | 03-sealer |
| `dns` leaves | -- | -- | No command explains (D-20261227-2120-2); `dns why` goes | D-20261227-0747 | 03-treemerges |

No noun `folder`: the drive service's command is `atomos drive`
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

### The verbs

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

### Words the briefs left to this record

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
| the debugger's attach | 07-interactivedebug | `service debug`, its machine by `-m` | The thing is a service of the machine's configuration (CLI-090), and `debug` is the activity, a verb (CLI-175): stop, step and read a running program; `attach` forbidden (`mount`'s and `enter`'s) |
| a preference's previous value | 04-prefsimage | `preference restore <NAME>` | Puts back the value kept before the person's last change: `restore`'s act (CLI-180); `undo` and `revert` forbidden; `reset` keeps its own, the default |
| a signed export of the bill of materials | 02-fleettransparency | `doc export` | Writes an image's bill of materials and VEX documents with a signed manifest, every read recorded: `export`'s act; `show` writes nothing |
| the purge of a removed disk | 05-diskacts | `disk wipe` | Destroys what a removed disk holds beyond recovery: `wipe`'s act on a disk as on a device (CLI-180), `full`'s, braked; `clear` erases nothing, and the 23:52 ruling's "`wipe` stays a device's" parts it from `privacy erase`, while a disk is a device's storage. The 23:52 ruling's "removed, then cleared" is read "removed, then wiped", confirmed by the coordinator on 2026-12-30 |
| `atomos database rebuild` | 48-platformdatabaserows | `repair` of the database cluster's noun, its instance named | A diverged replica is cloned anew from its own cluster in a signed act: `repair`'s act, as a disk is brought back from its pool; the noun is the configuration's `database_clusters` kind, spelt by CLI-003 by the block that builds it |
| `atomos config` edits | 02-writtenfiles | the assistant's verbs on the YAML's things (below) | `config` is no thing (CLI-175); the project's files are edited through the things they declare |
| `device forfeit` | 01-vaultgivenup | `machine forfeit` | Giving up a machine's lost vault for a new, empty one is no verb of the table (`delete`, `create`, `restore` and `wipe` each say another act), so `forfeit` enters; its noun is the one that holds a machine's vault, beside `machine recover` (the study's ruling on `vault`), not `device`, a machine's standing in the register |
| `project recover` | 06-storeoffsite | `backup restore` of the project's store | The off-site copy is a backup, and putting it in place is `restore` (CLI-180); `project` is no noun; its object's flag is 06-storeoffsite's, by CLI-020 and CLI-024 |
| the assistant's edits | 47-assistantcommands (M3.61) | `machine create`, `machine set`, `machine delete`, `site create`, `site set`, `site delete`, `module add`, `module remove`; a network's edits as `machine set` or `site set` of the machine or site that holds it | The YAML's own things with the table's verbs (CLI-011's meanings); `network` stays read only (D-20261229-2312-8). `project set`: the project is no noun, so the project's own fields are written by a sixteenth top-level verb, `set`, as cargo's `add` and `remove` edit its implicit package, the function kept (Q-518); confirmed by the coordinator on 2026-12-30 |

### Synonyms, answered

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
arrives, each hardware claim of `cargo xtask hardware`, a summary's rows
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
| CLI-045 | MUST | Every outcome a person reads -- of a check, a run of checks or a step -- is a word of the one vocabulary (`atomos_output::Outcome`, `Concluded`, `StepOutcome`) with the meaning the table at the end of this page states; a format's own words are mapped onto it where they are read, by one total `match` each, and a word the mark alone does not say is written beside it (`- vault:sealed: not built: ...`). | decision 0028; decision 0277 §6; the clarity review, round 1 (S-6) | construction (C): the types and their total matches, which hold the maps named above -- a word written by hand outside them is held by review and the tests alone; run (P): `atomos-output`'s and `atomos-cli`'s tests; the table by `cargo xtask generate outcomes --check` |
| CLI-046 | MUST | One word, one sense: a word said of a check, a run and a step means one thing (`failed`: what rests on it does not hold), and no word of the vocabulary is a word of the status's verdicts; the scan's rating nobody gave is `not rated`. | decision 0028; decision 0302; the clarity review, round 6 (T6) | run (P): `atomos-output`'s `every_word_a_person_reads_names_one_sense_and_no_verdict`, `atomos-scan`'s rating test |
| CLI-047 | MUST | A step that asked another and got nothing it could use, while the command goes on without it and says so in its answer, ends `no answer after` its time, in the colour of a warning; `failed` and the colour of a failure stand only where the command fails with the step. | the clarity review, round 6 (O12); CONTRIBUTING §6b as amended 2026-12-28 | construction (C): `Route::ask`; run (P): `atomos-output`'s and `atomos dns why`'s tests |
| CLI-048 | MUST | A state another program says is shown in what it means, as its documentation defines it, its own word beside it (`(systemd: failed)`, `(ZFS: DEGRADED)`); a word the list does not name is said as a word atomos does not know, never guessed. | the clarity review, rounds 1 (S-3) and 12 (X5) | construction (C): `atomos_catalogue::runtime::Meant`, made by `States::of` and `results::Meanings::of`, a state's `meaning` a field every state has; run (P): its tests against systemd's and OpenZFS's documentation |

## Interactivity, confirmation, rehearsal

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-055 | MUST | A command asks only where standard input and standard error are terminals and `--yes` is not given, and only before its first step; what it would ask is checked before the first step. | decision 0028; §6b | run (P): `tests/says.rs` |
| CLI-056 | MUST | Confirmation by what is lost. **T0**, a change the project's history undoes, or the cache: no question. **T1**, a change that reaches beyond it -- a key vouched for, rotated or retired, an approval signed, a version pushed: the consequence said, then `yes`. **T2**, what cannot be undone -- a disk written, a machine's data replaced or destroyed: what is lost named, then that name typed (Q-422), and under `--yes` given as `--yes=<NAME>` -- the device's name for `installer write`, the machine's for `install` (decision 0133, amended 2026-12-22 with this standard's acceptance). With neither a terminal nor `--yes`, the command refuses before its first step. | clig; Q-422; decision 0133 | run (P): 26-clicontract declares each command's tier in the grammar and the tree test reads it; review |
| CLI-060 | MUST | Every command whose verb changes state takes `-n/--dry-run`, and so does one whose verb is no row of the tables until it has its row: every check it would make made, what it would do said as its route and summary, nothing written, nothing asked, the exit the run's. `validate --plan` is `build --dry-run`. | clig; git; kubectl; API-143 | tree (P) |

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
| CLI-092 | MUST | The command line on a device (M9.14) is the one tree; what a place carries and shows of it is its image's (CLI-178). A verb that would make persistent local state outside configuration and runtime data is refused there; a person's own preferences and the machine's selections, which the window writes at the device too, are no such state. **Amended 2026-12-30** (D-20261229-2331): "the same tree" read as one tree, listed by what each place carries. | Q-354; D-20261229-2331 | run (P): with M9.14 |

## The surface is reviewed as a whole

| Id | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| CLI-095 | MUST | The whole surface -- every command, positional and flag with its short name, value name, type, default, environment variable and tier, and the exit table -- is written by the program from the model into [`surface.txt`](surface.txt) and checked in; a change to the surface is a change to that file, read in review as such. | builder; Q-501 | surface (P) for the commands, positionals and flags with their short names, value names, defaults and choices; the type from the model's kinds and `FromArgument`, and the variables, with 25-climove (M3.220), the tier (26-clicontract) and the exit table (M3.42) when each exists in the grammar |

The identifier CLI-095 is new: the review of 2026-12-16 gave the surface
the number CLI-090, which the standard of 2026-12-13 had given to the
language rule above, and an identifier names one rule.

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
8. Is every word the ruled tree's -- the command in its area (CLI-178), a
   noun a thing (CLI-175), the verb the one of its act (CLI-180) -- or
   argued as a new row of [The tree, as ruled](#the-tree-as-ruled)?

<!-- @generated by `cargo xtask generate outcomes` from atomos_output's vocabulary of outcomes, from here to the end; never edited by hand. -->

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
