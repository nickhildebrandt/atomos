# Interfaces: what atomos promises

The runbook of the kind *interface* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
point 8, [the maintainers' part](README.md)): the configuration's keys,
the command line -- its tree, flags, outputs and exit codes --, the
settings' definitions, the protocols between machines, our stored
formats, the module interface, the API standard and the release index's
format. **Before 1.0 nothing keeps compatibility** ([decision
0082](../decisions/0082-no-compatibility-before-1-0.md)): a removed or
renamed spelling is refused at its line with an error naming the
decision, never translated, and our own files carry no version number
(Q-535, CONTRIBUTING §13a). **From 1.0, N and N-1 work together**
everywhere (Q-583), a change expands before it contracts, and what is
removed was warned of for a release first.

## Trigger

- **A change that alters a promise**, in the block that makes it: a key
  of the configuration added, renamed or removed; a command, flag, output
  or exit code of the command line; a setting's definition; a stored
  format's form; a protocol's message; the module interface; a rule of
  [the API standard](../api/standard.md).
- **A date**, from 1.0: a form deprecated for a release, whose removal is
  then due.
- **A source's new series** that changes what atomos promises through it
  ([sources.md](sources.md), Before, 5).

## Roles

- **The lane** whose block changes the promise: makes the change, its
  records and its tests in the same block.
- **Review** (the coordinator's, and the standing review's): reads a
  change of the command line's surface or the schema as a change of a
  promise (CLI-095 of [the command-line standard](../cli/standard.md)).
- **The owner**: is asked again at 1.0 whether decision 0082 ends then
  (Q-452); decides a promise the rulebook does not cover.

## Before

1. Is it before 1.0? Then decision 0082 holds: no former spelling kept,
   no alias (CLI-082), no migration of a project's files, no repair of
   state an older image left.
2. Read the rules of the promise's kind: [the command-line
   standard](../cli/standard.md) (its grammar and renames), [the API
   standard's versioning](../api/standard.md#versioning-and-compatibility),
   [the schema](../schema/README.md), [the migrations of a module's
   state](../build/migrations.md), CONTRIBUTING §13a.
3. Read who reads the promise: a project's configuration (`atomos
   validate` refuses what it does not know), a machine of the version
   before (Q-583), a client of the API, the documentation's shown
   commands.

## Steps

### Before 1.0

1. Make the change in the one place that defines the promise: the
   schema's type, the command line's grammar, the format's one reader and
   writer (`ci/technologies.tsv` names its owner, C-TECHNOLOGIES-1).
2. A key of the configuration whose function left the language gets its
   entry in `crates/atomos-config/src/schema/removed.rs`, which refuses it
   at the place it is written and names the decision that took it; a key
   renamed is no entry there -- the parser refuses it as unknown and
   offers its block's keys, the successor among them.
3. The command line's surface is written again from the grammar:
   `ATOMOS_BLESS=1 cargo test -p atomos-cli --lib command_line::surface`
   writes [its surface](../cli/surface.txt), read in review as the
   change of a promise.
4. Every page that shows the promise changes with it: [the command
   reference](../../manual/src/reference/commands.md), made from the
   grammar, and the manual's pages, whose `atomos` command lines
   are parsed by the grammar (`cargo test --locked -p atomos-cli --test
   documented`), and [the schema's fields](../schema/fields.md), held by
   their test.
5. A module's state in a new form is moved by its migration, declared as
   [the migrations](../build/migrations.md) say and checked by their
   breaking-change check.

### From 1.0

1. Classify the change against the interface ledger of the release before
   it: **compatible** (it adds or widens), **deprecating** (the old form
   still works, `atomos validate` warns of it, the notes name it and its
   replacement), or **removing** (only a form that was deprecated for at
   least one release).
2. Expand, then contract (Q-583): a reader ignores fields it does not
   know, a new behaviour is switched on only after every member is
   finalised on the new version (Q-582), and the version before runs
   beside the new one in the test that runs every version against the one
   before.
3. A setting's definition evolves by its name -- an alias, a total
   conversion -- never by a version number in the file (Q-535); the
   conversions are the block settingsevolution's.
4. The API's changes follow [its versioning
   rules](../api/standard.md#versioning-and-compatibility): a breaking
   change only in a new major version, after its deprecation period.
5. The interface ledger -- every promise recorded per release and compared
   by one check, reporting before 1.0 and refusing from 1.0 -- is the
   block interfaceledger, not built; until it lands the classification is
   review's.

## Checks after

- `cargo test --locked -p atomos-cli --test documented`: every `atomos`
  command line a page of `docs/` or the manual shows is one the grammar
  takes, and every transcript that can run is run.
- The surface's test: [the surface](../cli/surface.txt) is what the
  grammar writes.
- `atomos-config`'s tests: every removal refused at its line with its
  decision, every row of [the schema's fields](../schema/fields.md) held
  to its kind.
- Stage 1's rules of the formats (C-TECHNOLOGIES-1, C-FORMATS-2), and
  C-FORMATS-3: a format of ours names itself with no number.
- From 1.0, the ledger's comparison (interfaceledger) and the upgrade
  paths' claims (the block upgradeclaims, roadmap M16.13).

## Automatic or a person's

Every change of a promise is a person's or a lane's, by its nature. The
recording of each release's promises and their comparison will be
automatic (interfaceledger); before 1.0 the comparison only reports. A
project's own check against the next release -- `atomos validate` against
the new release's ledger -- is the block projectdues'.

## Undo

Before 1.0 a change is reverted as any commit; a machine reinstalled with
the version before reads its own files again (decision 0082: no repair of
state). From 1.0 a removal is one-way for the projects that moved on: it
is made only after its deprecation, and only with the version before
still working beside the new one (Q-583).

## Records written

- the schema's type and, for a removed key, its entry in
  `crates/atomos-config/src/schema/removed.rs`;
- [the command line's surface](../cli/surface.txt), [the command
  reference](../../manual/src/reference/commands.md), the manual's pages,
  [the schema's fields](../schema/fields.md);
- a format's row of `ci/technologies.tsv`;
- a module's migration declaration;
- the decision that took a form away, which the refusal names;
- from 1.0 the interface ledger's entry and the release notes' "what
  changed" (decision 0082's consequences, as decision 0412 amends them).

## Signs of failure

- `atomos validate` refuses a project's key with a decision's number: a
  removal reached a project -- before 1.0 by design.
- The documented test fails on a command line a page shows: the page
  promises what the grammar no longer takes.
- The surface's test fails: the grammar changed without its file.
- From 1.0, the ledger's comparison names a removal no release warned of,
  or the test of every version against the one before fails.

## Deadlines

Before 1.0, none: a promise changes when the work needs it. From 1.0: a
form deprecated for at least one release before it is removed (Q-583's N
and N-1), and the API's deprecation period of its standard.

## Examples

- **Decision 0082 carried out, 2026-12-20**: every former spelling the
  configuration read and translated was refused instead, each at its line.
- **Q-535, 2026-12-23**: the version numbers of atomos's own formats -- an
  update's manifest's first line among them -- taken out.
- **A removed key**: `removed.rs` refuses the dynamic DNS's `every`, the
  project's `backup` keeping its own `every` beside it.
