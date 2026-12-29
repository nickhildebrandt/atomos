# Departures: dated exceptions

The runbook of the kind *departure* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md),
[the maintainers' part](README.md)): every exception that stands for a
time -- a debt of a list of `ci/`, a test in quarantine, a test of
something on its way out, temporary code, a double of a core technology,
a stopgap that stands, a figure that only falls (surviving mutants,
coverage gaps), a workaround that waits for an upstream's fix. An
exception expires and cannot be forgotten (decision 0279 §5); a stopgap
is allowed only where its right form waits for something else or goes
away anyway, and no new one is opened (D-20261227-1526-3); nothing makes
an interim form where the lasting one can be built (D-20261226-1701).

## Trigger

- **A debt's day comes near**: the lint stage says each debt in its last
  14 days and each past its day; a debt past its day -- a row of
  `ci/obsolete.tsv` among them (the rule written for D-20261224-0210,
  CONTRIBUTING §9, item 3) -- is refused where work lands, by `cargo
  xtask validate fold`, and in the release tier, by `contract/expiry`, never
  by a block's stages (decision 0412 point 6, PF6 answered (a)).
- **A test in quarantine** reaches its last day, seven days after it
  entered (decision 0358), or passes 300 times in a row.
- **A row of `ci/obsolete.tsv`** reaches its day, at most 14 days.
- **The work a departure waits for lands**: its roadmap row is built, the
  upstream fix it waits for is released.
- **A block opens one**: a breach it cannot avoid until another block's
  work lands.

## Roles

- **The carrier**: the lane of the roadmap row a debt names (`row:`); it
  ends the departure in the block that does the work.
- **The block that opens a departure** writes its row with its day and
  its carrier.
- **The owner, and the coordinator under his rules**: a later day or a
  standing exception is a grant (`granted: Q-<n>`), never a lane's; a
  double needs the grant the owner gave (D-20261226-2249).
- **QA**: folds rows that two blocks changed with `cargo xtask fold merge
  --kind rows <path>`, never by hand.

## Before

1. Read the list's header: `# kind:` (data or exceptions), `# columns:`,
   and why the list is of its kind (CONTRIBUTING §10, "Lists of data and
   lists of exceptions").
2. Read the row: its subject, its `until:` with its `row:`, or its
   `granted:`, and its reason.
3. Read the roadmap row it names: its Done, and whether its work still
   ends the debt; a row closed unbuilt ends nothing.
4. For a quarantine: the proof -- two runs of the same tree that differ,
   on a commit of the base's history -- and that the test is no test of
   security, which never enters (CONTRIBUTING §7a rule 15).
5. For an obsolete row: the owner's decision that takes the thing away and
   the brief that removes it, both by their ids (D-20261224-0210).

## Steps

### Opening a departure

1. Ask first whether the right form can be built now; if it can, it is
   built and nothing is listed (D-20261227-1526-3).
2. Write the row in the list whose rule it breaches, in the list's
   columns: `until: <YYYY-MM-DD>` no more than 92 days after the day of
   the commit that writes it -- its author's day in UTC, which a rebase, a
   pick and an amend keep, so that a commit amended days later is
   written anew with `git commit --amend --reset-author` -- with `row:
   M<milestone>.<item>`, the roadmap row whose work ends it; or `granted:
   Q-<n>` where the owner granted it. Its reason says why.
3. A pause kept as a debt needs its grant in `ci/owners.tsv` beside its row
   of `ci/pauses.tsv` or `ci/polls.tsv` (CONTRIBUTING §5d rule 44).
4. A test enters `ci/quarantine.tsv` only with its proof, its owner and
   the roadmap row that mends it; its last day is seven days after it
   entered.
5. `cargo xtask validate` (stage 1) passes with the row.

### Ending a departure

1. The block that does the work deletes the row in the same commit as the
   work: a debt is ended by what ends it, never later by a sweep.
2. A quarantined test leaves when it passed 300 times in a row under the
   condition it failed under.
3. A figure that only falls -- a file's coverage gap in
   `ci/coverage-gaps.tsv`, the surviving mutants -- is lowered to what was
   measured (`cargo xtask build coverage-gaps`), never raised.

### A day that comes before its work

1. The carrier's block lands before the day: that is the way.
2. Where it cannot, the day is moved later only by the owner's grant, a
   settled question the row then names (`granted: Q-<n>`); C-LISTS-2
   refuses a day moved later without one, commit by commit.
3. A row past its day is never deleted to make a landing pass: the work,
   or the grant, ends it.

### Many rows on one day

On 2027-01-31, 2027-03-22 and 2027-03-24/25 hundreds of rows end at once
(of `ci/pauses.tsv`, `ci/root-examples.tsv`, `ci/said-tests.tsv`,
`ci/cli-standard-gaps.tsv` among others). No tree in flight turns red on
such a day; from it every landing that ends none of them is refused, and
so is every release, until they are ended. Their carriers are told 14 days ahead by the lint
stage's notes; the coordinator orders their blocks so that each lands
before its day.

## Checks after

- C-LISTS-1 in stage 1: every list declared, every row of its columns,
  every debt tied to an open roadmap row and its day, where a commit
  writes it, within 92 days of that commit's day, every grant a settled
  question.
- `cargo xtask validate fold` at every landing: no debt past its day the
  stack does not hold, and one of the stack's ended where it holds some;
  `contract/expiry` in the release tier: no debt past its day.
- C-LISTS-2 over the change, commit by commit: no day moved later and no
  figure raised without a grant.
- C-QUARANTINE-1 and C-QUARANTINE-2 for the quarantine.
- The obsolete list's rule (`atomos_conformance::obsolete`): a row more
  than 14 days after its first commit, or naming no test of the tree,
  fails.

## Automatic or a person's

| What | Today | Once built |
| --- | --- | --- |
| the notice 14 days ahead | automatic, in the lint stage's notes | a dated item to the carrier (watchall) |
| a row past its day | automatic: the landing and the release refused, a note in stage 1 (clockonce) | the same |
| one place for every departure | about 30 lists of one grammar | one ledger on one type (departuresledger) |
| ending a departure | the carrier's block | the same |
| a later day | the owner's grant | the same |

## Undo

A row ended by a block comes back with the block's revert, with its old
day. A revert lands whatever the calendar where its change is the exact
inverse of the block's, judged on the trees (the coordinator's ruling of
2026-12-29 10:50; decision 0424 point 7); one with a line more is held
as every landing is. A row it brings back past its day is then the
carrier's to end again, as the landing's notes and the release tier say.
A grant is withdrawn only by the owner.

## Records written

- the list's row, and its deletion;
- the roadmap row's Done, which C-LISTS-1 reads;
- `ci/quarantine.tsv` and its ledger of entries;
- a settled question in [the questions](../QUESTIONS.md) for a grant;
- an entry of [the escape ledger](../escapes.md) where the departure hid
  a defect that escaped its stage.

## Signs of failure

- `cargo xtask validate fold` refuses a landing that brings a debt past its
  day or ends none of the stack's, or the release tier's
  `contract/expiry` fails on one, naming the list, the row and the day;
  the lint stage notes it in every run before.
- C-LISTS-2 fails on a day moved later or a figure raised without a grant.
- A quarantined test fails every gate again after its seven days.
- The lint stage's notes list many rows of one day: a cliff day comes.

## Deadlines

- a debt: at most 92 days after the day of the commit that writes it,
  told 14 days before;
- a quarantined test: seven days after it entered;
- an obsolete row: at most 14 days;
- a double of a core technology: its own last day, at most three months
  out (D-20261226-2249).

## Examples

- **`ci/pauses.tsv`**: 182 rows of a test's pauses (205 sites) kept as
  debts, every one ending on 2027-03-22 and removed by roadmap row
  M0.171.
- **The quarantine** (decision 0358): a test's proof on a commit of the
  base's history with two runs that differ, its owner, its last day seven
  days after entry; a test of security never enters.
