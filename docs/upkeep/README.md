# Upkeep: the maintainers' part

What atomos must keep up, and how: for everything there is and everything
to come, what is done, when, and what to mind for compatibility, as a
working process down to the command
([decision 0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md);
the owner's order D-20261227-1526-5, 2026-12-27 15:26, priority 0). Each
page below is a **runbook**: one per kind of part, each with the same
eleven sections, so that whoever acts -- a lane, the coordinator, QA, the
owner -- finds the same thing in the same place on every page. Where a
step's tool is not built yet, the step says so and names the block that
builds it, with its roadmap row where one is claimed; nothing here is a
step a decision forbids.

This part is written for the people and agents who keep atomos itself up.
What a project's administrators keep up on their own machines is in [the
command reference](../../manual/src/reference/commands.md) and [the
modules' pages](../modules/README.md);
the same kinds hold there (decision 0412 point 11), and the finding that
tells a project what is due is built by the block projectdues.

## The seven kinds

Everything atomos keeps up is a part of exactly one kind. A change of
upstream is a source's, of a promise an interface's, of trust a
credential's, of an allowance a departure's, of what is shipped a
release's, of what atomos runs on a platform's, and of what the project
runs with a service's.

| Kind | What belongs to it | Its record today | Its triggers | Runbook |
| --- | --- | --- | --- | --- |
| Source | everything taken from outside: the base line's recipes (the kernel, firmware, systemd, OpenSSL, Mesa ...), adopted, ported and generated crates, the crates of both locks, the Rust toolchain and the base line's own (LLVM), data sets (time zones, Unicode, root certificates, the wireless regulatory database, the hardware databases, the public suffix list, fonts), the makers' finished container images (D-20261227-1526-39), the CI's host tools, the speed references (D-20261227-1526-18) | a recipe's `version`, `source` and `watch:` (`crates/atomos-base-line/data/recipes/`); a crate's `[package.metadata.atomos.origin]`; the two `Cargo.lock`s; `rust-toolchain.toml`; `crates/atomos-base-line/data/toolchain.yaml`; a generated file's `source:` in `ci/generated.tsv`; `ci/tools.tsv` | a newer version, an advisory, a series' end | [sources.md](sources.md) |
| Interface | what atomos promises others: the configuration's keys, the command line (its tree, flags, outputs and exit codes), the settings' definitions, the protocols between machines, our stored formats, the module interface, the API standard, the release index's format | the schema, the command line's grammar and [its surface](../cli/surface.txt), `ci/technologies.tsv`, `crates/atomos-config/src/schema/removed.rs` | a change (when it is made), a date (a deprecated form's removal, from 1.0) | [interfaces.md](interfaces.md) |
| Credential | keys, certificates and trust anchors with a lifetime: the release key and its successor, the Secure Boot keys, the Microsoft certificates option ROMs need (Q-323), a site's root and intermediates, SSH host certificates, administrators' keys, machines' and ACME certificates, the upstream OpenPGP keys recipes pin, Rust's release key, the release index's expiry, the web space's certificate | constants beside the code that issues each; `docs/release-key-*.pem`; `crates/atomos-base-line/data/keys/` | a date (expiry, renew before), an advisory (a compromise, a weak algorithm), a loss or theft | [credentials.md](credentials.md) |
| Departure | every dated exception: the debts of the CI's lists, the quarantine, the obsolete list, temporary code, the doubles of core technologies (D-20261226-2249), the stopgaps that stand (D-20261227-1526-3), the burn-down figures (surviving mutants, coverage gaps), a workaround that waits for an upstream fix | a row's `until:` with its `row:` or `granted:` in the lists of `ci/` (CONTRIBUTING §10) | a date (its day), a version (the upstream fix it waits for) | [departures.md](departures.md) |
| Release | each atomos release: what it holds, its signature, its place in the index, its notes | [the releases page](../releases.md); the release index (`crates/atomos-release-index`) | a green stage 3, a date (the index's expiry, the yearly review of the way from a report to its advisory, the threat model's yearly review), an advisory (an urgent fix, a weakness reported to atomos) | [releases.md](releases.md) |
| Platform | what atomos runs on: hardware families (processors, graphics, Wi-Fi, firmware), the host distributions of the host `atomos` program, the lab's devices | the scope decisions; [what a machine needs](../requirements.md); roadmap M24.15's families | a version (new firmware, a new generation), an advisory (firmware), a date (a family's or a distribution's end) | [platforms.md](platforms.md) |
| Service | what the project runs on or rents: the web space and the domain at the provider (D-20261227-1526-9), the build machines and their end, the router's VM, the public mirror, the address reports go to, every scheduled job | [the scheduled jobs](../ci.md#scheduled-jobs); the rest outside the repository today | a date (a contract's end, a renewal), liveness (a job's last good run) | [services.md](services.md) |

A kind is added only by amending decision 0412 first, then adding its
runbook here, with the eleven sections, in the same block; a part that
fits no kind is the sign that one is missing, never a page of its own.

## The record beside the part

Every part carries one record, in the file that already describes it, and
never in a second list (decision 0412 point 2). Its fields:

| Field | What it says |
| --- | --- |
| identity | how advisories name the part: a purl, a CPE, an OSV name, or a Git repository and commit |
| follows | the version, tag or commit taken; for a credential its fingerprint |
| series and end | the upstream series followed and the day its upstream stops fixing it |
| update | `automatic` (the default), `manual: <reason>` or `static: <reason>`; anything but automatic is a departure with a day |
| proves | the claims and tests that prove an update of this part |
| mind | what an update must mind: an interface it carries, a stored format and its migration, an ABI floor, a ceiling (the kernel by OpenZFS's `Linux-Maximum`), a group updated together (Mesa with LLVM) |
| undo | `revert`, or `one-way: <why>` (a dbx or SBAT revocation, a pool's feature upgrade, a raised floor), gated on a proven recovery |
| owner | a role -- the coordinator, the release lane, a crate's domain -- never a person's name |

Today each kind's file holds what the table's "its record today" names,
and nothing reads them as one. The register that reads every record by
its existing reader, adds the fields that are missing and generates the
per-part pages is the block upkeepregister; a block that adds a part
writes its record in the form its file holds today, and in the register's
form once that lands (CONTRIBUTING §10, "Every part has its upkeep
written").

## Three triggers, one item

One watch, the scheduled job `upstream-watch` ([scheduled
jobs](../ci.md#scheduled-jobs); decision 0125 §6 as amended), turns what
it finds into **dated work items**, each of a kind of part (`source`,
`credential`, `departure`, `service`) and of one of three triggers --
today the watch's own (`atomos_watch::items`); the intake's item
(`atomos_intake::item`), which decision 0412 names as the one type, holds
a version's intake alone; the block watchall2 folds the two into it
(roadmap M0.698):

- **a newer version** -- due by the intake's one rule, `atomos_intake::rule`:
  a week after it came out (`RELEASE_HOLD`); where the project maintains
  its series, a newer series no sooner than 56 days after it opened
  (`SERIES_HOLD`); at once where it fixes a severe advisory (the rule's
  rule 2: on the KEV list, exploited, CVSS 9 or more, an embargo lifted)
  that a source other than the project rates so -- KEV, NVD or a numbering
  authority not the project's own -- skipping the waiting alone, while an
  ordinary advisory, or one the project alone rates severe, bypasses
  nothing;
- **a known weakness** -- an advisory that names the part;
- **a date** -- an expiry, a renew-before day, a series' end, a departure's
  day, a contract's end, a job's last good run.

An item opens, is raised, falls unread past its read-by day, falls
overdue, closes or is withdrawn, and is said once at each. Its deadline is
14 days after it is due, 2 where it is urgent, as something in it speaks
of security (`ROUTINE_DAYS`, `URGENT_DAYS`); an urgent item is to be read
within 2 days of the day it is found or raised (`READ_DAYS`), a person
saying so with `cargo xtask component confirm`. A date item opens at its
kind's lead before the day it lapses and is overdue that day
(`atomos_watch::dates`): 14 days for a departure, 60 for a
certificate or a contract (Q-162), six months for a trust anchor's change,
a year for a series' end, 7 days for the release index's expiry, to the
owner (decisions-r6). Today the watch reads the upstreams of adopted and
generated crates, the crates of both locks, the register of technology
choices' looks and the module pages' checks (14 days before each lapses);
it reads none of the recipes, the toolchains of the base, the data sets,
the credentials, the departures or the services yet. It keeps its items in
its own state on the router's VM and publishes them beside it, with each
part's lag (roadmap M0.681): `published/items.tsv`, `lag.tsv`, `kinds.tsv`
and `read.tsv`, the last naming each source it could not read stale past
its lifetime, each saying when it goes stale
([scheduled jobs](../ci.md#scheduled-jobs)). The blocks watchall2 to watchall4 make it
read every part and every date and say a job that has stopped; the
advisories, and so the weakness trigger, are the block basefeed's (roadmap
M24.10).

## The roll

An item of a part whose record says `update: automatic` is carried out
without a person: one change open per part, prepared by the part's own
updater with its evidence -- the upstream's difference, the advisories it
fixes and brings, the crates it rebuilds, the claims of its `proves` --
gated as every change is, and reverted first where it is red, the part
then made `manual` with a dated item (decision 0412 point 4). Every other
item becomes a brief whose text is its kind's runbook with the record's
points filled in, carried out by a lane and judged by the same gates as
any change. The roll is the block autoroll, on the commands of the block
devaudit (the commands `component show` and `update` it gives `cargo xtask`); until it lands
every item is a brief.

## Where the clock judges

A date is judged in one place for each kind of fact. Whether the pin of
the Rust toolchain is current is judged where work lands (`cargo xtask
validate fold`) and in the release tier, never in a block's stages, whose
verdict must not change because the world did (CONTRIBUTING §2). So are
the days of the CI's lists (decision 0412 point 6; PF6 answered (a) by the
coordinator, 2026-12-27 20:45, under D-20261227-1953-6): a debt past its
day -- a row of `ci/obsolete.tsv` among them, whose rule written for
D-20261224-0210 is kept there -- is refused by `cargo xtask validate fold`
and by the release tier's job `contract/expiry`, and a block's stages
judge only what the tree says: a debt's form, its row and grant, and its
day no more than 92 days after the day of the commit that writes it
(CONTRIBUTING §10, "The calendar where work lands"). On the days many
rows end at once -- 2027-01-31, 2027-03-22 and 2027-03-24/25 -- no tree
in flight turns red; a landing that brings no such debt and ends one of
them lands, and one that ends none waits until they are ended (the
coordinator's ruling of 2026-12-29 10:50), but for an exact revert of a
landed commit, which goes first. A row of
the quarantine past its day is to hold only the landings decision 0424
point 5 names; until 01-redcourse builds that, it fails every run and
holds every landing. The day of the threat
model's next review is judged nowhere yet: C-THREATS-1 holds it to a year
after the last, never to the clock, and the watch reads it once the block
watchall makes it read every date.

Three judgements of the calendar still stand in a block's stages, each
to move where work lands: C-TECHNOLOGY-2's look of at most 60 days
before the run (`atomos_conformance::documents::technology`); the
hardening expectations' debt rows, held by a test of
`atomos-config` to the system clock (`expectations::hardening`, rows
ending 2027-04-18 to 2027-06-24); and the quarantine's verdict above.
The first two are roadmap M0.624 (the brief 02-clockjudgements); the
third is 01-redcourse's.

## The runbooks' form

Every runbook has these sections, as headings of level two, those and no
others, in this order (held by C-DOCS-3, CONTRIBUTING §8):

1. **Trigger** -- which items open it;
2. **Roles** -- who acts, by role;
3. **Before** -- what is read and checked first;
4. **Steps** -- numbered, each with its exact command;
5. **Checks after** -- the gates, claims and figures that judge it;
6. **Automatic or a person's** -- what runs without a person, and what
   waits for one;
7. **Undo** -- the revert, or for a one-way act its recovery proof;
8. **Records written** -- which records, rows and pages change;
9. **Signs of failure** -- what a red looks like, and where its capture is;
10. **Deadlines** -- the intake's and the kind's;
11. **Examples** -- a past run.

A section may hold headings of level three for its cases.

## What is not built yet

Each gap of today has a block that carries it; the blocks are the
coordinator's queue, and each claims its roadmap row as it is built (the
row is named here where one is claimed already; *held* is a block the
queue holds until its condition).

| Gap | Carrier |
| --- | --- |
| the record's missing fields, the register, the generated per-part pages | upkeepregister |
| the watch reading recipes, toolchains, data sets, firmware and every date; a stopped job said | watchall2, watchall3, watchall4 |
| the base line's advisories (CVE, OSV's Git ranges, the kernel's, CISA's KEV) | basefeed (roadmap M24.10) |
| the roll | autoroll, on devaudit's commands |
| one `Lifetime` for every credential, tested with the clock moved | lifetimes |
| the release key's successor read and its revocation obeyed | releasekeysuccessor |
| the release gate, the notes, the security drill | releasegate |
| the signed release index every host checks | releaseindex (roadmap M2.24) |
| the interface ledger | interfaceledger |
| one ledger of departures | departuresledger |
| firmware updates on machines | firmwarerecord (D-20261227-1912-5) |
| a project's own `due` findings and upgrade path | projectdues |
| how far behind the newest version, and since when, in every dashboard (roadmap M7.13) | dashboardpages |
| how the supply chain of the ordinary dependencies is secured (D-20261227-2012-4) | dependencypolicy |
| the commands the roll stands on, `component show` and `update` of `cargo xtask` | devaudit |
| a recipe's bump, its reverse closure and the emergency wave | patchpipeline (roadmap M24.12) |
| the map of an adopted crate's upstream names | adoptedrecord |
| the toolchain snapshot taking Rust's manifest only with its signature | snapshotsigned |
| a Rust release reaching the lines as a planned commit, its candidate tried by a job | rustrelease |
| the form of a VEX statement | securityvex |
| the publication on the web space, and how long it keeps a release | releasedeploy |
| the static release tree and atomos's own advisory feed | releasepublish |
| a change of db or dbx as a KEK-signed update | dbxappend (roadmap M4.32) |
| a change of PK and KEK | bootkeysets (roadmap M8.5) |
| the kernel's configuration cut to normal laptops and PCs | kernelcut |
| the kernel's claims | kernelclaims (roadmap M24.16) |
| the host program's start on every promised host | hoststart |
| an update refused whose kernel drops a driver a machine needs | updatedrivers, held |
| the conversions of settings | settingsevolution, held |
| the upgrade paths' claims | upgradeclaims (roadmap M16.13) |
