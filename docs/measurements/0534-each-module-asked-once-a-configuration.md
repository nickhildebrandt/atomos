# 0534 -- Each module asked once a configuration: `atomos validate`'s instructions

**Date:** 2026-12-29
**Question:** How much of `atomos validate`'s work over the schema's
reference project (7 machines), and over the reference grown by 64 desks
(71 machines), was each module asked again for the steps it had answered
already -- gathering what the steps read and deriving the plan each asked
every module of the machine as bound, and what the machines need of each
other asked every module of each machine as its project assembles it --
and what bound holds the count once each configuration is asked once
(roadmap M3.357, REQ-BUILD-770)? And for which modules do a machine's
steps as its project assembles it and as bound differ?
**Answer:** **1,961,000,000 instructions, `<= 1961000000`** (the row
`validate-instructions-reference` of `ci/budgets.tsv`, lowered from
2,721,000,000; on stack 2b's top, 2026-12-29, the row moved to
`<= 1971000000` over its 1,960.8 M, and the second part below lowers it
to `<= 1644000000`). Asking every module once for each configuration of a
machine takes 749.6 M instructions off the reference, 2,699.3 M to
1,949.7 M (-27.8 %), and 1,731 M off the reference with 71 machines,
7,735.2 M to 6,004.4 M (-22.4 %); what `validate` says is the same. The
bench's own instrument counts 1,951.1 M and 1,949.5 M on the tree that lands,
and 2,699.8 M on its base. Validate still asks every module twice a
machine: once as its project assembles it, for what the machines need of
each other (Q-464), and once as bound, for its plan. The two differ: the
trust module has work only where the instance's root is bound -- the one
difference in a machine's modules -- and the SSH module (the authority
and the certificate), the networks' modules (the sockets' profiles: a
step more, the ingress program's tags) and the updates' module (the check
of the version's own networks, a step more) plan other steps once bound;
the firewall's do not. One asking of every machine's modules costs about
750 M on the reference, 38 % of what `validate` spends now: judging the
needs of the bound machines instead would take about as much off again,
but change the order of the refusals; the brief needsonce takes it on
keeping that order (the coordinator's ruling of 2026-12-29).

## Input

The block stepsonce's tree, staged on develop f5500f95ea8 ("before" is
f5500f95ea8 itself, laid by `git archive` into a target of its own below
the block): `plan::Answers`, each module asked once for a configuration,
and gathering, the plan, the plan again with its downloads pinned and the
machine's modules read of its answers. Two projects: a copy of
`docs/schema/reference` (7 machines), and the same copy with 64 more
desks of the class `desk`, each `- name: desk<i>` with
`file: desk.atomos.yaml`, `site: berlin` and `instances: many` before the
entry `desk` (71 machines), as measurement 0368 grew it.

## Hardware

Azure build VMs: AMD EPYC 9V45, 64 logical processors, Debian 13, rustc
1.101.0, Valgrind 3.24.0 (Debian 13's). The counts by hand on
atomos-build2 (load average 55 to 115 at the start), the instrument's on
atomos-build10 (load average 110 to 137). A count of instructions does not read the machine's load.

## Command lines

By hand, from the block's directory, each binary built as a release
builds `atomos` (`cargo build --locked --release -p atomos-cli --bin
atomos`: the workspace's release profile, fat LTO, one codegen unit), the
base into a target of its own:

```sh
cd <copy> && /usr/bin/valgrind --tool=callgrind \
  --callgrind-out-file=<out> <atomos> validate <copy>
```

each project twice with each binary, the count the file's `summary:`
line. The instrument, on the tree that lands and on its base:

```sh
cargo --locked xtask bench --count-validate <tree> --into <dir>
```

which copies `<tree>/docs/schema/reference`, runs the same command there
and judges the count by the tree's own row. What `validate` says, each
project once with each binary outside Valgrind, compared but for its
timings, its own directory's name and the width of its tables' columns.

The difference of the two configurations: every example project
(`examples/ci`, `company`, `laptop-desktop`, `lobby`, `office`,
`studio`, as the examples' directory lists them) and the reference, without keys beside the project and with
the instance's root and the SSH host authority beside it, every machine
read, bound as `validate` binds it and planned both ways; each module's
steps compared (`plan::steps_of`).

## Results

| Project | Binary | Run 1 | Run 2 |
| --- | --- | --- | --- |
| reference (7) | before | 2,699,265,035 | 2,699,841,604 |
| reference (7) | after | 1,949,680,900 | 1,950,309,832 |
| reference + 64 desks (71) | before | 7,735,231,703 | 7,743,728,547 |
| reference + 64 desks (71) | after | 6,004,398,904 | 6,004,805,230 |

The instrument:

| Tree | Run | Instructions | Exit |
| --- | --- | --- | --- |
| the block (staged tree 1d327ebd2085) | 1 | 1,951,058,420 | 0 |
| the block | 2 | 1,949,532,568 | 0 |
| its base, f5500f95ea8 | 1 | 2,699,811,338 | 0 (its own row, `<= 2721000000`) |

The bound, 0.5 % above the block's first count rounded up to a million,
as measurement 0492 set the row's last one. The tree counted is the one
that lands but for this record, the roadmap's row and the row of
`ci/budgets.tsv` itself, none of which the program reads.

What `validate` said, base and change: the same, word for word, for 71 machines (12,272 lines);
for 7 the same words, a column of one table broken at another word, as
the base's copy of the project lies in a directory whose name is one
character longer.

The modules whose steps differ, as a machine's project assembles it and
as bound (steps before -> after where their number changes):

| Machine | Without keys | With the root and the authority |
| --- | --- | --- |
| reference gateway (sockets, SSH) | ingress, updates 2 -> 3, networks 7 -> 8 | trust 0 -> 1, ingress, ssh 2 -> 3, updates 2 -> 3, networks 7 -> 8 |
| reference desk and lab, studio desk, company laptop (sockets) | ingress, networks 2 -> 3 | trust 0 -> 1, ingress, networks 2 -> 3 |
| reference branch, apps, records and node, office files, studio intranet, company's three gateways and files | none | trust 0 -> 1 |
| office gw01, studio router and files (SSH) | none | trust 0 -> 1, ssh 2 -> 3 |
| laptop-desktop kq7zvx (sockets, SSH, no trust) | ingress, networks 1 -> 2 | ingress, ssh 2 -> 3, networks 1 -> 2 |
| lobby kiosk01 (sockets, no trust) | ingress, networks 1 -> 2 | the same |
| ci runner (neither) | none | none |

## Reading

Before, every machine of `validate` was asked three times: for what the
machines need of each other, as its project assembles it; then gathering
what its steps read and deriving its plan each asked again, as bound. The
two askings of the bound machine said the same -- asking is pure -- and
one is gone: the count falls by about a third of the whole at 7 machines
(-27.8 %) and a little less at 71 (-22.4 %), where the rest of the work
grows with the project too. The asking of the machine as assembled stays:
its modules differ from the bound machine's where a root is bound (the
trust module), and its steps where sockets, an SSH authority or the
version's networks are bound. Q-464 judges the project's needs before
any machine is said valid or built, of every machine as its project
assembles it, whichever machines the command was given; serving that
judgement the bound answers would bind every machine first -- a refusal
of another machine's keys or certificate stopping a build of this one --
which the order of the refusals keeps from being done. What is left, the
needs' answers asked once a machine and served the bound machine where
what a need can read of it (its modules' instances) is the same, is the
brief needsonce's (the coordinator's ruling of 2026-12-29). No module declares a
need in its project today (`Module::in_project`), so the judgement is met
whatever the modules; its asking is what finds a machine whose modules
refuse it, for every command.

## Lowered again: every atom of a dimension filled by words (2026-12-29, landed 2026-12-30)

**Question:** What bound holds `validate`'s count over the reference once
a set of all of a dimension's atoms (`Atoms::all`, `atomos-ruleset`) is
filled a word at a time instead of an atom at a time -- every class a proof
of the firewall begins from is made of such sets?

**Answer:** **`<= 1644000000`**, 0.5 % above the higher of two hosts'
counts of the tree that lands, rounded up to a million -- the row's
method (measurement 0492). The bound was first set at `<= 1649000000`
over the atom sets' commit alone (the table below); it landed on the
line on 2026-12-30 as the last commit of train F3's first landing, and
is set over what that landing counts.

**Input:** `a75bfb80b52` ("perf(ruleset): fill an atom set by words") and
its base `7017fa84d1e` (stepsonce, `b290a9c7fc5`, with the grants Q-716 and
Q-726, documents alone), each a worktree of its own on an Azure build VM of
the same kind as above, each built by `cargo xtask release programs` and
counted by `cargo xtask bench --count-validate <tree> --into <dir>`.

| Host | Tree | Instructions |
| --- | --- | --- |
| build12 | `7017fa84d1e` | 1,962,405,959 |
| build12 | `a75bfb80b52` | 1,640,018,265 |
| build17 | `a75bfb80b52` | 1,639,543,400 |

**Reading:** -322.4 M (-16.4 %) on one host; the second host counts the
same tree 0.47 M lower, within the noise above. What `validate` says over
the reference is the same byte for byte (its first form, `a15e504e953` on
`246ed522347`, counted with symbols under callgrind against its base: the
two outputs equal; libjemalloc -151.1 M -- an empty set's `calloc`, then
every atom inserted by itself, where one allocation and a word fill now
do -- libc -0.4 M, atomos's own code -332.5 M). Each set filled atom by atom
again goes past the bound: +19.7 % over the tree that lowers it.

**The landing's own counts (2026-12-30):** the landing's last tree and the
line's tip beneath it (`4038788a4cf`), each built and counted as above,
paired on one host; the second host counted the landing's code alone (the
same release code, its tests and words aside).

| Host | Tree | Instructions |
| --- | --- | --- |
| build12 | line tip `4038788a4cf` | 1,640,551,261 |
| build12 | the landing | 1,635,211,131 |
| build16 | the landing's code | 1,634,921,187 |

**Reading:** -5.3 M (-0.33 %) beneath the tip on one host. The landing's
two checks of an atom set were paired against none on one host: an atom
outside its dimension refused at its insertion in every build costs
3.95 M (0.24 %); two sets of different dimensions refused at every
combination cost 10.6 M more (0.65 %), and is asked in debug builds alone,
the combinations' algebra proven by a property test instead.
