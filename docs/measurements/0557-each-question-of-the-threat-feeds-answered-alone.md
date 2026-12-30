# 0557 -- Each question of the threat feeds answered alone: `atomos validate`'s instructions

**Date:** 2026-12-30
**Question:** How often did `atomos validate`, over the schema's reference
project (7 machines), derive a machine's whole DNS threat protection
(`threats::derived`: the feeds, the names never refused with every name
in use among them, the allowances), what its fetcher fetches
(`threats::fetched`) and the names a configuration uses
(`Config::names_in_use`), and for whom? How much of its work was that, and
what does it count once each question that asks only whether
there is a protection, which feeds it takes, whether the fetcher fetches
and whether the firewall's sets are filled is answered alone (roadmap
M3.377)?
**Answer:** **1,607,184,543 instructions** on the block, against
1,694,740,568 on its base, on one host. The row
`validate-instructions-reference` of `ci/budgets.tsv` stays at
`<= 1971000000` while the cut that carries the block is laid: two more of
its blocks lower the same row, so linejoin counts `atomos validate` once
on the cut's last tree and sets the row in the cut's closing commit, this
record among its sources (the coordinator's ruling of 2026-12-31
23:17). Answering each question of what it asks alone takes 87.6 M
instructions off the reference on one host, 1,694.7 M to
1,607.2 M (-5.17 %). `threats::derived` ran 478 times and now 24,
`threats::fetched` 886 times and now 24, `names_in_use` 506 times and now
38. Of the 478 derivations, 286 came from `fetched`, which the telemetry's
providers asked 464 times (each state place asked whether the firewall's
sets are filled, by deriving everything) and the confined daemons 310
times (155 directly and 155 through `fills_sets`); `Config::keeps`
derived the protection 94 times to ask whether there is one. What is left
are the readers of the protection, each a reader of one configuration
value, which the brief's second part holds once a value: 24 derivations
-- the resolver's claims 12, the decisions 4, the threats module's steps
4 and 4 more through its `fetched` -- and 24 of what is fetched -- the
threats module's steps 14, the decisions 10 where the machine is not
protected.

## Input

The line's tip b2aa9f89841 (2026-12-30, 13:59), and the block derivedonce
staged on it. The project: a copy of `docs/schema/reference` (7 machines).

## Hardware

Azure build VMs: AMD EPYC 9V45, 64 logical processors, Debian 13, rustc
1.101.0, Valgrind 3.24.0 (Debian 13's). Base and change counted on
atomos-build17 in one run (load per core 0.68 at its start); the base's
callers read on atomos-build16 (load per core 1.96), the change's on
atomos-build17: how often a function is called is the program's and its
input's, the same on every host, where the instructions are counted on
one. A count of instructions does not read the machine's load. The
brief's figures, 430 derivations and 226 askings of the names in use,
were read by foldtrainb6's helper on an earlier tree of the line; they
are not counted again here.

## Command lines

The instrument, on the change and then, in the same directory, on its base
(the change taken back by `git apply -R`), each after
`cargo --locked xtask release programs`:

```sh
cargo --locked xtask bench --count-validate . --into <dir>
```

The callers: each tree built again with the release profile but
`strip = "none"` and `debug = "line-tables-only"`, `threats::derived`,
`threats::fetched` and `Config::names_in_use` kept out of line
(`#[inline(never)]`) and each made to print its callers' frames from a
backtrace where `DIAG_TRACE` is set -- a patch of the measurement's,
never committed -- then

```sh
cd <copy> && valgrind --tool=callgrind --callgrind-out-file=<out> <atomos> validate .
callgrind_annotate --tree=caller --inclusive=yes --threshold=99.5 <out>
cd <copy> && DIAG_TRACE=1 <atomos> validate .
```

the calls counted by the printed lines, and their callers by callgrind's
tree.

## Results

The instrument:

| Tree | Instructions | Exit |
| --- | --- | --- |
| base b2aa9f89841, atomos-build17 | 1,694,740,568 | 0 (its own row, `<= 1971000000`) |
| the block, atomos-build17 | 1,607,184,543 | 0 |
| base b2aa9f89841, atomos-build16 | 1,693,367,491 | 0 |

The calls, base (callgrind's inclusive instructions) and change:

| Function | Base calls | Base inclusive | Change calls |
| --- | --- | --- | --- |
| `threats::derived` | 478 | 83.8 M (4.95 %) | 24 |
| `threats::fetched` | 886 | 59.0 M (3.48 %) | 24 |
| `Config::names_in_use` | 506 | 42.1 M (2.48 %) | 38 |
| `schema::telemetry::providers` | 464 | 30.8 M | below the threshold |
| `Config::keeps` | 2,627 | 35.5 M | below the threshold |
| `hardening::confined_daemons` | 155 | 49.0 M | 155, below the threshold |

`threats::fetched`'s callers on the base: the telemetry's providers 464
(through `fills_sets`), the confined daemons 310 (155 directly, 155
through `fills_sets`), the firewall's claims 37, the resolver's claims
37, the threats module's steps 14, the requirements 14, the decisions 10.
`threats::derived`'s: `fetched` 286, `Config::keeps` 94, the confined
daemons 52, the resolver's claims 24, the matrix of protection 10, the
decisions 8, the threats module's steps 4. `Config::names_in_use`'s:
`threats::passed` 478, the project's check of subdomains 21 (once a
network with a subdomain and a machine), each machine's own check 7.

The change's, every call by its caller:

| Function | Caller | Calls |
| --- | --- | --- |
| `threats::derived` | the resolver's claims (`expectations::dns::threats`) | 12 |
| `threats::derived` | the decisions (`decisions::threats`) | 4 |
| `threats::derived` | the threats module's steps, `of` and `fetched` | 4 + 4 |
| `threats::fetched` | the threats module's steps | 14 |
| `threats::fetched` | the decisions, where the machine is not protected | 10 |
| `Config::names_in_use` | `threats::passed` | 24 |
| `Config::names_in_use` | the project's check of subdomains, once a machine | 7 |
| `Config::names_in_use` | each machine's own check of subdomains | 7 |

What `validate` said, base and change, each project once with each
release binary outside Valgrind on atomos-build17, every example project
(`ci`, `company`, `laptop-desktop`, `lobby`, `office`, `studio`) and the
reference: the same, byte for byte, and the same exit, 0 -- 61, 644, 117,
88, 235, 1,912 and 667 lines.

## Reading

A question of the threat feeds was answered by deriving all of them:
whether a machine is protected by deriving its protection, whether its
fetcher fetches anything by deriving what it fetches, whether its sets
are filled by the same -- and the dearest part of that derivation, the
names it never refuses, is what none of those questions reads. Each
question now has its own function, which asks what it reads: the `dns`
block (`protected`), the project's feeds the machine takes (`resolved`,
`feeds`, `fetches`) and the firewall's feeds and countries
(`fills_sets`). The derivation stays the one way to the names never
refused, and is left to its readers. A test holds each answer to the
whole derivation's over every configuration there is.

The project's check that no subdomain hides a name asked each machine's
names in use once for every network with a subdomain; it asks them once a
machine (21 to 7 on the reference).

What is left of the brief: the 24 derivations are readers of one
configuration value -- the resolver's claims, the decisions and the
threats module's steps, each derived for the machine as its project
assembles it and as bound, and the claims more than once (needsonce
takes those to two a machine). Holding the protection once a value is
the second part, in needsonce's `Claimed` (the coordinator's ruling of
2026-12-30). The next of this kind in the same output: `openings::openings`,
877 calls (12.2 M), every opening of a machine derived again for each of
some twenty readers -- the second part's too. Of the same size but not
of this kind: the engine's order of the steps, which asks of every pair
of steps whether their places meet (`Places::meets` 38,819 calls,
35.9 M, `Place::meets` 676,212), and the breakers' drop-in texts
(`DropIn::laid`, 3,998 calls, 53.0 M), each a different text of the
claims' own.
