# 0552 -- Claims derived once a value and the firewall's proof kept for the command: `atomos validate`'s instructions

**Date:** 2026-12-30; measured anew 2026-12-31 on the tree laid on cut 4's
base 6cfecc8e14d, and 2027-01-01 on the tree laid on cut 7's top
1e482aeb1c7, which lands
**Question:** How much of `atomos validate`'s work over the schema's
reference project (7 machines), over the reference grown by 64 desks
(71 machines), and over a gateway of 39 networks was a configuration's
claims derived again for a value they had been derived of, and the
firewall's ruleset proved again for the same four arguments -- and what
bound holds the count once each value's claims are derived once and each
proof is kept for the command by its whole key (roadmap M3.373,
REQ-BUILD-774; the coordinator's ruling D-20261230-0330)? And does the
machine as bound hit the proof kept of it as assembled?
**Answer:** On cut 7's top 1e482aeb1c7 the bench's own instrument counts
the reference at 1,013.4 M instructions against 1,612.5 M on the base
(-37.2 %), and 71 machines at 3,840.2 M against 8,318.4 M (-53.8 %), an
added machine 44.2 M against 104.8 M; what `validate` says is the same,
byte for byte, on the reference, every example project and the 71
machines. The row `validate-instructions-reference` of `ci/budgets.tsv`
is not written of this tree: the joiner sets it once on the cut's last
tree (the coordinator's ruling of 2026-12-31 23:1x), and until then the
bench names the bound it is to hold (`<= 1018460080` of the count
below). On cut 4's base, where the block was first laid, the
reference falls from 1,538.7 M to 931.7 M instructions (-39.5 %), the
reference with 71 machines from 7,816.0 M to 3,292.8 M (-57.9 %), the
gateway of 39 networks from 8,328.7 M to 4,515.5 M (-45.8 %); what
`validate` says is the same, word for word, in all three. The claims are
derived 2 times a machine (37 -> 16 at 7 machines, 357 -> 144 at 71), a
third time for a machine whose copy replaces a file atomos writes or
whose test places one; the rulesets are proved once a key (14 -> 7, 142
-> 7, 4 -> 2). The bound machine hits the proof kept of it as assembled
on every machine of the three projects. The bench's own instrument
counted 932,722,575 on that tree and 1,541,217,472 on its base, on one
host, and its bound was written `<= 938000000` of it then.

## Input

The block needsonce's tree, laid on cut 4's base 6cfecc8e14d ("before"
is 6cfecc8e14d itself, laid by `git archive` into a directory and a
target of its own beside the block's). Its first count, on develop
895eae55328, stood here before: 1,637.7 M to 979.2 M at the reference,
5,647.2 M to 3,168.9 M at 71 machines, 15,701.4 M to 8,171.3 M on the
gateway, and a bound of `<= 986000000`; cut 3's IPv6 proof
(8676d157df0) and cut 4's mends of the proof and the hardening came in
under it since, so its figures are no longer the tree's. Three projects,
each made from the tree's own files:

- a copy of `docs/schema/reference` (7 machines);
- the same copy with 64 more desks of the class `desk`, each
  `- name: desk<i>` with `file: desk.atomos.yaml`, `site: berlin` and
  `instances: many` before the entry `desk` (71 machines), as
  measurement 0534 grew it;
- `examples/office` with its gateway grown to 39 provided networks and
  157 firewall routes by assurance-r2's generator `gen_firewall.py`
  (unchanged; `gen_firewall.py examples/office <out> 39 2454546365`, the
  ring: each network to the outside and to its next three, each route 1
  to 3 ports drawn from the seed), 2 machines.

## Hardware

Azure build VMs: AMD EPYC 9V45, 64 logical processors, Debian 13, rustc
1.101.0, Valgrind 3.24.0 (Debian 13's). The table on atomos-build7 (load
average 171 at the start), the instrument's two counts on one host. A
count of instructions does not read the machine's load.

## Command lines

Each binary built as a release builds `atomos` (`cargo build --locked
--release -p atomos-cli --bin atomos`, symbols kept:
`CARGO_PROFILE_RELEASE_STRIP=none`), the base in a target of its own:

```sh
cd <copy> && valgrind --tool=callgrind \
  --callgrind-out-file=<out> <atomos> validate .
```

the count the file's `summary:` line; the calls of
`atomos_config::expectations::derive`, `atomos_ruleset::proof::prove`
and `atomos_modules::firewall::proof::held`, and the inclusive
instructions of each, read from the same file. The reference twice with
each binary. The instrument, on the tree that lands:

```sh
cargo --locked xtask bench --count-validate <tree> --into <dir>
```

What `validate` said, each project once with each binary outside
Valgrind, compared but for the durations it says (`N.N s`).

## Results

| Project | Binary | Instructions | `derive` calls | `prove` calls | `prove` instructions |
| --- | --- | --- | --- | --- | --- |
| reference (7) | before | 1,538,745,240 | 37 | 14 | 842.2 M |
| reference (7) | after | 931,695,396 | 16 | 7 | 420.6 M |
| reference + 64 desks (71) | before | 7,815,997,118 | 357 | 142 | 3,468.8 M |
| reference + 64 desks (71) | after | 3,292,797,644 | 144 | 7 | 421.5 M |
| gateway of 39 networks (2) | before | 8,328,675,104 | 11 | 4 | 6,986.6 M |
| gateway of 39 networks (2) | after | 4,515,480,379 | 5 | 2 | 3,499.0 M |

The reference's second run: 1,539,481,547 before, 931,970,687 after.

`firewall::proof::held`, the proof with the reach around it, is asked
as often before and after (14, 142 and 4 times): every asking still asks
the reach and judges it (`reach::held`); only `prove` is kept. Cut 3's
IPv6 proof, `Prover::ipv6`, is asked inside each `prove`: 14, 142 and 4
times before (32.7 M, 1,446.8 M and 0.9 M), 7, 7 and 2 times after
(16.3 M, 16.3 M and 0.4 M) -- kept with the proof, it no longer grows with
the machines. What `held` asks besides the proof is 5.7 M an asking at
7 machines and 4.0 M at 71 after: it grows with the machines, never
faster.

The instrument, on one host:

| Tree | Instructions | Exit |
| --- | --- | --- |
| the block | 932,722,575 | 0 against `<= 938000000` |
| its base 6cfecc8e14d | 1,541,217,472 | 0 against its row, `<= 1971000000` |

The bound, 0.5 % above the instrument's count rounded up to a million,
as measurement 0492 set the row's margin; the bench refuses a bound more
than 1 % above its count (REQ-CI-6135). That tree did not land: the
block was laid again on cut 7's top (below).

What `validate` said, base and change: the same, word for word -- 1,798
lines for 7 machines, 11,014 for 71, 346 for the gateway.

## Reading

Before, `validate` derived a machine's claims five times and more: for
the firewall's proof as its project assembles it, for the findings of
its file, then again as bound for its summary, its plan's proof, its
findings and its matrix. Now a `Claimed` carries them with the
configuration: derived on the first reading, taken away by every change,
so the value as read and the value as bound each derive once. The two
extra derivations at the reference (16, not 14), and the one on the
gateway (5, not 4), are the check of what
describes a file, which reads a machine before its project introduces it
to the others -- a value of its own, derived only where a copy replaces
a file atomos writes or a test places one; moving that check after the
introductions would change the order of the refusals.

The proof is the larger part. Every machine's ruleset was proved twice a
command, once as assembled for what the machines need of each other and
once as bound for its plan, the two keys equal: binding adds the root,
the SSH host authority and the sockets' profiles, none of which changes
the ruleset, what it includes, the intent or the questions the claims
ask on these projects. Kept by the whole key, the second is a hit -- and
so is every desk's after the first at 71 machines, as the 64 desks of
one class write one ruleset and ask one set of questions: 142 proofs
become 7. On the gateway the proof is 84 % of the work; keeping it takes
off almost half.

`atomos build` asks as `validate` does: one store a command, the needs'
judgement with no material (`Generated::unknown()`) and the plan with
the real material; the firewall's steps read none of the material, so
its key is the same and the build's bound machine hits the proof kept of
it as assembled, as `validate`'s does.

What stays: each module is still asked twice a machine (the brief
needsonce's Do 2: the firewall's proof refuses inside its steps, 34
other modules raise `Unsupported` in theirs and 4 may refuse through
what they call; the 3 that refuse nothing -- layers, nss, packages -- are
asked still, as leaving them out would need a statement beside their
steps that nothing checks). At 71 machines `needs_met` is 1,281 M
of 3,293 M, the reach and the steps around the kept proof.

## Laid on cut 7's top (2027-01-01)

The block laid again on cut 7's top 1e482aeb1c7 (the commit that lands,
e7cc23ff1b0 and its rewording), against that top itself, both built as a
release builds `atomos` (`cargo --locked build --release -p atomos-cli
--bin atomos`), the base in a clone and a target of its own beside the
block's, on one host (atomos-build10). Each binary counted twice by the
instrument over the block's checkout, in turn (base, tree, base, tree),
the reference and the reference grown by the 64 classes of desks the
bench itself adds (its `many:` line, 71 machines):

| Binary | Round | Reference | its own part (`atomos`) | 71 machines | a machine |
| --- | --- | --- | --- | --- | --- |
| base 1e482aeb1c7 | 1 | 1,612,456,705 | 826,924,027 | 8,318,368,379 | 104,779,869 |
| the block | 1 | 1,013,393,114 | 537,927,318 | 3,840,164,030 | 44,168,295 |
| base 1e482aeb1c7 | 2 | 1,615,434,840 | 826,946,641 | 8,322,114,686 | 104,791,872 |
| the block | 2 | 1,013,499,741 | 537,925,087 | 3,838,733,458 | 44,144,276 |

The own part at the reference: memcpy 2,963,783 -> 1,710,080 calls,
malloc 5,961,166 -> 3,142,853, free 5,982,814 -> 3,152,666 (round 1). Cut
5 to 7 made a machine dearer (cut 4's base counted 1,541.2 M at the
reference); the block takes off about the same share as on cut 4's base,
-37.2 % at the reference and -53.8 % at 71 machines. Every count exits 1
against the row as it stands, `<= 1971000000`, which lies more than twice
the bench's margin above both: the joiner writes the row once, of the
cut's last tree.

What `atomos validate` said, each binary once over the same copy at the
same path: the same bytes, durations included, on the reference (1,967
lines), each example project -- ci (69), company (650), laptop-desktop
(125), lobby (95), office (238), studio (685) -- and the 71 machines
(12,015 lines), each exit 0.
