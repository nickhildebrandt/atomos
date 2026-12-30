# 0552 -- Claims derived once a value and the firewall's proof kept for the command: `atomos validate`'s instructions

**Date:** 2026-12-30
**Question:** How much of `atomos validate`'s work over the schema's
reference project (7 machines), over the reference grown by 64 desks
(71 machines), and over a gateway of 39 networks was a configuration's
claims derived again for a value they had been derived of, and the
firewall's ruleset proved again for the same four arguments -- and what
bound holds the count once each value's claims are derived once and each
proof is kept for the command by its whole key (roadmap M3.373,
REQ-BUILD-774; the coordinator's ruling D-20261230-0330)? And does the
machine as bound hit the proof kept of it as assembled?
**Answer:** **`<= 986000000`** (the row `validate-instructions-reference` of
`ci/budgets.tsv`, lowered from 1,971,000,000). The reference falls from
1,637.7 M to 979.2 M instructions (-40.2 %), the reference with 71
machines from 5,647.2 M to 3,168.9 M (-43.9 %), the gateway of 39
networks from 15,701.4 M to 8,171.3 M (-48.0 %); what `validate` says is
the same, word for word, in all three. The claims are derived 2 times a
machine (37 -> 16 at 7 machines, 357 -> 144 at 71), a third time for a
machine whose copy replaces a file atomos writes or whose test places
one; the rulesets are proved once a key (14 -> 7, 142 -> 7, 4 -> 2). The
bound machine hits the proof kept of it as assembled on every machine of
the three projects. The bench's own instrument counts 980.4 M on the tree
that lands.

## Input

The block needsonce's tree, staged on develop 895eae55328 ("before" is
895eae55328 itself, laid by `git archive` into a directory and a target
of its own below the block's target). Three projects:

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

An Azure build VM, atomos-build12: AMD EPYC 9V45, 64 logical processors,
Debian 13, rustc 1.101.0, Valgrind 3.24.0 (Debian 13's); load average
204 at the start. A count of instructions does not read the machine's
load.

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
| reference (7) | before | 1,637,650,224 | 37 | 14 | 991.6 M |
| reference (7) | after | 979,223,099 | 16 | 7 | 495.7 M |
| reference + 64 desks (71) | before | 5,647,207,780 | 357 | 142 | 1,694.0 M |
| reference + 64 desks (71) | after | 3,168,929,416 | 144 | 7 | 495.4 M |
| gateway of 39 networks (2) | before | 15,701,440,557 | 10 | 4 | 14,486.4 M |
| gateway of 39 networks (2) | after | 8,171,319,297 | 4 | 2 | 7,228.3 M |

The reference's second run: 1,637,095,822 before, 978,875,946 after.

`firewall::proof::held`, the proof with the reach around it, is asked
as often before and after (14, 142 and 4 times): every asking still asks
the reach and judges it (`reach::held`); only `prove` is kept.

The instrument:

| Tree | Instructions | Exit |
| --- | --- | --- |
| the block | 980,364,795 | 1: the row as it stood, `<= 1971000000`, more than twice the margin above it, the bench naming `<= 985266619` |

The bound, 0.5 % above the instrument's count rounded up to a million,
as measurement 0492 set the row's margin. The tree counted is the one
that lands but for this record, the roadmap's row and the row of
`ci/budgets.tsv` itself, none of which the program reads.

What `validate` said, base and change: the same, word for word -- 1,913
lines for 7 machines, 11,897 for 71, 370 for the gateway.

## Reading

Before, `validate` derived a machine's claims five times and more: for
the firewall's proof as its project assembles it, for the findings of
its file, then again as bound for its summary, its plan's proof, its
findings and its matrix. Now a `Claimed` carries them with the
configuration: derived on the first reading, taken away by every change,
so the value as read and the value as bound each derive once. The two
extra derivations at the reference (16, not 14) are the check of what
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
become 7. On the gateway the proof is 92 % of the work; keeping it takes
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
steps that nothing checks). At 71 machines `needs_met` is 1,280 M
of 3,169 M, the reach and the steps around the kept proof.
