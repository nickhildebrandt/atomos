# 0222 -- The proof's run time: a router of six networks

**Date:** 2026-12-23
**Question:** Roadmap M21.24 asks for the run time of the proof before the
version (decision 0309) measured: every `atomos validate`, `atomos render`
and build now derives the firewall's step, renders its ruleset, reads it
and proves V1 and V2. Can every validation afford that on a router of the
size the projects have, and what budget does REQ-FIREWALL-6 hold it to?
**Answer:** **About 6.5 ms.** The firewall module's step for a router of
six networks -- the ruleset of 1,182 lines of the step's inputs rendered,
read, evaluated and proved -- takes a median of 6.56 ms in a release build,
6.49 ms at least and 6.73 ms at most over 30 runs. REQ-FIREWALL-6 holds the
proof to one second of one processor, some 150 times what it takes; a
validation does not feel it.

## Input

The configuration `six_networks` of `crates/atomos-modules/tests/firewall.rs`:
- the internet reaching in on `external`;
- five networks the router provides (`office`, `lab`, `voice`, `cameras`
  and `guests`), each a /24 on a VLAN of its own, `guests` keeping its
  clients apart;
- a route from each out to `external`, everything it carries;
- `office` to `lab` on `tcp/22` and `tcp/443`, and to `cameras` on
  `tcp/554` and `udp/554`;
- SSH reachable from `office` and `lab`.

Every other choice is the recommended one (decision 0100), the threat
feeds and their screens included. The proof holds V1 over every ordered
pair of the six interfaces and an interface the plan does not name, and
V2 for SSH on each of the two networks.

## Hardware

atomos-build12, an Azure virtual machine: 64 processors (AMD EPYC 9V45
96-Core Processor), 251 GiB of memory, kernel 6.12.122+deb13-cloud-amd64,
lightly loaded by other lanes' work (load per core 0.50) when the run
began. The proof is single-threaded. Taken after the self-review's
refusals and the SYN proxy's split were added; the first run, before them,
on the same machine idle, gave a median of 6.09 ms.

## Command line

From the worktree at the state of the `rulesproof` block, through the lane's
runner (`vm-run.sh`), which runs it under `nice -n 19`:

```text
cargo test --release -p atomos-modules --test firewall the_proof_s_run_time -- --ignored --nocapture
```

The test builds the configuration, derives the step once to warm the
caches, then times 30 calls of `Firewall::steps` -- which renders the
ruleset, reads it and proves it -- each alone with `std::time::Instant`,
and prints them sorted; it fails where the median is over the budget.

## Raw numbers

```text
lines in the step's inputs: 1182; runs: [6.485639ms, 6.500029ms,
6.514892ms, 6.515944ms, 6.523635ms, 6.525798ms, 6.52706ms, 6.528973ms,
6.535223ms, 6.538877ms, 6.539078ms, 6.539088ms, 6.541131ms, 6.546209ms,
6.55397ms, 6.558036ms, 6.562633ms, 6.563274ms, 6.565408ms, 6.565768ms,
6.567731ms, 6.569273ms, 6.575883ms, 6.578587ms, 6.584246ms, 6.590195ms,
6.599869ms, 6.617294ms, 6.620199ms, 6.725967ms]; least 6.485639ms, median
6.558036ms, most 6.725967ms
```

## Conclusion

- The proof is cheap enough to run on every derivation of the plan, as
  decision 0309 runs it: no cache, no switch to skip it.
- REQ-FIREWALL-6's budget, one second of one processor in a release build,
  leaves room for the properties still to come (V3 to V5, roadmap M21.42 to
  M21.44) and for IPv6 (M21.29). What grows the work is the number of
  questions of run time a path asks: each set filled at run time or limit
  tested doubles a path where it is not yet answered. A ruleset with many
  more of them on one path than atomos writes today is where to measure
  again.
- Taken again: with `--ignored` when the firewall's template or the proof's
  evaluation changes the classes it follows, alone, in a release build.
