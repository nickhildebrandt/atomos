# 0062 — Mutants of the core

**Date:** 2026-10-23
**Question:** Round 14 puts mutation testing over the core into the nightly
tier (Q-189): `cargo-mutants` changes the code a little at a time, and a
change the tests do not notice is a missing test. What does trying every
mutant of the core cost a night, how many survive the tests as they are, and
what are the survivors?
**Answer:** **4,576 mutants of the core's 87 files in 1 h 51 min, four at a
time; 395 of the 4,094 that compile survived** -- 9.6 %. Most were code that
every test ran and none checked: a module's declarations, the boundaries of
limits, the commands a claim asks and the breakers that break it, a FAT
reader that existed only as an oracle nobody's `cargo test` ran. Answered
with tests -- and two findings beyond the tests: **a literal block scalar
refused a value of several lines when a key followed it**, a defect of the
templates; and **a claim's test passed for the wrong reason**, `= crypt`
found inside `!= crypt`. After 73 tests and 42 entries in
`.cargo/mutants.toml` for what no test can tell from the code, **none
survives**, and the stage passes.

---

## Input

The working tree on `dee4fb1` and the tests written since, the core as
`ci/run-all.sh` names it for §7's 100 % coverage: 87 files of nine crates --
the planner, cache keys, the run loop, the layer and the store; the cache;
the core modules; FAT, GPT, qcow2, squashfs, the initramfs and the UKI; the
templates; the settings; the configuration's schema, coherence and claims;
the module kit; the OCI reader.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; cargo-mutants 27.1.0, Rust 1.99.1, the copies of the
workspace and their build directories under `target/` (about 65 GB while it
runs).

## Method

```text
ATOMOS_MUTATION_SHARDS=1 ci/run-all.sh mutation
```

The `mutation` stage: `cargo mutants --workspace --file <each core path>
-j 4`, each mutant tested by its own crate's tests, in a home and a
temporary directory under `target/`. Other work ran beside it -- writing
the tests below, compiling one crate at a time -- so the times are a
machine's that is not idle.

## Raw numbers

| Crate | Mutants | Caught | Survived | Timed out | Did not compile | Build and test, summed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| atomos-cache | 57 | 49 | 0 | 2 | 6 | 3.7 min |
| atomos-config | 1,491 | 1,183 | 102 | 0 | 206 | 116.2 min |
| atomos-engine | 503 | 400 | 34 | 4 | 65 | 82.1 min |
| atomos-image | 1,101 | 908 | 130 | 12 | 51 | 103.4 min |
| atomos-modulekit | 155 | 107 | 12 | 0 | 36 | 1.7 min |
| atomos-modules | 726 | 591 | 76 | 0 | 59 | 114.9 min |
| atomos-oci | 154 | 121 | 13 | 0 | 20 | 2.6 min |
| atomos-settings | 132 | 120 | 6 | 0 | 6 | 1.2 min |
| atomos-template | 257 | 199 | 22 | 3 | 33 | 11.5 min |
| **All** | **4,576** | **3,678** | **395** | **21** | **482** | **437.3 min** |

The cache's own seven survivors were found in a first run of it alone, and
its tests written before this run. The unmutated workspace took 17 s to
build and 18 s to test; a mutant 0 to 10 s to build and 0.2 to 94 s to
test, the configuration's the most -- its tests read every example and every
module's page.

## What survived, and what answered it

- **Declarations nothing asked**: every module's cache epoch, whether it
  installs packages, what it comes after -- now held to the generated table
  and to a module refused without what it names (`atomos-modules`).
- **A limit's own edge**: a pool of exactly its disks, a GPT partition from
  sector 34, a name of 36 units, a disk of exactly 68 sectors, a stub of
  exactly 16 MiB, an image exactly at its limit, a directory of exactly 128
  entries -- each now accepted in a test, and the next one refused.
- **What only an oracle checked**: FAT32 read back by a reader of the test's
  own, qcow2 through its tables, the squashfs reader holding each directory
  entry's type and inode number to the inode, the backup GPT header in the
  disk's last sector.
- **Claims' commands and breakers**: every program a claim runs is one the
  image has; an account's breakers run against a copy of the four account
  files; a kernel setting's breaker sets another value of its own kind; a
  profile's breaker keeps and restores its own keyfile.
- **Equivalent mutants**: or and xor of bits that never overlap, a buffer's
  or a window's size, a hash that only spares a comparison, a boundary no
  input reaches, a log line's number -- 42 entries in `.cargo/mutants.toml`,
  each with why. Where the code itself said a thing twice, it says it once
  now: the engine's bound on a template's work, a cache with a `Default`
  nobody used, a capacity hint, an overlap test that masked twice, an app's
  restart policy that was the default's.
- **Mutants that run away**: a list that grows without end in the initramfs
  writer's walk of a path's parents, and a search for a FAT table's size that
  never moves on, ran -- unbounded, in a second run -- for 37 minutes each,
  pushed 8 GB of the machine into swap and left sandboxes behind, waiting on
  a pipe. The two are written as iterators now, which have no count to get
  wrong; and the stage runs its mutants in a scope of the user's own,
  bounded to 24 GiB, which the kernel stops a runaway in rather than the
  machine -- and which is stopped, with whatever was left in it, when the run
  is done.

## What it decides

- **The whole core every night**: under two hours four at a time, so the
  `mutation` stage's default is one part, every mutant; a shorter night
  splits it (`ATOMOS_MUTATION_SHARDS`).
- **The core, not the workspace**: the command line's build path is reached
  only by the acceptance tests, which a mutant cannot boot -- a first run
  over the whole workspace found 16,795 mutants and a day's work, most of it
  the CLI's 37 s of vault tests per mutant.

## Tried again

Of what the first run did not catch, with the tests and the entries above
(`ATOMOS_MUTATION_AGAIN=1 ci/run-all.sh mutation`): 568 mutants in 14 min, 42
surviving; 45 in 7 min, 3; then 22 -- the ones that run out of time -- and
none.

## What is not measured here

A whole run again from the start, with the tests and the bound; the run on
an idle machine, the effect of more jobs at once, and the acceptance tests
as a mutant's tests.
