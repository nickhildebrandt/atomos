# 0357 -- The warm rebuilds' fetches and the store their cache keeps

**Date:** 2026-12-24
**Question:** What does a reference project's warm rebuild fetch, a
machine, and what does its cache keep of its steps that no record reaches
([decision 0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md)
section 4, BT-1's fetch count and BT-6; rows `warm-fetches-<project>` and
`warm-store-<project>` of `ci/budgets.tsv`)?
**Answer:** **Three files a machine, and nothing.** Every machine of ci,
laptop-desktop and lobby, built again where it was built and from a fresh
checkout an hour later, fetched three files -- the signed indexes of the
image's release, its updates and its security suite, which every build
asks so that a security update reaches it (docs/build/cache.md) -- and no
package, download or recipe; and after the build from the fresh checkout
the cache's steps held nothing that no record reaches, neither used lately
nor for the next collection to take. The office was not measured: its
first build stops before any step, its gateway's vault opening by its TPM
with no project vault in a checkout (below).

## Input

The tree of this block (standardsbudgets, fix round 1, on develop
247899385a, the index), its programs built debug and release with the
atomos Manual and the atomos Desktop laid beside them as the effect stage
lays them ([as a QEMU test is run](README.md#running-a-records-commands)),
on atomos-build2, 2026-12-24 17:43 to 17:53 CET. The test is M15.90's,
`warmed::every_example_built_again_runs_no_step_where_it_was_built_and_from_a_fresh_checkout`
(`crates/atomos-cli/tests/qemu/warmed.rs`), which builds each example
from a checkout, again in place, and again from a fresh checkout with its
cache aged past the hour under a cap; it reads each warm build's
`Fetched` row, a machine, and after the last build `atomos cache show`,
and says both before it judges them:

```sh
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  warmed:: --include-ignored --nocapture
```

## Results

| Project | Machines | Fetched, in place | Fetched, fresh checkout | The cache's steps after the fresh build |
| --- | ---: | ---: | ---: | --- |
| ci | 1 | 3 files | 3 files | 3,140 entries, 621.0 MiB kept; nothing used lately; nothing the next collection takes |
| laptop-desktop | 1 | 3 files | 3 files | 18,190 entries, 3.1 GiB kept; nothing used lately; nothing the next collection takes |
| lobby | 1 | 3 files | 3 files | 9,987 entries, 1.8 GiB kept; nothing used lately; nothing the next collection takes |
| office | 2 | not built | not built | not built |

The run took 556 s; the test failed at the office, whose first build
said: "the machine's vault opens by its tpm at boot, so the image carries a
vault of its own, made from the project's -- and there is no vault to make
it from at ./atomos.project.vault". The office's gateway keeps secrets in
a vault its TPM opens, and the test makes no vault for a checkout; this
block changes neither the example, the vault nor the test's builds, so the
failure is develop's, not this measurement's.

## Reading

- **The bound of the fetch gate is three files a machine**, the three
  signed indexes, and nothing else: a warm build that fetched a package or
  a download again would be one whose cache missed it. Each project
  measured has one machine; how a project of several shares the indexes
  among its machines in one command, the office would have shown.
- **The bound of the store's gate is nought**: what the build from the
  fresh checkout leaves in its steps beyond what its records reach would
  be kept by the hour's grace and taken by no build of the project -- a
  leak each rebuild would add to. What a collection takes past the grace
  is "the next collection takes"; what it keeps under it, "used lately";
  both are counted.
- **What is not measured**: the office, until its test makes the vault its
  gateway asks for; the store after an edit sequence, where the entries
  the edit superseded are kept an hour by design and the gate must age
  them first (roadmap M0.323).
