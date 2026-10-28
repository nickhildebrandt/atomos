# 0069 — One prober for every test

**Date:** 2026-10-27
**Question:** A link between sites is proved by an acceptance test of its
own, two routers booted, 674 s alone -- a quarter of that, some 170 s, added
to a merge tier at 3,483 s, over its hour. Every acceptance test that runs
`atomos test` builds the prober, the machine at the other end of every wire,
into a cache of its own, from nothing but the downloads: the same image every
time. What does building it once cost, and what does each test give back
when it finds it built?
**Answer:** **About 46 seconds a test.** The prober now builds with a cache
of its own beside the test's, and the acceptance tests share its directory:
the site-reached test took 262.8 s with the prober built cold, and 216.5 s
the next time, the machine still built from nothing. Some twenty tests stand
a prober up: some 900 s of work, around 230 s of the merge tier, four at a
time -- more than the link's test costs.

---

## Input

`a_desk_reaches_the_router_s_site_by_its_name_trusting_the_instance_s_root`
of `crates/atomos-cli/tests/qemu.rs` with the change, run twice in a row by
`cargo test --features qemu`, the shared prober's directory
(`target/tmp/acceptance-prober`) empty before the first.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it. KVM.

## Method

The test's time as the test program reports it, each run: the first builds
the prober into the shared directory, the second finds its steps there and
builds it from them. Before the change, the same test alone took 243.6 s
(measured beside the work on project tests) and 265.7 s in the gate.

## Raw numbers

| Run | The prober | The test |
| --- | --- | ---: |
| Before, alone | built from nothing, in the test's cache | 243.6 s |
| First | built from nothing, in the shared directory | 262.8 s |
| Second | built from its cached steps | 216.5 s |

## What it means

- **The prober is built in a cache of its own**, `prober/cache` beside the
  test's, its downloads the test's cache's, linked in by where they really
  are. Its steps are never the machine's, so a test of a machine built from
  nothing still finds it built. The lock that kept two tests on one cache
  from building it at once keeps tests sharing it apart the same way.
- **The acceptance tests share one prober directory** under `target/`, as
  they share the downloads already: it is the test's, not what is tested.
  The first test of a run that finds it cold builds it; the rest take a
  lock's turn each.
- What the next acceptance test costs is still paid for first.

## What is not measured here

The merge tier whole, which the gate that commits it says.
