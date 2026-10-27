# 0068 — The round a breaking boot asked again

**Date:** 2026-10-27
**Question:** The merge tier went past its hour by eight seconds at
`6cc450f`, every stage passing, its own time varying by some eighty seconds
from one run to the next -- 3,529 s, 3,544 s, 3,562 s, 3,608 s. It needs
minutes to spare. The second-slowest acceptance test, which answers every
claim the gateway's image carries, breaks each and boots one made untrue,
took 1,306 s in that run: where does it spend them?
**Answer:** **In the boot that breaks, most of all -- and its first 150
seconds asked again what the first boot had just answered.** That boot
began with the prober's whole round, port scans and all, only to learn which
claims held, which the first boot's round had said a few minutes before.
Handed `unasked`, the prober stands on its wires and asks nothing until it
is asked on its line, and what is broken is what held at the first boot:
the breaking boot went from 704 s to 598 s, the test from 1,258 s to
1,143 s, and every claim was still broken, asked, mended and asked again.

---

## Input

`atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`
of `crates/atomos-cli/tests/qemu.rs` at `6cc450f` with the link's tunnel in
progress beside it, run alone by its test program with `--exact` and
`ATOMOS_TIER=merge`, as the `effect` stage runs it.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it. KVM.

## Method

As measurement 0067: the test run alone, every five seconds the processes it
started -- the build, each QEMU, each `atomos test` -- with the time since it
began, and each line the image's and the prober's consoles printed, with the
time it was seen. Run as it was, and again with the prober handed `unasked`
on the boot that breaks.

## Raw numbers

| Phase | As it was | `unasked` |
| --- | ---: | ---: |
| Build | 46 s | 46 s |
| `atomos test`, first boot: every claim answered | 211 s | 211 s |
| `atomos test`, breaking boot | 704 s | 598 s |
| `atomos test` of the image with one claim untrue | 221 s | 222 s |
| **The test, alone** | **1,258 s** | **1,143 s** |

In the breaking boot as it was, the prober's own round ended 150 s after it
stood on its wires -- `TESTD probed summary 57 answered, 0 failed` -- and
only then was the first claim broken. Each claim it asks, broken and mended,
took 3 s to 14 s; `firewall:answers/<network>`, a scan of every port, 14 s
each way.

## What it means

- **The breaking boot asks no round of its own.** The prober is handed
  `unasked`, says an empty summary once it stands on its wires, and asks
  only what it is asked on its line; `atomos test` breaks what held at the
  first boot, with the operator's tests as this boot asks them. Nothing is
  asked less: every claim that held is broken, asked, mended and asked
  again, as before.
- **Every breaking boot of the merge tier gives back as much**: the vaulted
  machine's, the radio's, the containers', the vault copy's two, the
  provider's -- some seven, a hundred seconds or more of work each, a
  quarter of that in the stage's time, four at a time.
- What the next acceptance test costs is still paid for first.

## What is not measured here

The whole merge tier with it, which the gate that commits it says. And the
other breaking tests one by one, whose prober rounds are as long as their
networks and their audits make them.
