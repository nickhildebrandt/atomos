# 0077 — A test on the virtual clock

**Date:** 2026-11-01
**Question:** The long run (Q-266) lives on QEMU's virtual clock (`icount`),
which an idle machine's time races ahead on (measurement 0061). Does
`atomos test` work with a machine on it -- its prober beside it, every claim
asked from inside and from the network -- and what does it cost?
**Answer:** **With the machine alone on the virtual clock, yes: every claim
of the neighbours' router held, the run 139 s of the host's with the build
cached.** With the prober on it too, no: five claims asked from the network
failed, the router "not answering" on any port, as each of the prober's own
timeouts passed while it idled for an answer -- in a moment of the host's.
The prober keeps the real clock.

---

## Input

The router of `crates/atomos-cli/tests/fixtures/neighbours`, built and
tested by `atomos test` at commit `b56ecb3` and the change to it this
measurement belongs to, with `--leave-out disturbing --leave-out breaking`:
138 claims, the prober on the one wire.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; the owner's desktop beside
it. QEMU 10.0, TCG on one host thread for the machine on the virtual clock.

## Method

`ATOMOS_TEST_CLOCK=virtual atomos test router.atomos.yaml ...`: the machine
started with `-accel tcg,thread=single -icount shift=auto,sleep=off -cpu max`
in place of `-enable-kvm -cpu host`, everything waited for twenty times as
long. First with the prober on the virtual clock too, then with it on KVM.

## Raw numbers

| | Prober on the virtual clock | Prober on KVM |
| --- | ---: | ---: |
| The whole run, the host's seconds | 313 (build not cached) | 139 |
| Start the prober | 1 min 46 s | 7.3 s |
| The router's answers from inside | 1 min 56 s | 1 min 59 s |
| Claims held | 133 of 138 | 138 of 138 |

The router's boot, by its own clock: 24.2 s of the kernel's and 1 min 24.2 s
of userspace -- 1 min 48 s, as long as the host took for it: a booting
machine is busy, and the virtual clock leaps only when it idles. The five
that failed with the prober on the virtual clock were all the prober's,
asked from the network: `services:dhcp/lan`, `services:resolver/lan`,
`services:ntp/lan`, `firewall:echo/lan`, `firewall:answers/lan`.

## What it means

- **The prober keeps the real clock**: a question it asks of a machine on
  the virtual clock is answered in the host's time, and its own clock must
  wait for it in the host's time too.
- **The two clocks drift apart as the machine idles**, which the long run
  plans for ([the plan](../planning/the-long-run.md)).
- **A test on the virtual clock costs about two minutes for a boot** of a
  router, where KVM takes some twenty seconds: an hour's run boots it once.

## What is not measured here

The long run itself -- a day and a half of the machine's in an hour -- and
the periods it shortens; and what wakes an idle machine, which bounds how
fast its time can race.
