# 0084 -- How long a machine settles

**Date:** 2026-12-08
**Question:** How long do a booted machine's claims take to hold, now that
F12 took Caddy and its certificates away? The test daemon asks a claim that
fails again, once a second, for a settling time that was ninety seconds,
set for Caddy to try again for a certificate (F12's follow-ups, M1.7).
**Answer:** **The latest claim to hold took 36.6 seconds: a router's clock
synchronising. A lease over a bond in LACP took 15.** Nothing else came
near. The settling time is now sixty seconds, for the test daemon and the
prober alike: it covers both with room for a loaded host, and covers the
forty-five seconds NetworkManager waits for a lease before it gives up.
Ninety cost a round half a minute more wherever a claim fails on purpose:
a machine whose cable a test has pulled waits the whole time.

---

## Method

Three acceptance tests run by hand on develop f8a24759, one after another,
on the build machine alone (`cargo test -p atomos-cli --features qemu
--test qemu -- --exact <test>`, release binaries built first):

- `a_router_serves_its_network_to_a_machine_on_it`: the router and the
  client behind it, the client's network over a bond in LACP;
- `a_virtual_machine_opens_its_vault_from_its_hypervisor`: the vaulted
  machine, which dials its provider over PPPoE;
- `atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`:
  the gateway, whose serial log `atomos test` keeps where the copy below
  did not look; not measured.

Each machine's serial log was copied while it ran, since a test that
passes takes its workspace with it. The test daemon says each claim the
moment its answer is settled (`round` in `crates/atomos-testd/src/main.rs`):
a claim that holds at once during its first pass, one that fails when it
holds or when the settling time is over. A claim's time to hold is its
`TESTD` line's time less `Starting atomos-testd.service`, per boot, and per
round where one boot has several.

## Results

| Machine | Round | Longest to hold | Round ends |
| --- | --- | --- | --- |
| Client behind the router | first | `networks:up/private` 15.1 s (the bond's lease); `time:synchronised` 24.3 s | 24.3 s |
| Router | first | `time:synchronised` 36.6 s | 90.2 s: `networks:aggregated/private` fails and is waited for to the end |
| Router | after the cable is pulled | -- | 90.6 s: four network claims fail on purpose, each waited for to the end |
| Router | after it is back | `networks:aggregated/private` 3.7 s | 3.7 s |
| Vaulted machine | first | its claims of the world fail at once, told to (`atomos.failing`) | 21.6 s |

## What follows

- `SETTLING` is sixty seconds in `atomos-testd`'s daemon and in its prober.
  Each counts it from the end of its own round's first pass over every
  claim, not from the round's start (finding L, 2026-12-14), so the prober
  gives the machine as long as the daemon does, though not over the same
  seconds. The times above are from the service's start on KVM, where the
  pass takes seconds; on the long run's emulated processor the pass alone
  took about 107 s (106.6 s from testd's start to its summary), and a window
  counted from the round's start had run out before any claim was asked
  again.
- A round in which a claim fails on purpose ends thirty seconds sooner.
- The gateway's own log is the one not read: `atomos test` keeps it under
  its cache, two levels deeper than the copy looked. Its claims are the
  same kinds as the router's.
