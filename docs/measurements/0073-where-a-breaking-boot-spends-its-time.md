# 0073 — Where a breaking boot spends its time

**Date:** 2026-10-30
**Question:** The merge tier ran at 3,477 s of its 3,600, and its acceptance
tests are four at a time, so the stage is the sum of their times over four.
Every breaking test breaks every claim its machine makes, the ones every
machine makes alike among them -- which the flagship's breaking test breaks
already. Is that where the time goes, so that those could be answered and
not broken again?
**Answer:** **No: a machine breaks its own claims in one to two minutes.**
The breaking boot's time is the prober's, breaking each claim it asks from
the networks -- 564 s on the vaulted machine, the port scans and the NTS
handshakes the most of it. Two claims were slower than they should be:
`bus:answers` waited out the daemon's minute on every machine, and a PPPoE
profile's breaker could outlast the half minute the daemon gives one. Both
are fixed: the vaulted machine's own breaking from 135 s to 45 s.

---

## Input

The three heaviest breaking tests of the merge tier --
`a_virtual_machine_opens_its_vault_from_its_hypervisor`,
`a_machine_runs_its_containers_from_the_images_its_build_baked` and
`a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for` --
run together with `ATOMOS_TIER=merge` at `d1874fe`, and a copy every five
seconds of each serial console they wrote, the breaking boot's among them,
whose run folder goes when the test ends. The daemon on each machine says a
line for each claim it breaks, `TESTD broken <word> <claim>`, and the prober
one for each it asks, `TESTD probed <word> <claim>`, each stamped by the
guest's kernel: the time between one and the next is what the second took.

## Results

The machine's own breaking, a line for each claim:

| Machine | Claims | From first to last | Slowest |
| --- | ---: | ---: | --- |
| containers | 208 | 58 s | two sites, 7 s; the resolvers, 6 s |
| vaulted | 240 | 135 s | `bus:answers`, 60 s; four profiles, 32 s |
| WLAN | 143 | 84 s | `bus:answers`, 60 s |

The prober's, breaking what it asks from the networks, each claim asked
broken and asked again mended:

| Machine | Lines | From first to last | Slowest |
| --- | ---: | ---: | --- |
| vaulted | 173 | 564 s | `firewall:answers` 110 s (four claims), `time:nts` 92 s (three), the operator's trusted page 64 s, `time:nts_audited` 39 s |
| containers | 63 | 202 s | `firewall:answers` 55 s (two), `time:nts` 31 s |
| WLAN | 17 | 82 s | `firewall:answers` 56 s (two) |

`firewall:answers` scans every port of the network, once broken and once
mended; an NTS round asks a key exchange and waits for one that does not
come. Each is what the claim is.

## The two that waited

- **`bus:answers`**: broken by holding the bus still, it was asked by
  `busctl --timeout=3`, whose timeout is the method call's. A bus held still
  holds the call up before it is made, in the handshake, so the ask waited
  out the daemon's sixty seconds. It is asked under `timeout 5` now: 60 s to
  some 5 on every machine it is broken on.
- **A PPPoE profile taken away**: the breaker waited up to a minute for no
  profile of the name to be left (followups of 2026-10-30), and the daemon
  gives a breaker half of one: killed at thirty seconds, the profile deleted
  and never put back, and every claim about it after failed. It now takes
  the connection down first, then deletes it, and waits ten seconds at most:
  30 s and a failed test to 1.4 s.

Run again with both, the vaulted and the WLAN tests passed side by side, the
vaulted machine's own breaking done in 45 s.

## What it means

Answering the claims every machine makes alike and breaking them only once,
on the flagship, would save a minute a machine at most, in its own breaking.
What a breaking boot costs is the prober's rounds, each the protocol it
asks, and the two waits above.

The gate after the two fixes went past its hour all the same, by two
seconds, on a loaded machine: so the costliest of the prober's claims is
answered and not broken again in a merge (`atomos test --unbroken
firewall:answers/`) by every breaking test but the gateway's, which breaks
it on every network it has; the long tier breaks it everywhere. Its scans
were some 27 s a claim, two to four claims a machine.
