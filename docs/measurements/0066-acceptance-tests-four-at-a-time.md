# 0066 — The acceptance tests, four at a time

**Date:** 2026-10-24
**Question:** CONTRIBUTING gives the whole suite an hour. Since measurement
0050 the acceptance tests have grown from twelve tests of 27 minutes, one
after another, to twenty of two and a half hours -- breaking, disturbing,
radios, containers, the pairwise variants -- and the merge tier took 62
minutes, three of them at a time. What does a fourth at a time buy, and what
does it cost each test, the memory and the name lookups that five at once
once lost?
**Answer:** **The stage from 51 minutes to 39, the merge tier from 62 to about
50.** Four at a time, the twenty tests took 2,364 s against 3,075 s; added
up, each run alone, 9,368 s against 9,179 s -- two per cent more for sharing
the machine with one more. Memory went from 11 GB in use before the stage to
45 GB at its fullest, of 60. Nothing failed and no name lookup was lost. Five
at a time would ask for some ten gigabytes more than the machine has to spare
beside its owner's work, and is not tried.

---

## Input

The `effect` stage at commit `3d77f0e`: the twenty tests of
`crates/atomos-cli/tests/qemu.rs` and the five of
`crates/atomos-testkit/tests/qemu.rs`, each run by its test program with
`--exact`, the slowest of the last run first. The downloads shared under
`target/` (Q-081) were there from earlier runs; every test builds its images
into a cache of its own. The pairwise variants' test boots the day's variant,
`v15` both times.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it. KVM. The archive and the registry over the owner's line.

## Method

Three at a time, the stage as the merge tier ran it, gating `3d77f0e`; then
`ATOMOS_ACCEPTANCE_JOBS=4 ci/run-all.sh --tier merge effect`, straight after,
with the memory in use (`free`, without the page cache) and the load average
read every ten seconds. The stage says each test's time, from its start to
its end, and the whole; the run says every stage's.

## Raw numbers

| Test | 3 at a time | 4 at a time |
| --- | ---: | ---: |
| `a_virtual_machine_opens_its_vault_from_its_hy…` | 2,123.9 s | 2,141.4 s |
| `atomos_test_answers_every_claim_an_image_carr…` | 1,277.6 s | 1,315.7 s |
| `a_machine_runs_its_containers_from_the_images…` | 1,050.5 s | 1,087.4 s |
| `a_machine_joins_its_wlan_through_an_access_po…` | 836.5 s | 833.4 s |
| `a_router_serves_its_network_to_a_machine_on_it` | 587.8 s | 583.6 s |
| `atomos_test_opens_a_copy_of_the_vault_and_nev…` | 583.9 s | 618.3 s |
| `a_prober_asks_a_gateway_what_only_its_network…` | 392.5 s | 384.2 s |
| `a_signed_image_boots_under_secure_boot_and_on…` | 287.3 s | 291.2 s |
| `every_claim_the_flagship_makes_fails_when_broken` | 280.1 s | 325.3 s |
| `atomos_test_stands_a_provider_in_front_of_a_n…` | 273.9 s | 281.6 s |
| `the_same_configuration_built_twice_is_the_sam…` | 221.4 s | 169.7 s |
| `a_virtual_machine_boots_from_the_disk_it_was_…` | 201.0 s | 158.9 s |
| `a_configuration_becomes_a_machine_that_starts` | 197.3 s | 209.8 s |
| `a_kiosk_boots_over_the_network_into_the_page_…` | 186.7 s | 189.0 s |
| `a_machine_asks_for_its_vault_s_passphrase_unt…` | 175.6 s | 263.0 s |
| `a_machine_keeps_the_host_key_its_first_boot_made` | 123.2 s | 111.2 s |
| `a_build_with_test_places_what_ships_and_then_…` | 106.0 s | 131.3 s |
| `a_machine_dials_again_when_its_provider_hangs…` | 105.6 s | 132.4 s |
| `a_login_that_fills_memory_takes_itself_down_a…` | 101.9 s | 76.5 s |
| `a_pairwise_variant_holds_every_claim_it_makes` | 65.9 s | 63.6 s |
| **atomos-cli, the stage** | **3,075 s** | **2,364 s** |
| The same, added up | 9,179 s | 9,368 s |
| atomos-testkit's five, the stage | 7 s | 7 s |

The merge tier around the stage, three at a time: `mechanism` 390.5 s,
`coverage` 163.2 s, `fuzz` 33.2 s, `contract` 19.0 s, every other stage under
four seconds -- 617 s, and the whole tier 3,700 s.

Four at a time, the memory in use: 11.1 GB before the stage, 36.3 GB as the
median of 236 readings, 44.7 GB at its fullest, eleven minutes in, when the
four slowest -- the vaulted machine, the gateway `atomos test` breaks, the
containers' router and the radio -- ran together. The load average at most
6.7 of 16 threads.

## What it means

- **Four at a time, by default** (`ACCEPTANCE_JOBS`): the stage gives back
  twelve minutes for two per cent more work, and the tier keeps its hour with
  ten minutes to spare. The slowest test, the vaulted machine's 36 minutes, is
  now the stage's floor: the other nineteen fit beside it on three slots.
- **The hour is held**: a merge that takes longer fails, as CONTRIBUTING
  says it is held to, now that one can keep it.
- **Not five**: the four slowest together already hold three quarters of the
  memory, and the owner's desktop -- a virtual machine of its own at times --
  needs what is left.

## What is not measured here

The long tier, whose acceptance tests leave nothing out and take longer each;
its night has no hour to keep. And four at a time on a smaller machine, which
`ATOMOS_ACCEPTANCE_JOBS` sets lower.
