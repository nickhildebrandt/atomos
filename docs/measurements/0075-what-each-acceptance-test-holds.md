# 0075 — What each acceptance test holds

**Date:** 2026-10-31
**Question:** Round 15's 3.3 sized the `effect` stage at nine gigabytes a
test, what the heaviest took at the fullest of four at a time (measurement
0066), from the memory free when the stage starts. Three of the last six
merges started it with less than forty free, ran three at a time and went
past the hour. What does each test hold at the most, and what does sizing
by that give the stage (Q-288)?
**Answer:** **2.4 to 10.1 GiB a test, 5.9 GiB as the median; the four
slowest 27 GiB together.** Sized by each test's own, four at a time fit in
the memory a three-at-a-time snapshot left; the stage took 2,526 s, every
test within its level. Nine gigabytes was not the heaviest: two devices of
a class hold 10.1 GiB. A test never measured counts as ten.

---

## Input

The `effect` stage at commit `fb0304d`, as Q-288 runs it
(`ci/run-all.sh --tier merge effect`): the 25 tests of
`crates/atomos-cli/tests/qemu.rs` and the five of
`crates/atomos-testkit/tests/qemu.rs`, the slowest first. None measured
before, so each counted as nine gigabytes against 36.5 GiB free less the
four kept: four at a time.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; the owner's desktop running
beside it. KVM. The archive and the registry over the owner's line.

## Method

Each test in a user scope of its own (`systemd-run --user --scope`); every
two seconds the scope's `memory.stat` read, `anon` and `shmem` added -- what
the test's programs hold and the memory of the machines it boots, never the
page cache, which the kernel gives back -- and the most kept. The stage says
it beside each test's time, and keeps it in
`target/test-times/<machine>/memory-<crate>-<target>.tsv`.

## Raw numbers

| Test | Seconds | Held at the most |
| --- | ---: | ---: |
| `a_virtual_machine_opens_its_vault_from_its_hy…` | 1,332.5 | 6.5 GiB |
| `atomos_test_answers_every_claim_an_image_carr…` | 1,250.3 | 5.9 GiB |
| `a_machine_runs_its_containers_from_the_images…` | 1,117.0 | 7.5 GiB |
| `a_machine_joins_its_wlan_through_an_access_po…` | 795.7 | 7.1 GiB |
| `a_router_serves_its_network_to_a_machine_on_it` | 600.6 | 5.9 GiB |
| `a_prober_asks_a_gateway_what_only_its_network…` | 403.6 | 5.5 GiB |
| `atomos_test_opens_a_copy_of_the_vault_and_nev…` | 394.6 | 6.8 GiB |
| `atomos_test_boots_a_project_s_machines_beside…` | 370.4 | 8.1 GiB |
| `a_signed_image_boots_under_secure_boot_and_on…` | 295.0 | 3.0 GiB |
| `the_same_configuration_built_twice_is_the_sam…` | 291.2 | 3.8 GiB |
| `a_desk_keeps_its_clock_through_the_router_it_…` | 288.4 | 8.0 GiB |
| `a_pairwise_variant_holds_every_claim_it_makes` | 280.5 | 8.4 GiB |
| `every_claim_the_flagship_makes_fails_when_bro…` | 267.3 | 5.7 GiB |
| `a_class_is_tested_as_two_devices_that_keep_ou…` | 253.6 | 10.1 GiB |
| `a_desk_reaches_the_router_s_site_by_its_name_…` | 248.4 | 8.1 GiB |
| `a_configuration_becomes_a_machine_that_starts` | 241.4 | 5.7 GiB |
| `two_sites_are_linked_and_the_link_carries_eac…` | 218.2 | 8.0 GiB |
| `a_kiosk_boots_over_the_network_into_the_page_…` | 212.1 | 7.8 GiB |
| `a_machine_asks_for_its_vault_s_passphrase_unt…` | 211.9 | 3.5 GiB |
| `a_machine_dials_again_when_its_provider_hangs…` | 184.0 | 3.4 GiB |
| `a_machine_keeps_the_host_key_its_first_boot_m…` | 173.9 | 4.3 GiB |
| `atomos_test_stands_a_provider_in_front_of_a_n…` | 173.7 | 5.6 GiB |
| `a_virtual_machine_boots_from_the_disk_it_was_…` | 139.8 | 4.2 GiB |
| `a_build_with_test_places_what_ships_and_then_…` | 136.9 | 3.9 GiB |
| `a_login_that_fills_memory_takes_itself_down_a…` | 89.6 | 2.4 GiB |
| **atomos-cli, the stage, four at a time** | **2,526** | |
| The same, added up | 9,971 | |
| atomos-testkit's five, the stage | 6 | 0.1 to 0.2 GiB each |

The two merges before, the same tests three at a time from a snapshot of
the memory free: the stage 3,122 s and 3,245 s, the merge tier 3,828 s and
3,980 s.

## What it means

- **Sized by each test's own** (Q-288): the four slowest, which start
  together, hold 27 GiB at their fullest, not four times nine; with 31 GiB
  free and four kept they still run four at a time, and a lighter test takes
  the room a heavier one leaves. The stage's 42 minutes keep the merge tier
  inside its hour.
- **Ten gigabytes for a test never measured**: a little above the heaviest,
  so that a new test, before its first run says what it holds, is not let in
  where it does not fit.
- **The stage's own figure, not the machine's**: what four tests hold
  together is less than what each held at its own fullest added up, as
  their fullest moments seldom coincide; counting each at its fullest keeps
  room to spare.

## What is not measured here

What the tests hold in the long tier, which leaves nothing out; each tier
keeps its own and is sized by it. And how the figures move as tests grow:
each run keeps its own, and a test is held to the most of its last five.
