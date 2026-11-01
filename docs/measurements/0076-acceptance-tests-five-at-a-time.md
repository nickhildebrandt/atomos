# 0076 — The acceptance tests, five at a time

**Date:** 2026-11-01
**Question:** The merge tier passed at 3,580 s, twenty seconds under the hour
CONTRIBUTING gives it: the acceptance tests had grown to 10,855 s added up,
four at a time -- four threads of the machine's each, round 15's 3.3. A test
took 1.7 threads at the most four at a time (measurement 0066). What do five
at a time, three threads each, give the stage, and what do they cost each
test, the machine's load and its memory?
**Answer:** **The stage from 2,767 s to 2,381 s; seven per cent more work
for sharing the machine with one more.** Added up, the tests took 11,630 s
against 10,855 s, none of them past its own level. The load average was 4.1
on the median of 80 readings, 9.7 at the most, of 16 threads; at least
23 GiB stayed free. The merge tier keeps its hour by some six minutes more.

---

## Input

The `effect` stage at commit `0f10336`: the 25 tests of
`crates/atomos-cli/tests/qemu.rs` and the five of
`crates/atomos-testkit/tests/qemu.rs`, the slowest first, as Q-288 makes
room for them. Four at a time: the merge gate of `0f10336`. Five at a time:
`ci/run-all.sh --tier merge effect` straight after it, with `threads / 3`
for `threads / 4`.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; the owner's desktop running
beside it. KVM. The archive and the registry over the owner's line.

## Method

Each run says each test's time and the most it held at once (Q-288); the
load average and the memory free (`MemAvailable`) read every thirty seconds
beside the second.

## Raw numbers

| Test | 4 at a time | 5 at a time | Held, 4 (GiB) | Held, 5 (GiB) |
| --- | ---: | ---: | ---: | ---: |
| `a_virtual_machine_opens_its_vault_from_its_hyp…` | 1,378.5 | 1,430.2 | 4.1 | 4.0 |
| `atomos_test_answers_every_claim_an_image_carri…` | 1,266.1 | 1,317.4 | 4.2 | 4.0 |
| `a_machine_runs_its_containers_from_the_images_…` | 1,159.4 | 1,212.5 | 4.5 | 4.5 |
| `a_machine_joins_its_wlan_through_an_access_poi…` | 814.1 | 860.6 | 4.6 | 4.5 |
| `a_router_serves_its_network_to_a_machine_on_it…` | 607.6 | 810.3 | 4.1 | 4.1 |
| `a_prober_asks_a_gateway_what_only_its_networks…` | 398.7 | 432.8 | 3.6 | 3.6 |
| `atomos_test_opens_a_copy_of_the_vault_and_neve…` | 422.6 | 413.4 | 4.3 | 4.5 |
| `atomos_test_boots_a_project_s_machines_beside_…` | 428.2 | 406.5 | 5.7 | 5.6 |
| `a_class_is_tested_as_two_devices_that_keep_out…` | 307.2 | 395.9 | 7.4 | 7.2 |
| `a_pairwise_variant_holds_every_claim_it_makes…` | 385.2 | 387.1 | 4.9 | 4.8 |
| `the_same_configuration_built_twice_is_the_same…` | 383.8 | 378.0 | 1.5 | 1.5 |
| `a_desk_keeps_its_clock_through_the_router_it_g…` | 405.6 | 376.6 | 5.6 | 5.7 |
| `a_desk_reaches_the_router_s_site_by_its_name_t…` | 309.4 | 373.1 | 5.5 | 5.7 |
| `a_configuration_becomes_a_machine_that_starts…` | 277.4 | 359.4 | 4.4 | 4.4 |
| `a_signed_image_boots_under_secure_boot_and_one…` | 305.8 | 345.1 | 2.0 | 2.0 |
| `two_sites_are_linked_and_the_link_carries_each…` | 325.4 | 338.3 | 5.7 | 5.7 |
| `a_machine_asks_for_its_vault_s_passphrase_unti…` | 285.6 | 292.2 | 2.3 | 2.3 |
| `every_claim_the_flagship_makes_fails_when_brok…` | 249.7 | 259.7 | 4.4 | 4.4 |
| `atomos_test_stands_a_provider_in_front_of_a_ne…` | 240.5 | 224.6 | 3.8 | 3.9 |
| `a_kiosk_boots_over_the_network_into_the_page_i…` | 208.6 | 214.1 | 4.7 | 4.7 |
| `a_machine_keeps_the_host_key_its_first_boot_ma…` | 141.6 | 187.1 | 2.4 | 2.4 |
| `a_machine_dials_again_when_its_provider_hangs_…` | 162.4 | 171.3 | 2.3 | 2.3 |
| `a_build_with_test_places_what_ships_and_then_t…` | 151.5 | 170.9 | 2.4 | 2.4 |
| `a_virtual_machine_boots_from_the_disk_it_was_b…` | 127.3 | 167.2 | 2.2 | 2.2 |
| `a_login_that_fills_memory_takes_itself_down_an…` | 112.4 | 106.3 | 1.3 | 1.3 |
| **atomos-cli, the stage** | **2,767** | **2,381** | | |
| The same, added up | 10,855 | 11,630 | | |

## What it means

- **Five at a time, three threads each** (`ACCEPTANCE_JOBS`): the stage
  gives back six minutes for seven per cent more work, as four had given
  twelve for two (measurement 0066). The slowest, the vaulted machine's 24
  minutes, is again near the stage's floor.
- **The memory decides beyond that**: five at a time held 41 GiB of room to
  share and never came near it.
- **What a test holds fell since measurement 0075**, four at a time as well:
  the vaulted machine 6.5 GiB then, 4.1 and 4.0 now. Its disks were in
  `/tmp` then, which is memory on this machine and counted as the test's;
  they are under `/var/tmp` now (`6e408e9`). The most of a test's last five
  runs makes room for it, so the higher figures are let go as five runs pass.

## What is not measured here

Six at a time, which the threads would allow at two and a half each and the
memory at its fullest might not; and the long tier, whose pairwise variants
run two at a time inside one test.
