# 0050 — The acceptance tests, three at a time

**Date:** 2026-10-19
**Question:** The `effect` stage ran the acceptance tests one after another,
because five at once had lost name lookups on a busy machine. Run as processes
of their own, three at a time (Q-188), what does the stage cost, and what does
each test?
**Answer:** **727 s for atomos-cli's twelve, the slowest started first,
against 1,642 s one at a time: 44 %.** In the order of their names, 825 s.
Each test is slower beside two others -- 2,131 s added up against 1,642 s --
and the slowest, 350 s, is what three at a time cannot go below. No name
lookup was lost. And one test of the testkit's waited a minute for nothing:
3.6 s now.

---

## Input

The `effect` stage at commit `35f08c8` with the runner of this change: the
twelve tests of `crates/atomos-cli/tests/qemu.rs` and the five of
`crates/atomos-testkit/tests/qemu.rs`, each run by its test program with
`--exact`, in its crate's directory. The downloads shared under `target/`
(Q-081) were there from earlier runs; every test builds its images into a
cache of its own, as it always does.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it. KVM. The archive and the registry over the owner's line.

## Method

`ci/run-all.sh effect` three times in a row: three at a time in the order the
test program lists them, which is by name; one at a time; and three at a time
again, the slowest started first by the times the run before kept. The stage
says each test's time from its start to its end, and the whole.

## Raw numbers

| Test | 3, by name | 1 at a time | 3, slowest first |
| --- | --- | --- | --- |
| `atomos_test_answers_every_claim_…` | 317.5 s | 285.1 s | 349.9 s |
| `a_signed_image_boots_under_secure_boot_…` | 312.8 s | 278.1 s | 317.0 s |
| `a_prober_asks_a_gateway_…` | 277.3 s | 209.1 s | 286.1 s |
| `a_configuration_becomes_a_machine_that_starts` | 239.6 s | 133.2 s | 213.3 s |
| `a_router_serves_its_network_…` | 191.9 s | 137.9 s | 168.0 s |
| `a_kiosk_boots_over_the_network_…` | 190.8 s | 127.8 s | 157.6 s |
| `a_machine_asks_for_its_vault_s_passphrase_…` | 149.9 s | 108.2 s | 128.0 s |
| `a_virtual_machine_opens_its_vault_…` | 140.5 s | 111.9 s | 119.2 s |
| `the_same_configuration_built_twice_…` | 118.4 s | 92.3 s | 159.5 s |
| `a_build_with_test_places_what_ships_…` | 79.8 s | 42.2 s | 64.6 s |
| `a_machine_keeps_the_host_key_…` | 58.8 s | 59.8 s | 76.7 s |
| `a_virtual_machine_boots_from_the_disk_…` | 57.0 s | 56.7 s | 91.2 s |
| **atomos-cli, the stage** | **825 s** | **1,642 s** | **727 s** |
| atomos-testkit's five, the stage | 64 s | 73 s | 7 s |

## What it means

Three at a time, the slowest first, takes the stage from 27 minutes to 12. A
test beside two others is slower by about a third -- they share the cores that
compress a root filesystem and the disk the caches are on -- and the gain is
what is left after that. The order is worth a minute and a half on its own:
the three slowest take five minutes each, and started last they end five
minutes after everything else. Each run keeps its times under `target/` for
the next to order by.

The testkit's rescue-shell test took 60.3 s in both of the first runs, for a
boot of three seconds: it waited for the shell's prompt among whole lines, and
a prompt ends no line -- it waits for an answer -- so the wait always ran out,
and the prompt was then found in all that was said. It is waited for at the
end of what the machine said now (`Machine::until_asked`).
