# 0067 — The vaulted machine's half hour

**Date:** 2026-10-27
**Question:** The merge tier took 3,625 s at commit `26cec3f`, past the hour
CONTRIBUTING gives it, every stage passing. The acceptance tests, four at a
time, add up to 11,163 s and the stage is packed to within a minute of a
quarter of that, so no order of them is shorter: there is less to do, or
the tier keeps going over. The slowest test by far, the vaulted machine's,
took 2,192 s. Where does its time go, and what of it does another test of
the merge tier ask already?
**Answer:** **Mostly into the prober's audits, asked again in every round.**
Of its 2,066 s run alone, `atomos test` took 1,880: a boot of about 1,000 s
answering every claim and then a round after each of three disturbances, and
a boot of about 800 s breaking each claim. Each of the prober's four rounds
took about 180 s, `testssl.sh` auditing the wiki in each. Left out in a
merge -- the reset and the reboot, which the vault copy's and the radio's
tests disturb in it, and the site's audit the configuration claims, which the
operator's own audit of the same site asks once -- the test takes **1,388 s**,
678 s less, and the long tier still asks all of it.

---

## Input

`a_virtual_machine_opens_its_vault_from_its_hypervisor` of
`crates/atomos-cli/tests/qemu.rs` at `26cec3f` with the work in progress of
the project's tests beside it, run alone by its test program with `--exact`
and `ATOMOS_TIER=merge`, as the `effect` stage runs it. The downloads shared
under `target/` were there from the gate before.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it. KVM.

## Method

The test run alone twice: as it was, and with `reset`, `reboot` and
`sites:audited/` left out in the merge tier. Beside it, every five seconds,
the processes it started -- the builds, each QEMU and `atomos test` -- with
the time since it began; and, in the first run, each line the image's and the
prober's consoles printed, with the time it was printed and the guest
kernel's own.

## Raw numbers

| Phase | As it was | Left out in a merge |
| --- | ---: | ---: |
| Build, the image booted, and booted with a credential that is not the passphrase | 186 s | 186 s |
| `atomos test`: claims, and a round after each disturbance | ~1,000 s (three disturbances) | ~420 s (one) |
| `atomos test`: each claim broken and mended | ~800 s | ~700 s |
| **The test, alone** | **2,066 s** | **1,388 s** |

The prober's rounds in the first boot, by its kernel's clock: the first
ended at 198 s, and the three after the provider hung up, the reset and the
reboot took 180 s, 178 s and 181 s, each answering 59 claims with none
failing.

The machine booted with a credential that does not open its vault halted
within seconds, and its QEMU stayed until the test ended, half an hour of two
gigabytes: now it is ended once it has said why it stopped.

## What it means

- **A reset and a reboot are left to the long tier in this test.** Each is a
  round of the prober's more, audits and all. In a merge the vault copy's test
  loses its power, and the radio's resets and reboots; what only the vaulted
  machine is -- its provider hanging up, and its domain and its devices
  following it to another address -- it is still disturbed by.
- **The configuration's audit of the site is left out in a merge** here as in
  the containers' test. The operator's own audit of the same site, `audit:`
  from the office, asks `testssl.sh` the same once and is broken and mended;
  the claim the configuration derives is asked in every round of the long
  tier.
- **The merge tier is under its hour again, barely.** A quarter of what the
  test gives back beside three others would be some 170 s; the gate that
  committed it took 3,562.5 s, the `effect` stage 2,851.8 s -- 63 s less than
  at `26cec3f`, the stage's own time varying by more than the test gave back
  (the gate before it, one test failing in its first ten seconds, took the
  stage 2,643.9 s). With 38 s to spare, what the next acceptance test costs
  is paid for first, or the tier goes over again.

## What is not measured here

The other twenty-three tests, which took what measurement 0066 and the gate's
own times say. And where the breaking boot's 700 s go, claim by claim, which
the consoles of its second boot were not kept to say.
