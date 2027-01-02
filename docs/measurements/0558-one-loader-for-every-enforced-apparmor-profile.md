# 0558 -- One loader for every enforced AppArmor profile, the start's count before and after

**Date:** 2026-12-30
**Question:** What does a pooled machine's start run to load its enforced
AppArmor profiles -- loader units, runs of the parser, root processes
holding `CAP_MAC_ADMIN` -- with a loader for each profile
(`atomos-profile@<name>.service`) and with the one loader of every enforced
profile (`atomos-apparmor-profiles.service`), and does a loader lie on the
path an enforced unit waits on? The gate of simpler-r31 E2 and of every
name that joins `ENFORCED` (D-20261230-1133): one pair, with its counts
(the coordinator, 2026-12-30).
**Answer:** **Before, three loader units, three runs of the parser and
three root processes holding `CAP_MAC_ADMIN` for the three enforced
profiles; after, one of each, whatever the list's length.** The loaders'
runs summed fell from 1,436 ms to 421 ms, their wall times from 1,581 ms
to 441 ms. Most of that is the units' set-up: the same units running
`/bin/true` instead took 1,624 ms and 469 ms, so one pair cannot tell the
parser's own processor time from the noise. 0543 put it at 60 to 273 ms
for one profile. No loader lay on the path of an enforced unit, before or
after: each waited last on a unit that loads no profile.

## Input

The pooled fixture (`data/machines/pooled/pooled.atomos.yaml` of
atomos-cli), whose enforced units are the three of `ENFORCED` it runs:
`atomos-zfs-arc`, `atomos-device-vault-record` and
`atomos-device-vault-kept`, each named by `AppArmorProfile=`. The image's
parser is Debian's `apparmor` 4.1.0-1, run as
`/usr/sbin/apparmor_parser --replace --skip-cache -- <profiles>`. Two
trees, each with folds2's ESP mend 9c1e9b2cea7 picked on top, because without
it the first start's pool is let go and root cannot log in (open-reds row
84):

- **before**: the line's tip 4fa8a9b72a1, with this block's measurement test
  alone (tree 5f05c4c4b8f). There is a loader for each profile, and each
  runs the parser on its one file;
- **after**: this block's tree (8c9f14fbf63). There is one loader, which
  runs the parser once on the three files, sorted.

Each tree is built once and booted twice, in turn:

- **enforced**: as built;
- **unenforced**: the same image with drop-ins the test lays. Every
  loader's `ExecStart=` is replaced by `/bin/true`, and every unit of
  `ENFORCED` has its `AppArmorProfile=` reset. The units, their walls and
  their order stay the same; only the parser's work is taken out.

## Hardware

A QEMU/KVM guest with one virtual processor and 2 GiB of memory, running
the image's kernel, Debian's 6.12.122+deb13-amd64. The guest ran on a
shared Azure build machine of 64 cores beside other lanes' work:
atomos-build16 for before, with a load of 2.59 per core at the run's start,
and atomos-build10 for after, at 2.16. Both are AMD EPYC 9V45 (96-core
family 0x1a, model 0x2): atomos-build10's as recorded on 2026-12-28, and
atomos-build16's as a guest's kernel read it there on 2026-12-29
(`smpboot: CPU0`, the kept console of the run
`atomos-dhcpvlan-qemu-20261229T122815-713050`); this pair's green runs on
it kept no console of their own.

## Command lines

`cargo test --locked -p atomos-cli --features qemu --test qemu --
enforced::what_loading_the_enforced_profiles_costs_the_start_is_measured_in_pairs
--exact --include-ignored --nocapture`, run
[as a QEMU test is run](README.md#running-a-records-commands)
(`crates/atomos-cli/tests/qemu/enforced.rs`). After each boot's claims, the
test reads the following as root over SSH:

- the loaders: every unit under `/etc/systemd/system` whose `ExecStart=` is
  the parser (`grep -lx 'ExecStart=/usr/sbin/apparmor_parser .*'`), with
  `systemctl show` of each one's `InactiveExitTimestampMonotonic`,
  `ActiveEnterTimestampMonotonic`, `ExecMainStartTimestampMonotonic`,
  `ExecMainExitTimestampMonotonic`, `User` and `CapabilityBoundingSet`;
- the parser's loads: the kernel's records in the boot's journal
  (`apparmor="STATUS"`, `profile_load` or `profile_replace`,
  `comm="apparmor_parser"`), each process and profile once;
- for each enforced unit, the unit it waited on last: of the units in its
  `After=`, the one reached (`ActiveEnterTimestampMonotonic`) last before its
  own start began (`InactiveExitTimestampMonotonic`). This is the step
  `systemd-analyze critical-chain` takes. That command answers only once the
  start has finished, and the pooled machine's start keeps jobs queued.

## Results

The counts, for each tree and boot:

| Tree | Boot | Loader units started | Runs of the parser | Parser's processes | Root processes with `CAP_MAC_ADMIN` | Profiles loaded |
| --- | --- | --- | --- | --- | --- | --- |
| before | enforced | 3 | 3 | 3 | 3 | 3 |
| before | unenforced | 3 | 0 | 0 | 3 | 0 |
| after | enforced | 1 | 1 | 3 | 1 | 3 |
| after | unenforced | 1 | 0 | 0 | 1 | 0 |

A run of the parser is a loader's one command. One run loads each file it
is given in a process of its own: the kernel's records of the after tree's
one run name three processes, one for each profile, and the serial console
shows the one loader started and finished once.

The times below are in milliseconds. A loader's run lasts from its
process's start to its exit; its wall time lasts from its unit's start to
its being active. Times are summed over the loaders started.

| Tree | Boot | Loaders' run | Loaders' wall | `atomos-zfs-arc` active | vault record active | vault kept active | `local-fs.target` | `multi-user.target` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| before | enforced | 1,436 (528, 473, 435) | 1,581 | 9,554 | 35,321 | 35,399 | 11,233 | 36,083 |
| before | unenforced | 1,624 (589, 522, 514) | 1,806 | 10,568 | 15,235 | 15,325 | 11,676 | 16,069 |
| after | enforced | 421 | 441 | 10,402 | 29,670 | 29,722 | 11,656 | 30,151 |
| after | unenforced | 469 | 501 | 11,700 | 16,263 | 16,345 | 12,560 | 17,233 |

The unit each enforced unit waited on last was the same in all four
boots:

- `atomos-zfs-arc.service` waited on `systemd-modules-load.service`, which
  loads OpenZFS;
- `atomos-device-vault-record.service` waited on
  `atomos-vault-opened.service`;
- `atomos-device-vault-kept.service` waited on
  `atomos-device-vault-record.service`.

## Reading

- **The counts are the gate.** Before, there was one loader unit, one run
  of the parser and one root process holding `CAP_MAC_ADMIN` for each
  enforced profile. After, there is one of each for all of them. A name
  that joins `ENFORCED` adds a file to the one run, not a unit; the test
  holds (1, 1) and every enforced profile loaded once, taking the list from
  `ENFORCED` itself.
- **What a loader costs is its unit's set-up.** A loader running
  `/bin/true` took as long as one running the parser: 469 against 421 ms
  after, and 1,624 against 1,436 ms before. On one processor, beside the
  start's other work, the parser's own time is below what one boot differs
  from the next. 0543's three pairs put it at 60 to 273 ms for one profile.
  Three set-ups became one: the loaders' wall time summed fell from 1,581
  to 441 ms in the enforced boots, and from 1,806 to 501 ms in the
  unenforced ones.
- **No loader holds an enforced unit back.** In every boot, each enforced
  unit waited last on something other than a loader. The ARC's sizing
  waited on the kernel's modules, as in 0543, and the vault's two units
  waited on the vault being opened. The loader ended seconds before each
  of them. What the loading costs the start's path is therefore not its
  441 ms: it is the processor time it takes from what runs beside it.
  The coordinator's bound of 0.3 s is met on the path, where the loader
  costs nothing. The loader's own wall time is over the bound, 441 ms, but
  its `/bin/true` twin takes 501 ms.
- **The vault units' late start is not the loader's.** In both pairs the
  vault's units became active 13 to 20 s later in the enforced boot. They
  waited on `atomos-vault-opened.service`, which neither loads a profile
  nor is enforced. The enforced boot always comes first, and the TPM's
  state is carried from one boot to the next (the test's machine starts
  "with the TPM as it was left"). So the first boot opens the vault on a
  TPM the second finds as the first left it, and one pair cannot separate
  the way from the order. The local file systems were reached within
  0.9 s of each other in each pair.
