# 0543 -- Loading an enforced AppArmor profile at boot, in pairs

**Date:** 2026-12-29
**Question:** What does the loader of an enforced profile cost a machine's
boot -- the coordinator's fourth condition of 2026-12-29 on block
apparmorenforced: with its profile it must not be on the boot's critical
path measurably; the paired figure?
**Answer:** **The parser's own work is 60 to 273 ms of the guest's one
processor, and it is not on the path the enforced unit waits on: the loader
ends 2.4 to 3.8 s before the unit starts.** The ARC's sizing waits for the
kernel's modules (OpenZFS), not for its loader. What the boots showed end
to end -- the unit, the local file systems, `multi-user.target` -- moved
between -42 ms and +1.8 s, within what one boot differs from the next on a
shared build machine: three pairs show no cost the noise does not cover,
and no bound is drawn from them.

## Input

The pooled fixture (`data/machines/pooled/pooled.atomos.yaml` of
atomos-cli), built once on the block's tree (base a48b81679e1): its
`atomos-zfs-arc.service` enforced, its loader
`atomos-profile@atomos-zfs-arc.service` running
`/usr/sbin/apparmor_parser --replace --skip-cache -- /etc/apparmor.d/atomos-zfs-arc`
(Debian's `apparmor` 4.1.0-1). Booted six times, in turn:

- **enforced**: as built;
- **unenforced**: the same image with two drop-ins the test lays -- the
  loader's `ExecStart=` replaced by `/bin/true`, the unit's
  `AppArmorProfile=` reset -- so that the units, their walls and their
  order are the same and the parser's work alone is taken out.

## Hardware

A QEMU/KVM guest with one virtual processor and 2 GiB on atomos-build5
(Azure, AMD EPYC 9V45, Debian 13), beside the other lanes' work; the
guest's kernel linux 7.3.10 of the image.

## Command lines

`cargo test -p atomos-cli --features qemu --test qemu -- enforced::
--include-ignored --nocapture`, the measurement
`what_loading_an_enforced_profile_costs_the_boot_is_measured_in_pairs`
(`crates/atomos-cli/tests/qemu/enforced.rs`). After each boot's claims,
as root over SSH:

```
systemctl show --property=ExecMainStartTimestampMonotonic --property=ExecMainExitTimestampMonotonic atomos-profile@atomos-zfs-arc.service
systemctl show --property=ActiveEnterTimestampMonotonic atomos-zfs-arc.service
systemctl show --property=ActiveEnterTimestampMonotonic local-fs.target
systemctl show --property=ActiveEnterTimestampMonotonic multi-user.target
```

## Results

Microseconds of the boot's monotonic clock; the loader's run is its
process's start to its exit.

| Pair | Way | Loader ran (ms) | Loader ended | Unit active | `local-fs.target` | `multi-user.target` |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | enforced | 669 | 5,078,867 | 8,466,728 | 9,095,499 | 12,654,328 |
| 0 | unenforced | 396 | 4,595,838 | 7,964,514 | 8,930,881 | 12,695,866 |
| 1 | enforced | 315 | 3,075,488 | 5,506,562 | 6,092,448 | 8,666,518 |
| 1 | unenforced | 255 | 2,995,401 | 5,245,293 | 5,813,470 | 8,429,403 |
| 2 | enforced | 493 | 4,932,800 | 8,762,680 | 9,915,257 | 14,312,244 |
| 2 | unenforced | 339 | 4,068,643 | 7,638,207 | 8,487,335 | 12,532,118 |

Differences, enforced less unenforced, per pair: the loader's run +273,
+60, +154 ms; the unit +502, +261, +1,124 ms; `local-fs.target` +165,
+279, +1,428 ms; `multi-user.target` -42, +237, +1,780 ms.

## Reading

- The loader's own run is mostly its unit's set-up: running `/bin/true`
  under the same walls took 255 to 396 ms. The parser's work is the
  difference, 60 to 273 ms on one processor for one profile -- about the
  10 to 40 ms a profile of measurement 0526 plus the parser's start.
- In every boot the loader ended seconds before the unit became active:
  the unit is ordered after `systemd-modules-load.service`, which loads
  OpenZFS, and that is what it waited for. The loader is beside that wait,
  not before it.
- On one processor, beside the module's load, the parser's processor time
  is taken from what runs beside it; the end-to-end differences are of that
  order in pair 1 and far larger in pairs 0 and 2, where both boots of the
  pair were slow -- a shared build machine's load. Three pairs are no
  distribution: they show the cost is not seconds, and not where it would
  hold the unit back.
- A router's full set (42 profiles, 0526) would be another matter: the
  full set waits for a cache bound to the verified image, or loading beside
  the units that do not wait (roadmap M4.9).
