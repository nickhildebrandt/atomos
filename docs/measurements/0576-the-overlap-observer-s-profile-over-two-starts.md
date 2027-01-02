# 0576 -- The overlap observer's enforced profile, over two starts

**Date:** 2026-12-31
**Question:** What does loading the enforced AppArmor profile of the
observer of overlaps (`atomos-node-overlap.service`) cost the start of the
machine it runs on? D-20261230-1133, as amended on 2026-12-30 at 18:50,
keeps the unit in the enforced list as one of its two named exceptions,
on condition of a paired-boot run.
**Answer:** **The parser's own work is about 17 ms. The loader ends 11.1 s
before the unit becomes active, so it is not on the path the unit waits
on.** The two starts were already 3.9 s apart when the local file systems
were reached, which is before anything of AppArmor's, so the end-to-end
figures differ by noise that one pair cannot separate from a cost. That
agrees with measurement 0543 for the ARC's sizing unit.

## Input

The linked example (`data/machines/linked` of atomos-cli). Its Berlin
gateway `gw-berlin` is the only machine of the three that runs the
observer: its way out (`uplink-ber`) is leased by DHCP, beside the two
links that carry prefixes (`ber-ham`, `ber-muc`). For the test, root may
log in over SSH from `lan-ber`, acknowledged. The gateway was built once
for a test on the block's tree (f12b6b22f4e, on cut 4's base
6cfecc8e14d). The observer is enforced, and its loader
`atomos-profile@atomos-node-overlap.service` runs the parser on its
profile. The image was started twice, in turn:

- **enforced**: as built;
- **unenforced**: the same image, with the two drop-ins measurement 0543
  lays. The loader's `ExecStart=` is replaced by `/bin/true`, and the
  unit's `AppArmorProfile=` is reset. So the units, their walls and their
  order stay the same, and only the parser's work is taken out.

Each start had two cards. `lan-ber` was on QEMU's user network, where the
gateway stands at 192.168.38.1 and its SSH is forwarded. `uplink-ber` was
on another user network, whose DHCP leased it an address. The link peers
were not started. The observer starts at boot with no device or tunnel
behind it, so it ran in both starts.

## Hardware

A QEMU/KVM guest on atomos-build14 (Azure, Debian 13), sized to the
gateway's least as its build's record states it, and run beside the other
lanes' work. The kernel was the image's own.

## Command lines

The QEMU run `atomos-foldtrainb22-qemu-20261231T003732-3117344`,
[as a QEMU test is run](README.md#running-a-records-commands):

`cargo test --locked -p atomos-cli --features qemu --test qemu -- --ignored --exact
enforced::what_the_observer_of_overlaps_profile_costs_the_start_is_measured_in_a_pair
--nocapture` (`crates/atomos-cli/tests/qemu/enforced.rs`). Each start's
claims were read first. Then, as root over SSH:

```
systemctl show --property=ActiveState --property=AppArmorProfile --property=ActiveEnterTimestampMonotonic atomos-node-overlap.service
systemctl show --property=ExecMainStartTimestampMonotonic --property=ExecMainExitTimestampMonotonic atomos-profile@atomos-node-overlap.service
systemctl show --property=ActiveEnterTimestampMonotonic local-fs.target
systemctl show --property=ActiveEnterTimestampMonotonic multi-user.target
```

## Results

The enforced start held `hardening:apparmor/enforced/atomos-node-overlap`,
`hardening:apparmor/loaded_before/atomos-node-overlap.service` and
`hardening:running/atomos-node-overlap.service`. It ran the unit under its
profile, and its journal records no AppArmor refusal. The unenforced start
did not hold the first claim. It held the third, and ran the unit with no
profile. The test passed in 342 s.

Microseconds of the boot's monotonic clock; the loader's run is its
process's start to its exit.

| Way | Loader started | Loader ended | Loader ran (ms) | Unit active | `local-fs.target` | `multi-user.target` |
| --- | --- | --- | --- | --- | --- | --- |
| enforced | 7,770,000 | 7,984,231 | 214 | 19,071,760 | 11,060,168 | 20,808,076 |
| unenforced | 4,010,000 | 4,206,815 | 197 | 13,601,877 | 7,139,507 | 16,317,445 |

Differences, enforced less unenforced:
- the loader's run: +17 ms;
- the unit: +5,470 ms;
- `local-fs.target`: +3,921 ms;
- `multi-user.target`: +4,491 ms.

Counted from `local-fs.target` instead:
- the unit: +1,549 ms (8,011,592 against 6,462,370);
- `multi-user.target`: +570 ms (9,747,908 against 9,177,938).

## Reading

- The loader's run is mostly its unit's set-up: running `/bin/true` under
  the same walls took 197 ms. The parser's work is the difference, about
  17 ms for one profile, below 0543's 60 to 273 ms.
- In both starts the loader ended before the local file systems were up,
  and seconds before the unit became active. The unit waits for the
  networks it reads, not for its loader.
- The starts already differed by 3.9 s at `local-fs.target`, before
  anything of AppArmor's. So the differences that follow are the shared
  host's, and one pair is no distribution. It shows the cost is not
  seconds, and it is not where it would hold the unit back. No bound is
  drawn from it.
