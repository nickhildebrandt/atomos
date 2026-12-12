# 0088 — zed, confined

**Date:** 2026-12-12
**Question:** `zed`, ZFS's event daemon, runs as root, as OpenZFS's unit has
it, on every machine with a pool (decision 0054, M19.4). Under atomos's
drop-in, which keeps of root's power only what reading the pools' events
takes, how exposed is it?
**Answer:** **systemd scores OpenZFS's unit 9.4 and the confined one 2.0.**
Whether `zed` reads every event and runs every script under it is the QEMU
acceptance test's (`a_machine_with_a_pool_loads_the_openzfs_its_build_signed`,
which asks `storage:zed_said` and `hardening:running/zfs-zed.service`), not
run when this was measured.

---

## Input

OpenZFS 2.4's `zfs-zed.service` with the paths the `zfs` module configures
(`crates/atomos-modules/tests/fixtures/units/zfs-zed.service`), and the
drop-ins the `storage` module lays over it: `zed -F` with its process ID and
state in `/run/zfs-zed`, which systemd makes for it; the baseline;
`CAP_SYS_ADMIN`; `DeviceAllow=/dev/zfs rw` and the disks (`block-sd`,
`block-virtblk`, `block-blkext`) under the closed policy; `AF_UNIX` and
`AF_NETLINK`; nothing else writable.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; systemd 257 of Debian 13.

## Method

`systemd-analyze security --offline=true` over a tree holding OpenZFS's unit,
alone and with the drop-in -- what the oracle
`systemd_analyze_scores_every_hardened_daemon_under_its_ceiling` runs.

## Raw numbers

| | Score |
| --- | ---: |
| OpenZFS's unit | 9.4 UNSAFE |
| Under the drop-in | 2.0 OK |

## Interpretation

What is left is root, `CAP_SYS_ADMIN` -- which `ZFS_IOC_EVENTS_NEXT` asks
of every reader of the pools' events -- the disks, which a script that takes
a spare acts on, and netlink, over which udev says a disk came or went. The
machine holds it under 2.5 (`hardening:confined/zfs-zed.service`): room for a
systemd update moving a weight, as the other ceilings leave.

## Reproduce

```sh
cargo test -p atomos-modules --test hardened -- --ignored \
    systemd_analyze_scores_every_hardened_daemon_under_its_ceiling --nocapture
```
