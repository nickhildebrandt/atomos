# 0235 -- The ARC's lower bound and free-memory reserve set at run time

**Date:** 2026-12-23
**Question:** `atomos-init` no longer sizes the ARC: `atomos-zfs-arc.service`
writes `zfs_arc_max` after the module is loaded and before a pool is
created or imported (roadmap M19.21, the pid1scope block). Its two siblings
of the ARC's budget, `zfs_arc_min` and `zfs_arc_sys_free`, are to be set the
same way, by a unit after the module is loaded. Does OpenZFS take both at run
time -- written into `/sys/module/zfs/parameters/` once the module is in,
does the ARC's own state say the new value at once, or does either count
only as a module option at load?
**Answer:** **Yes, both.** Written as root on a booted machine, a module
loaded and a pool imported, each is in the ARC's state at once:
`arcstats`' `c_min` read 134,217,728 and `arc_sys_free` 100,663,296, the
values written, at both machines of the run (what each said before the
write was not read: see the input). A unit like
`atomos-zfs-arc.service` can set them; no module option is needed.

## The input

The kept machine of `atomos-cli`'s acceptance tests
(`crates/atomos-cli/data/machines/kept/kept.atomos.yaml`), built twice: its
vault opened at boot by the hypervisor and by its passphrase, the image built
from the tree of the pid1scope block (base `cd77ac30b`, the block's work
uncommitted) with OpenZFS 2.4.5 as atomos builds it. For this run alone, one
operator test more was added to the fixture's `tests:` and to `KEPT_TESTS`,
which the QEMU test holds to have passed (the summary's line for
`tests:arc-tunables-take` marked as held), and removed afterwards:

```yaml
  - name: arc-tunables-take
    command: [/bin/sh, -c, "echo 134217728 > /sys/module/zfs/parameters/zfs_arc_min && echo 100663296 > /sys/module/zfs/parameters/zfs_arc_sys_free && awk '$1 == \"c_min\" { m = $3 } $1 == \"arc_sys_free\" { f = $3 } END { exit !(m == 134217728 && f == 100663296) }' /proc/spl/kstat/zfs/arcstats"]
    timeout: 10s
```

The test exits 0 only where both writes succeeded and `arcstats` then said
both values. Not shown by this run: whether either value was the default
on the test's machine already -- a write that OpenZFS ignored would pass
where it was; the next boot that sets them through a unit is to say the
value read before as well.

## The hardware

QEMU/KVM on the Azure build VM atomos-build8, the machine under test as the
acceptance test gives it; the image's kernel, Debian's, as built.

## The command line

From the block's tree, [as a QEMU test is run](README.md#running-a-records-commands):

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s --exact
```

## The raw numbers

| Boot | `tests:arc-tunables-take` | Test |
| --- | --- | --- |
| vault opened by the hypervisor | held | passed |
| vault opened at boot by its passphrase | held | passed |

The test passed in 1,357.73 s (`test result: ok. 1 passed`), exit 0.

## The conclusion

`zfs_arc_min` and `zfs_arc_sys_free` are run-time tunables on the OpenZFS
atomos builds: a unit ordered after `systemd-modules-load.service` and before
the pools' create and import units, as `atomos-zfs-arc.service` is for
`zfs_arc_max`, sets them, with `ReadWritePaths=` naming each file. The
lanes that set them (04-poolproperties, 04-poolhardening) need no module
option and no work in `atomos-init`. This is to be measured again when
OpenZFS's version changes.
