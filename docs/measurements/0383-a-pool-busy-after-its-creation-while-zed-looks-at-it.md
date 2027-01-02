# 0383 -- A pool busy after its creation or import while zed looks at it

**Date:** 2026-12-25
**Question:** A pool created through libzfs and let go at once was, now
and then, refused as busy (`EZFS_BUSY`) in the pool machine's tests
(roadmap M0.358). What holds it, how often, for how long -- and does a
wait-out of the refusal alone, 10 ms first and doubling, 5 s in all
(`atomos_zfs::pool::Pool::export_waiting`), let every such pool go?
**Answer:** **zed holds it.** With zed running, 14 of 400 rounds of a
creation and an import were refused once (12 exports after a creation, 2
destroys after an import), each let go 21 to 101 ms after; with zed
stopped, none of 400, in alternating blocks of 50 on the same machine and
disks. At each refusal the only processes with `/dev/zfs` open, besides
the asker, were zed and, in 5 of the 14, a zedlet of its (`/bin/sh`
running `zpool` into `awk`). With the wait-out, zed running:
**every pool was let go**: 800 exports in 400 rounds,
none still refused, 47 let go after waiting -- one wait in 39, two in 8 --
17 to 82 ms after the first ask.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build8`, Standard_D64ads_v7: AMD EPYC
  9V45, 64 vCPUs, 251 GiB, Linux 6.12 (Debian 13 cloud kernel), shared with
  other lanes' gates (load about 41). The pools are made in a QEMU guest on
  it: the pooled machine of roadmap M19.51 (`binding_held_where_zfs_is`),
  OpenZFS 2.4.5 built into the image, zed started by its unit
  (`crates/atomos-modules/src/storage.rs` `fn zed`), six scratch disks --
  five of 4 GiB, one of 32 MiB.
- **Toolchain:** rustc 1.100.1, the workspace's dev profile.
- **Input:** the zfsjoincover block (base `f871860643`) in a scratch
  worktree, with one test added to `crates/atomos-zfs/tests/pooled.rs`,
  `probe_busy_after_create`, and the M19.51 driver told to run only it and
  to print what it said. The scratch worktree was not kept; the test's two
  forms are described below and their output is kept with the lane's
  evidence (`probe7.log`, `probe9.log`).

## Command lines

From the root of the scratch worktree, the guest started on the build VM
[as a QEMU test is run](README.md#running-a-records-commands):

```console
$ cargo test --locked -p atomos-cli --features qemu --test qemu -- \
    pools::a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force --exact
```

In the guest, as root: `atomos-zfs-tests probe_busy_after_create
--nocapture --test-threads=1`.

**The first form (probe7).** 16 blocks of 50 rounds, zed started before
the even blocks and stopped before the odd ones (`systemctl start|stop
zfs-zed.service`, the block begun only once `/dev/zfs` is, or is no
longer, open in zed). Each round alternates a single disk and a RAIDZ1 of
four, and:

1. creates the pool through libzfs (`Zfs::create`, `ashift=12`,
   `cachefile=none`), and lets it go at once (`zpool_export()`, unforced);
2. imports it (`zpool import -N -d <disk>...`) and destroys it at once
   (`zpool destroy`).

A refusal is asked again until it is let go, timed; at the refusal the
test lists every process with `/dev/zfs` open (`/proc/<pid>/fd`).

**The second form (probe9).** zed running throughout, 400 rounds: each
creates the pool and lets it go, imports it and lets it go again, both
through `Pool::export_waiting` with the product's bound (`BUSY_WHOLE`, 5 s)
and wait (`napped`), counting the waits and timing each export from its
first ask; between rounds the pool is imported again and destroyed
(`zpool destroy`, asked again until it is, at most 10 s).

## Raw numbers

**probe7, zed running (8 blocks, 400 rounds): 14 refusals.**

| Block | Round | Call | Let go after (2 asks each) | `/dev/zfs` open in, besides the asker |
| --- | --- | --- | --- | --- |
| 0 | 6 | export after create | 20.8 ms | zed |
| 0 | 10 | export after create | 24.1 ms | zed |
| 0 | 24 | export after create | 20.6 ms | zed |
| 0 | 34 | export after create | 21.4 ms | zed |
| 0 | 42 | export after create | 33.2 ms | zed, a zedlet (`sh`, `zpool`, `awk`) |
| 4 | 11 | destroy after import | 101.4 ms | zed |
| 4 | 16 | export after create | 32.9 ms | zed, a zedlet |
| 6 | 11 | destroy after import | 84.6 ms | zed, a zedlet |
| 6 | 49 | export after create | 38.4 ms | zed |
| 8 | 43 | export after create | 47.5 ms | zed, a zedlet |
| 10 | 14 | export after create | 59.0 ms | zed |
| 10 | 32 | export after create | 28.9 ms | zed, a zedlet |
| 10 | 34 | export after create | 36.9 ms | zed |
| 14 | 46 | export after create | 30.3 ms | zed |

**probe7, zed stopped (8 blocks, 400 rounds): 0 refusals.**

Earlier runs of the first form, zed running throughout: 1 in 40 rounds
(probe3), 2 in 80 (probe5, 24.6 and 45.3 ms); zed stopped: 0 in 80
(probe4).

**probe9, zed running, the wait-out (400 rounds, 800 exports): 0
refusals that lasted.** 47 exports were let go after waiting, 12 after a
creation and 35 after an import:

| Waits before it was let go | Exports |
| --- | --- |
| 1 (10 ms) | 39 |
| 2 (10 ms, 20 ms) | 8 |

From the first ask to the pool let go: 17.4 ms the least, 26.5 ms the
median, 81.6 ms the most.

## Why zed, in OpenZFS 2.4.5's source

- `spa_export_common` (module/zfs/spa.c) refuses with `EBUSY` at one place,
  `!spa_refcount_zero(spa)` (line 7831): any reference to the pool but its
  own.
- A pool's creation and import post sysevents (`history_event`,
  `config_sync`); zed's agents answer them with `zpool_iter`
  (cmd/zed/agents/zfs_agents.c 247; zfs_mod.c 783, 849, 870, 891, 991,
  1287, 1353; zfs_retire.c 200, 220; zfs_diagnosis.c 431, 715), which opens
  each pool through `ZFS_IOC_POOL_STATS`, `spa_open`: a reference held for
  that ioctl. The zedlets zed runs per event run `zpool`, which opens the
  pools the same way.
- The kernel posts no event when the last such reference goes.
- OpenZFS's own tests ask again the same way: `log_must_busy`
  (tests/test-runner/include/logapi.shlib 92-150, five tries, 1 s first,
  doubling), used for 15 `zpool export`s and 19 `zpool destroy`s of the
  suite, and `destroy_pool` (tests/zfs-tests/include/libtest.shlib
  1628-1632): "syseventd/udev activity can cause attempts to destroy a pool
  to fail with EBUSY".

Not recorded: the reference's own tag. The build VM has no `bpftrace` and
its tracefs is not readable; nothing was installed for it. The tie rests on
the comparison with zed stopped, the holders and the source.

## Conclusion

A pool is briefly held by zed after its creation or import, which atomos
runs on purpose (the pools' events said in the journal). Stopping zed
around the pool acts would lose the events it is there to say, and zed
offers no interface to wait for its handling of an event. So the export is
asked again on `EZFS_BUSY` alone, 10 ms first and doubling, 5 s in all --
50 times the longest hold measured -- and every other refusal is returned
at once (the coordinator's ruling of 2026-12-25; roadmap M0.358). A pool
still busy after 5 s is held by something that stays, said with the
other processes it can see that have `/dev/zfs` or a volume open. The measurement is to be repeated when the
OpenZFS pin is raised or zed's zedlets change.
