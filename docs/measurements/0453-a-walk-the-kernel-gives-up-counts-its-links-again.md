# 0453 -- a walk the kernel gives up counts its links again

**Date:** 2026-12-27
**Question:** Why did atomos-modulekit's
`forty_links_are_followed_and_the_forty_first_is_refused_as_the_kernel_refuses_it`
(tests/resolve.rs) find the kernel refusing a chain of exactly forty
symbolic links with `ELOOP` -- in the coverage stage of train R and of
sessionactivation, in its build directory
`deeper-than-a-socket-s-address-holds-deeper-than-a-socket-s-address-holds`,
and nowhere else -- where Linux follows forty (path_resolution(7)) and the
image tree's resolver followed them? The links above the scratch directory,
the path's length, or the walk itself?
**Answer:** **The walk itself, while a mount changes anywhere on the
machine.** `openat2(2)` first walks without taking locks; where it cannot
finish so -- a mount or an unmount on the machine changed the mount table's
sequence count since the walk began -- it walks the path again with locks
taken, and the links the abandoned walk followed are still counted. On XFS,
whose links the kernel reads here only with locks taken (`RESOLVE_CACHED`
says so, below), the first walk gives up at the first link, so one link is counted twice and a chain of forty is
refused; on tmpfs, whose links it reads without, the first walk follows
them all, so every link is counted twice and a chain of twenty-one is
refused. On a quiet machine no chain of forty or fewer was refused, in
either place, at either depth; the directory's depth changes nothing.
That the reds came from coverage stages alone is not explained by the
depth; the stages differ in what runs beside them, which this measurement
did not take apart. The image tree's resolver is right, and the test's
reference was wrong where it said `ELOOP`. There the test now judges the
case by path_resolution(7)'s bound with the links counted by itself over
the entries it laid, independent of the tree's walk (`counted`), and asks
the kernel once, as everywhere else, where the kernel stays the reference.
The same mount changes, fast enough, make the kernel refuse such a walk
with `EAGAIN` a thousand times in a row (run 4), which the test asked
again before; it is no answer, and is judged the same way.

---

## Input and hardware

- atomos-build15 (run 1), atomos-build13 (run 2), atomos-build7 (run 3)
  and atomos-build3 (the appendix); the kernel's source read on
  atomos-build10. Azure Standard_D64ads_v7 Spot VMs, 64
  vCPUs, Debian 13, kernel `6.12.122+deb13-cloud-amd64` (Debian
  6.12.122-1, 2026-12-15); the cargo target directory on `/srv/work`, XFS
  on md RAID-0 of the local NVMe (`rw,relatime`); `/tmp` and `/dev/shm`
  tmpfs. Both VMs carried other lanes' gates (atomos-build15 at about 2.9
  runnable threads a core when the run began).
- The tree: canarywindow's on cd29e401d4.
- A probe test of atomos-modulekit, not kept: a directory `d` and links
  `l1` -> `l2` ... `lN` -> `d` laid in a fresh directory below
  `CARGO_TARGET_TMPDIR`, `/tmp` or `/dev/shm`, and `/l1` opened 300 times
  by `openat2(dirfd, "/l1", O_PATH | O_CLOEXEC, 0, RESOLVE_IN_ROOT)` --
  `tests/resolve.rs`'s walk -- each answer counted, `EAGAIN` asked again.
  Where mounts change, four threads run util-linux's `unshare -rm true`
  one after another for the whole round: each makes a user and a mount
  namespace, copying the mount table, and ends it.

The command, on the VM from a checkout of the tree:

```
cargo test --locked -p atomos-modulekit --test probe_eloop -- --nocapture
```

## Results

### Run 1 (atomos-build15): forty links, fresh and walked before, shallow and deep

`fresh` lays the chain anew for each walk, so that the kernel updates each
link's access time on the first walk (`relatime`); `kept` walks one chain
300 times. `deep` lays it 30 directories of
`deeper-than-a-socket-s-address-holds` below. 15,800 namespaces were made
and ended during the round with mounts changing.

| Mounts | Place | Length | Fresh: ELOOP of 300 | Kept: ELOOP of 300 |
| --- | --- | --- | --- | --- |
| quiet | shallow | 20, 21, 40 | 0, 0, 0 | 0, 0, 0 |
| quiet | deep | 20, 21, 40 | 0, 0, 0 | 0, 0, 0 |
| changing | shallow | 20, 21, 40 | 0, 0, 51 | 0, 0, 43 |
| changing | deep | 20, 21, 40 | 0, 0, 41 | 0, 0, 44 |
| quiet again | both | 20, 21, 40 | 0 each | 0 each |

`RESOLVE_CACHED` -- a walk that refuses with `EAGAIN` rather than take
locks -- answered `EAGAIN` 1,000 times in a row for every chain here,
fresh or kept: on XFS a link is read only with locks taken, so it gives no
walk of links at all and is no reference.

### Run 2 (atomos-build13): the length at which a chain is refused, by filesystem

Kept chains, 300 walks each.

| Mounts | Directory | 2 | 20 | 21 | 30 | 38 | 39 | 40 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| quiet | target (XFS) | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| quiet | /tmp (tmpfs) | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| quiet | /dev/shm (tmpfs) | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| changing | target (XFS) | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| changing | /tmp (tmpfs) | 0 | 0 | 125 | 137 | 183 | 184 | 162 |
| changing | /dev/shm (tmpfs) | 0 | 0 | 141 | 153 | 210 | 189 | 178 |

The thresholds say what is counted twice: on XFS a refusal needs forty
links and thirty-nine never had one, so one link is counted twice; on
tmpfs twenty links are never refused and twenty-one are, half the time and
more, so the whole chain is: 2 x 21 > 40 >= 2 x 20. Nothing else refused
any walk; every refusal was `ELOOP`.

The raw output of both runs: the lane's logs
`canarywindow-probe-eloop-1.log` and `canarywindow-probe-eloop-2.log`.

### Run 3 (atomos-build7): a mount namespace of the walker's own

Could the reference be taken where no mount changes, in a mount namespace
of the test's own? The probe walked a kept chain 2,000 times, started by
`unshare -rm` (and `unshare -rm --propagation private`) or in the
machine's namespace, while four threads outside made namespaces as above
(about 270 in the round, the VM loaded).

| Walker's namespace | Mounts | XFS, 21 links | XFS, 40 | tmpfs, 21 | tmpfs, 40 |
| --- | --- | --- | --- | --- | --- |
| its own | quiet | 0 | 0 | 0 | 0 |
| the machine's | changing | 0 | 351 | 438 | 739 |
| its own | changing | 0 | 271 | 589 | 958 |
| its own, propagation private | changing | 0 | 257 | 447 | 744 |

A namespace of its own changes nothing: the count the walk checks is the
whole machine's (below). Log: `canarywindow-probe-eloop-3-own-namespace.log`.

### Run 4 (atomos-build19, atomos-build11, atomos-build3): `EAGAIN` a thousand times in a row

Checking the mend of fix round 1 -- the kernel's `ELOOP` judged by the
test's own count -- the whole test target was run again and again beside
threads making namespaces as above. It failed once in 100 runs beside
four threads on atomos-build19 (its message cut off), and passed 1,000 of
1,000 beside four on atomos-build11. Beside eight threads on
atomos-build3, four runs of the target at a time, 169 of 6,000 runs
passed; each failed run whose message the log kept, 1,397 of them, said
`EAGAIN 1000 times in a row`: `Laid::open` asked a walk the kernel refused
with `EAGAIN` again, up to a thousand times, and on such a machine the
kernel refuses every one (`canarywindow-fix1-validate.log`,
`canarywindow-fix1-hunt.log`, `canarywindow-fix1-hunt2.log`).

## The kernel's code

Debian's `linux-source-6.12` 6.12.122-1, the source of the kernel the VMs
run, `fs/namei.c` (`canarywindow-namei-6.12.122.log`):

- `do_filp_open` (line 4018) sets up the walk's `nameidata` once,
  `set_nameidata`, then calls `path_openat` with `LOOKUP_RCU`, and where
  that answers `-ECHILD` calls it again without, and again with
  `LOOKUP_REVAL` on `-ESTALE`.
- `nd->total_link_count` is set only in `__set_nameidata` (line 616), to
  the enclosing walk's count or 0; `path_init` (line 2452), with which
  each `path_openat` begins, does not set it. Each link followed is
  counted at line 1793, `if (unlikely(nd->total_link_count++ >=
  MAXSYMLINKS))`, which answers `-ELOOP`.
- `path_init` reads the machine's mount sequence count,
  `nd->m_seq = __read_seqcount_begin(&mount_lock.seqcount)`; the
  lock-free walk becomes a walk with references in `try_to_unlazy`
  (line 785), which fails, and with it the walk (`-ECHILD`), where the
  mount table changed since. `pick_link` (line 1819) asks it for a link
  whose access time is due (`atime_needs_update`) and where the
  filesystem reads the link only with references; `legitimize_links`
  (line 735) refuses every link under `LOOKUP_CACHED`, so
  `RESOLVE_CACHED` answers `EAGAIN` for a walk that must leave the
  lock-free mode with a link on its stack.

- `handle_dots` (line 2011) checks, after each `..` of a walk with
  `LOOKUP_IS_SCOPED` (`RESOLVE_IN_ROOT`, `RESOLVE_BENEATH`), whether the
  machine's mount or rename sequence count changed since `path_init`, and
  answers `-EAGAIN` if so (lines 2041 and 2043): it cannot be sure the
  `..` stayed below the root, "so userspace should retry or use some
  fallback". A walk through many links, each with a `..`, outlasts the
  time between two mount changes on a machine that makes namespaces
  fast, and is refused each time it is asked (run 4).

So a walk given up with `-ECHILD` after it followed links is done again
with those links counted, which the thresholds of runs 1 and 2 show.

## Conclusion

- A path the kernel refuses with `ELOOP` while it follows links is the
  kernel's answer only where no mount changed during the walk, which a
  test can neither see nor stop: no mount namespace of the test's own
  takes the reference where no mount changes (run 3).
  `RESOLVE_NO_SYMLINKS` refuses at the first link whatever is counted.
- So atomos-modulekit's tests/resolve.rs (`agree`) judges a case the
  kernel refuses with `ELOOP` by path_resolution(7)'s bound instead, with
  the links counted by the test itself: its own walk of the entries it
  laid (`counted`), independent of the tree's resolver, follows each link
  as the kernel's walk with `RESOLVE_IN_ROOT` does and counts it. Past
  forty links the tree must refuse as a loop, with forty-one links
  followed; at forty or fewer it must end where the test's own walk ends.
  The kernel is asked once, as for every other answer (CONTRIBUTING §5d
  rule 44: no retry), and stays the reference wherever it answers other
  than `ELOOP`; there the test's own walk must end where the kernel's
  ends too, so that the count that judges a refusal is held to the
  kernel in every case it can be. A walk the kernel refuses with `EAGAIN`
  is no answer, and judged by the same count, asked once too (run 4). The test of forty links holds that
  count to the target its chain was built to as well. This replaced, in
  the lane's fix round, a first mend that walked the kernel again on a
  disagreement, which rule 44 does not allow.
- Beside four threads making mount namespaces (57,799 made), the target's
  test of forty links as it stood failed 143 times in 300 runs, at `/l1`,
  `/l1/.` and `/l1/x` (`canarywindow-red-green-resolve.log`); the mended
  target's figures are in the appendix.
- The image tree's resolver (`Rootfs::resolve`) follows forty links, as
  Linux documents and as an uninterrupted walk does; nothing in it
  changes.
- On a running machine the same kernel refuses a path of more than twenty
  links on tmpfs, and of exactly forty on XFS, while mounts change: a
  defect of the kernel's, which this measurement shows. atomos's own code
  works around nothing of it; the one place that meets it is the test whose
  reference is the kernel's walk, which judges the kernel's `ELOOP` by its
  own count as the second conclusion says. Whether it is told to the kernel's maintainers is the
  owner's to decide; nothing has been sent.

## Appendix: the mended reference

First mend (the lane, overruled in its fix round): the kernel walked again
on a disagreement. atomos-build3, four threads making namespaces (4,609
made in the round): the test of forty links as it stood (`resolve_before`,
laid from cd29e401d4) failed 170 of 300 runs, as mended passed 300 of 300
(`canarywindow-green-after-resolve-facility.log`).

As it stands (fix round 1), each walk asked of the kernel once, its
`ELOOP` and its `EAGAIN` judged by the test's own count:

- atomos-build19, four threads making namespaces (about 33,000 made): the
  test of forty links 300 of 300; the property test, 20,000 cases, passed
  quiet and beside them (`canarywindow-fix1-validate.log`; its whole
  target's one red in 100 there was the `EAGAIN` of run 4, then still
  asked again).
- atomos-build3, eight threads making namespaces, four runs of the target
  at a time: 6,000 of 6,000 passed, where 169 of 6,000 had before the
  `EAGAIN` was judged so (run 4); the test of forty links 300 of 300; the
  property test, 20,000 cases, passed quiet and beside them
  (`canarywindow-fix1-green-eagain.log`).
