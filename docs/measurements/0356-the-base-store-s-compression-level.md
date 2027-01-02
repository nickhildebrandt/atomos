# 0356 -- The level the base's store compresses a file at

**Date:** 2026-12-24
**Question:** At which Zstandard level does the base's one store
(roadmap M15.123) keep the files of the trees it holds -- how much smaller
does each level make a tree of programs and libraries, how fast is it
written, and how fast read back?

**Answer:** **Level 9.** It makes the files 3.12 times smaller at 90 MB/s
on one core; reading back is about 1.5 GB/s at every level, so the level
costs only the writer. Below it the files grow quickly (level 3: 2.88,
8 % larger); above it each step buys little until the slowest levels:
level 12 is 3.15 at 35 MB/s, level 15 3.19 at 7 MB/s, level 19 3.48 at
4.7 MB/s -- 11 % smaller than level 9 at a nineteenth of its speed. A
store is written on the build's own path (an artefact kept as it is made,
a person's build included), so the knee is the level; the release's origin,
written once a landing on a machine of 64 threads that can compress its
files side by side, is the one writer for which level 19 may pay, and
that is the release path's to measure on its machine (basebuildplan §7.2,
block 9).

## How

On atomos-build14 (64 threads, load per core 0.81 when it began), from a
checkout of the commit: `zstd -b1 -e19 -i1 -r /usr/bin` -- Zstandard's
own benchmark over each level from 1 to 19, at least a second a level,
over the 1,349 regular files of the VM's `/usr/bin` (421,054,556 bytes;
links are passed over): programs as a recipe's `runtime` part holds them.
One thread, as the store compresses one file at a time.

| Level | Smaller by | Written (MB/s) | Read (MB/s) |
|---:|---:|---:|---:|
| 1 | 2.595 | 428 | 1,497 |
| 3 | 2.879 | 244 | 954 |
| 6 | 3.055 | 119 | 1,133 |
| 9 | 3.121 | 90 | 1,515 |
| 12 | 3.146 | 35 | 1,542 |
| 15 | 3.192 | 7.3 | 812 |
| 19 | 3.478 | 4.7 | 1,159 |

The other levels lie between their neighbours. The read speeds scatter
with the VM's load, not with the level.

## What it decides

`atomos_cache::content::LEVEL` is 9, and the store keeps a file as it is
where compressing it gains nothing (a package, an archive), so that what
is already compressed is never decompressed on a read for nothing.
