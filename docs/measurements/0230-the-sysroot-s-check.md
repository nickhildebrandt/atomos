# 0230 -- The sysroot's check: its own crate against the program that lays it

**Date:** 2026-12-23
**Question:** Before every pipeline run that compiles, and in `cargo xtask
setup`, the CI's driver makes sure atomos's sysroot is its pins (roadmap
M24.8). The driver links no cryptography, so the check is a program it
starts. What does that cost when the program is `atomos-manual-build`, which
also lays the sysroot and links the build facility, against a program of
the sysroot's own crate, `atomos-sysroot`, which links that crate alone --
cold, in a target directory nothing was built in, and warm?
**Answer:** **Cold, 40.7 s against 6.5 s**; warm, 0.28 to 0.37 s against
0.19 to 0.21 s; the check itself, the program started directly on a laid
sysroot, **19 to 25 ms** (`atomos-sysroot`) and 26 to 34 ms
(`atomos-manual-build sysroot lay`, which finds it laid). So the check is
`atomos-sysroot`'s, and `atomos-manual-build` is built only where the
sysroot is to be laid: a gate on a fresh machine saves about 34 s of
64 cores before its first job.

**Amended 2026-12-28** (train S's fold): the check measured here as the
program of `atomos-sysroot` is a crate of its own since, `atomos-sysroot-check`,
on `atomos-sysroot`, which became a library alone so that a build script may
link it (CONTRIBUTING §5d rule 4, C-DEPS-3). Its build is the crate measured
here and the program's one file beside it, on the same crates; it was not
measured again.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build8`, Standard_D64ads_v7: AMD EPYC
  9V45, 64 vCPUs, 251 GiB, Linux 6.12 (Debian 13 cloud kernel), shared with
  other lanes' gates (the load was not recorded; the comparison is between
  runs one after the other).
- **Toolchain:** rustc 1.100.1, the workspace's dev profile, cargo's jobs
  48 (`CARGO_BUILD_JOBS=48`, three quarters of the VM's CPUs, as the tool
  that drove the build machines set it for every run).
- **Input:** the tree of the zfssysroot block (base `cd77ac30b9`), the
  sysroot laid at `target/sysroot` from `crates/atomos-sysroot/data/openzfs.pin`
  (253 paths, 8.1 MiB). Cold is a target directory of its own, removed
  before the first run; warm is the same directory after it.

## Command lines

Each run in the block's directory, timed by `date +%s%N` around it, its
output to a file:

```console
$ CARGO_TARGET_DIR=$cold cargo run --quiet --package atomos-manual-build -- sysroot check   # four times
$ CARGO_TARGET_DIR=$cold cargo run --quiet --package atomos-sysroot                         # four times
$ ATOMOS_SYSROOT=$PWD/target/sysroot $cold/debug/atomos-sysroot                             # five times
$ ATOMOS_SYSROOT=$PWD/target/sysroot target/debug/atomos-manual-build sysroot lay           # three times
```

The first line is of the tree before this measurement's conclusion, when
`atomos-manual-build` still had a `sysroot check`; the others of the tree
after it.

## Raw numbers

| Program | Run 1 (cold) | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | --- | --- | --- | --- | --- |
| `cargo run -p atomos-manual-build -- sysroot check` | 40,680 ms | 374 ms | 292 ms | 277 ms | |
| `cargo run -p atomos-sysroot` | 6,524 ms | 211 ms | 194 ms | 209 ms | |
| `atomos-sysroot`, started directly | 25 ms | 19 ms | 20 ms | 24 ms | 21 ms |
| `atomos-manual-build sysroot lay`, started directly, sysroot laid | 26 ms | 31 ms | 34 ms | | |

The logs are `zfssysroot-measure1.log` and `zfssysroot-measure2.log` of the
lane, beside its report.

## Conclusion

The check costs the reading and hashing of 8.1 MiB, some 20 ms; what a
cold machine pays is the build of the program that checks. A program that
links the sysroot's crate alone pays 6.5 s of it, one that links the build
facility 40.7 s. A sysroot that is to be laid builds `atomos-manual-build`
anyway, and OpenZFS's userland cold besides (1 min 47 s to 2 min), so the
split costs nothing there.
