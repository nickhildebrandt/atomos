# 0035 — The build directory: what it held, and what debug information costs

**Date:** 2026-10-17
**Question:** The owner: `target/` holds over 200 GB and the disk is nearly
full; find what can go, clear it, and make sure it does not grow like that
again. What was in it, what does removing the unused part free, and what does
the debug information in a test build cost?
**Answer:** **Old copies of the same units.** Of 252 GB, 199 GB were units no
build had used for three days: every change to the dependencies or the
features had given each binary a new hash and left the old one beside it:
60 copies of the `atomos` command and its unit tests, at 220 MB each. A sweep at the start of every whole
`ci/run-all.sh` run now takes out what no build has used for three days
(`target/` 252 GB to 71 GB, `fuzz/target/` 12 GB to 0.9 GB; 41 s the first
time, 7 s after). **Debug information is half of a test build**: with line
tables only, the workspace's tests are 6.3 GB built instead of 13.4 and build
in 41 s instead of 45, and a backtrace still names every file and line.

**Amended 2026-12-28** ([measurement
0495](0495-the-test-programs-debug-information.md)): the profile stays line
tables only, the dependencies' among them, and the linker compresses every
test program's debug sections with zlib, which halves a test build of 119.4
GB. The `.debug_info` this record put down to the standard library was
mostly the workspace's and its dependencies': with split debug information
2.3 MB of 14.8 stayed in a test program.

---

## Input

The repository at the commit before this one; `target/` as eleven days of
work had left it. Toolchain rustc 1.99.1 (58cf8f9c3 2026-10-13), cargo 1.99.1.

## Hardware

AMD Ryzen 7 PRO 8700G (Zen 4, 8 cores, 16 threads), 60 GB of memory, NVMe
SSD with btrfs (`relatime`), Linux 6.12.107+deb13-amd64.

## What the directory held

`du -sh` of each part, before anything was removed:

| Part | Size |
| --- | --- |
| `target/debug/deps` (11,821 files) | 197 GB |
| `target/debug/incremental` (4,313 crates' states) | 37 GB |
| `target/debug/build` | 1.0 GB |
| `target/llvm-cov-target` | 15 GB |
| `target/release` | 2.3 GB |
| `target/tmp` (the acceptance tests' downloads) | 680 MB |
| `target/x86_64-unknown-linux-musl` | 302 MB |
| `fuzz/target` | 12 GB |

1,245 files in `deps` were over 100 MB, 179.8 GB together. By name, without
the hash: `atomos` — the command, as the integration tests build it, and
its unit tests — 60 times, `build` 38,
`apt` 35, `sandbox` and `networks` 28, and each of `atomos-engine`'s other
test binaries 27 times. The 60 `atomos` binaries were written on eight days
between 2026-10-06 and today, four of them today.

None of it is wrong of cargo: a unit's hash covers its dependencies, features
and flags, a changed one is a new unit, and cargo removes nothing it built.

## Used is what was read

Cargo reads the fingerprint of every unit a build needs, fresh or not. Checked
by setting the access time of both `indicatif` fingerprints back five days
(`touch -a -d '5 days ago'`) and running `cargo test -p atomos-output
--no-run` and `cargo clippy -p atomos-output --all-targets`, both of which
compiled nothing: afterwards `lib-indicatif` and `dep-lib-indicatif` in both
said today, `invoked.timestamp` and the JSON still five days ago. On
`relatime` a read is noted when the noted one is a day old or older, so a unit
used in the last two days has a time inside three: that is the mark.

## The sweep

`sweep_build_directories` in `ci/run-all.sh`, first on a made-up directory —
a used unit and an unused one with a build script's output, a test binary
and an object file of its own, an old and a young file no fingerprint names,
names without a hash, the binaries cargo copies up, two crates' incremental
states, a deeper profile — and then on the real one:

```console
$ time bash sweep-real.sh   # the functions from ci/run-all.sh, sourced
NOTE target: 71.1 GB, after removing 198.7 GB no build had used for 3 days
NOTE fuzz/target: 0.9 GB, after removing 11.0 GB no build had used for 3 days
real    0m40,637s

$ time bash sweep-real.sh
NOTE target: 71.1 GB, after removing 0.0 GB no build had used for 3 days
NOTE fuzz/target: 0.9 GB, after removing 0.0 GB no build had used for 3 days
real    0m7,414s
```

Most of the seven seconds is `du` over the 71 GB, twice per directory.

## Debug information

Each setting built from an empty target directory, once:

```sh
env $SETTING CARGO_TARGET_DIR=$DIR cargo test --workspace --all-features --no-run --quiet
```

| Setting | Time | Built | `atomos`, the largest binary |
| --- | --- | --- | --- |
| `CARGO_PROFILE_DEV_DEBUG=true` (cargo's default, what we had) | 45 s | 13,373,453,373 bytes | 221,751,488 bytes |
| `CARGO_PROFILE_DEV_DEBUG=line-tables-only` | 41 s | 6,296,144,547 bytes | 103,195,688 bytes |
| `debug = true`, `CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=unpacked` | 43 s | 6,685,260,574 bytes | 100,103,088 bytes |
| line tables, and none for dependencies (`--config 'profile.dev.package."*".debug=false'`) | 40 s | 5,368,027,831 bytes | 89,520,048 bytes |

A run each: the sizes do not change from run to run, the times would by a
second or two.

What is left of `atomos` with line tables only, by `readelf -S`: 27.2 MB
of code, 17.2 MB of symbol names, 15.8 MB of line tables, 12.6 MB of
`.debug_info` (the standard library's, which comes built), 12.0 MB of
`.debug_str`.

## Conclusion

- **`[profile.dev] debug = "line-tables-only"`.** Half the size, a little
  faster, and nothing that is used is lost: a panic's backtrace names every file
  and line, dependencies' included; nothing in the repository reads the rest
  with a debugger. `split-debuginfo = "unpacked"` keeps all of it at 6 % more,
  the day something does. Dropping dependencies' lines as well would save
  another 15 % and cost the lines of a backtrace that passes through them.
- **The sweep at the start of every whole run**, three days, and two past
  100 GB. The directory then holds what the last days' builds used: each
  variant the commit tier builds — the workspace's tests, clippy's checks, the
  coverage build, the features the network and QEMU tests turn on — and
  whatever the last two days' dependency changes made, at half the size each
  from now on.
- The first build after this change builds everything again (the profile is
  in every hash), and the copies with full debug information go three days
  later.
