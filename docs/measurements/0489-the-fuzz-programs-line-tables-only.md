# 0489 -- the fuzz programs with line tables only

**Date:** 2026-12-28
**Question:** The fuzz workspace's release profile, which `cargo afl build
--release` builds every target's program with, carried full debug
information (`debug = true`). On the router's VM the 494 programs and their
build filled the 50 GB disk twice on 2026-12-28, and the fuzzing loop could
not link. How much room do the programs take with full debug information
and with line tables only (`debug = "line-tables-only"`)? Does a crash's
report still name every frame's function, file and line with line tables
only? Is a campaign slower with them?
**Answer:** **Line tables only: the programs take 16.15 GB instead of
51.98 GB (−69 %), a crash's backtrace keeps every frame with its function,
file and line, and the programs run no more instructions.** The code is
not byte for byte the same. Full debug information changes what the
compiler emits by a few hundred bytes a program. Line tables ran 0.55 %
fewer instructions on one target and at most 0.02 % more on another. The
release profile takes line tables only.

## How

On `atomos-build21` (64 processors, shared with other lanes' runs), the
tree of `develop` 8e9f68344f1 with the lane continuousjobs, Rust 1.101.0,
cargo-afl 0.18.2. Both builds ran one after the other into target
directories of their own: `CARGO_PROFILE_RELEASE_DEBUG=true` and
`=line-tables-only nice cargo afl build --release --locked --manifest-path
fuzz/Cargo.toml --target-dir <dir>`.

- **Room.** The sum of `stat -c %s` over the 494 programs in
  `<dir>/release`, and `du -sb` of each target directory.
- **Code.** `objcopy -O binary --only-section=<s>` of `.text`, `.rodata`
  and `.data` of each program in both builds, compared with `cmp`.
- **Speed.** The AFL-built program run once per input by Valgrind's
  callgrind (`valgrind --tool=callgrind`), its "Collected" count of
  instructions summed over the first 120 inputs of the target's committed
  corpus in name order, 37 for `read_console_process`. These VMs have no
  performance counters and their processor time varies by 4 to 9 % under
  load. An instruction count is exact across runs and loads, and the two
  builds differ only in code generation, not in what they do.
- **Reports.** Each of the router's 38 crash inputs of 2026-12-28 run
  through its target's program of each build with `RUST_BACKTRACE=1`, and
  the two backtraces compared line by line.

## Results

| | Full (`true`) | Line tables only | Change |
| --- | --- | --- | --- |
| The 494 programs | 51,975,377,400 bytes | 16,145,645,144 bytes | −68.9 % |
| The target directory | 57,243,377,604 bytes | 19,258,053,189 bytes | −66.4 % |
| A program on average | 105.2 MB | 32.7 MB | |
| `read_console_process` | 17,570,690 bytes | 9,475,239 bytes | `.debug_loc` (4.2 MB) gone, `.debug_info` halved |
| The build | 6 min 36 s | 4 min 39 s | one run each, on a loaded VM |

`.text`, `.rodata` and `.data` were equal in 319 of the 1,482 sections
compared and differed in 1,163. `read_console_process`'s `.text` is
311,242 bytes with full debug information and 311,450 with line tables.

Instructions over each target's inputs:

| Target | Inputs | Full | Line tables only | Change |
| --- | --- | --- | --- | --- |
| `read_console_process` | 37 | 14,220,979 | 14,142,450 | −0.55 % |
| `read_deps_inputs` | 120 | 70,008,034 | 69,755,858 | −0.36 % |
| `drive_compositor` | 120 | 789,156,399 | 788,551,959 | −0.08 % |
| `check_conformance` | 120 | 589,076,246 | 588,996,806 | −0.013 % |
| `decode_picture_png` | 120 | 100,220,045 | 100,238,407 | +0.018 % |

A backtrace has the same frames in both builds, each with its file and
line (`at ./fuzz/targets/read_console_process.rs:24:5`). An inlined
frame's name loses its module path and its generic arguments are written
another way. For example, `read_console_process::exercise` becomes
`exercise`, and `afl::fuzz_with_reset::<...>` becomes
`fuzz_with_reset<...>`. The file and line still name each frame's code.

## What it means

The release profile of `fuzz/Cargo.toml` takes `debug =
"line-tables-only"`. It is what the router's VM had already set for its
loop by a drop-in, `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`, which
the repository now holds itself. The programs still take 16 GB, and the
campaigns' `out/` on the router's VM held another 8.6 GB on 2026-12-28. The
fuzzing job and the mutation job together do not fit that VM's 52.6 GB
with room to spare, so mutation is placed elsewhere (the lane's report).
