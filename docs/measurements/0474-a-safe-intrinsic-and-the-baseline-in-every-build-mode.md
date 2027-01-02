# 0474 -- A safe call of a `std::arch` intrinsic, and the baseline in every build mode

**Date:** 2026-12-27
**Question:** Decision 0421's draft (the study imagelibrary, its §5.8)
rested the picture library's SIMD on one premise: that since Rust 1.87 a
`std::arch` intrinsic which takes no pointer is safe to call wherever its
instruction set is enabled, so that a crate under `#![forbid(unsafe_code)]`
built for x86-64-v3 (decision 0301) may call AVX2's intrinsics with no
`unsafe`. Does Rust 1.101 compile such a call, and with which flags? And
which of the build modes the CI's driver runs give the compiler the
baseline `.cargo/config.toml` names, since Cargo ignores the configuration's
`rustflags` whenever `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` is set, and
rustdoc reads `rustdocflags`, not `rustflags`?
**Answer:** **No flag makes the call safe.** Rust 1.101 accepts a call of
an intrinsic without `unsafe` only inside a function that enables the
instruction set by its own `#[target_feature(enable = ...)]`, and refuses
the call into such a function from any function that does not itself
enable it by attribute (E0133), whatever the build's `-C target-cpu` or
`-C target-feature`: the first caller of every chain needs `unsafe`. A
crate that forbids `unsafe` therefore cannot reach an intrinsic at all;
its SIMD is the compiler's vectoriser over safe code (measurement 0175's
way). Of the driver's modes, `cargo doc` and every doctest (rustdoc) and
the fuzz targets' Clippy (`RUSTFLAGS="--cfg fuzzing"`) were built for the
oldest x86-64, and the fuzz targets' AFL build for the building machine's
own processor (`cargo afl` writes `-C target-cpu=native`: on the VM,
AVX-512, AES and SHA among 29 instruction sets beyond x86-64-v3); the
ordinary build and Clippy and the coverage build (cargo-llvm-cov's
wrapper) were given `-C target-cpu=x86-64-v3`, and the unit tests and
cargo-mutants compiled with AVX2 on (their command lines were not
printed). A `rustdocflags` beside the
`rustflags` in `.cargo/config.toml`, the driver's own flags handed by
`--config` (which Cargo joins to the configuration's arrays) and the
baseline handed to `cargo afl` in `RUSTFLAGS` (appended after its own, the
last `-C target-cpu` winning) give it to every mode.

---

## Input and hardware

- **Hardware:** `atomos-build3`, Standard_D64ads_v7: AMD EPYC 9V45,
  64 vCPUs, Linux 6.12 (Debian 13 cloud kernel), load per core 1.8 to 2.3
  (other lanes' builds; nothing here is a time).
- **Toolchain:** rustc 1.101.0 (4fe83d837 2026-12-22), cargo 1.101.0
  (6b5fa4792 2026-12-16), the repository's pin; cargo-afl 0.18.2 (AFL++
  4.40c), cargo-llvm-cov 0.9.1, cargo-mutants 27.1.0, as the VM has them.
- **Input:** three throwaway crates, each with a copy of the repository's
  `rust-toolchain.toml` and `.cargo/config.toml` (`rustflags = ["-C",
  "target-cpu=x86-64-v3"]` for the target), run on the build VM.

The intrinsic probe, `a.rs` (and as `src/lib.rs` of a crate):

```rust
#![forbid(unsafe_code)]
use std::arch::x86_64::{_mm256_add_epi32, _mm256_extract_epi32, _mm256_setr_epi32};
pub fn first(a: i32, b: i32) -> i32 {
    let x = _mm256_setr_epi32(a, 0, 0, 0, 0, 0, 0, 0);
    let y = _mm256_setr_epi32(b, 0, 0, 0, 0, 0, 0, 0);
    _mm256_extract_epi32::<0>(_mm256_add_epi32(x, y))
}
```

`b.rs`: the same body in `#[target_feature(enable = "avx2")] fn inner`,
called from `pub fn first`.

The baseline probe, a crate whose `src/lib.rs` begins

```rust
#![forbid(unsafe_code)]
#[cfg(not(target_feature = "avx2"))]
compile_error!("BASELINE-MISSING: this build is not for x86-64-v3");
```

with one function, a doctest and a unit test.

## Command lines and raw results

The intrinsic, by rustc alone (`rustc --edition 2024 --crate-type lib
--emit=metadata <file> <flags>`), each refused with exit 1:

| File | Flags | Errors |
| --- | --- | --- |
| `a.rs` | none | 4 × E0133 "call to function `_mm256_…` with `#[target_feature]` is unsafe and requires unsafe block" |
| `a.rs` | `-C target-cpu=x86-64-v3` | the same 4 |
| `a.rs` | `-C target-feature=+avx,+avx2` | the same 4 |
| `a.rs` | `-C target-cpu=x86-64-v3 -C target-feature=+avx,+avx2` | the same 4 |
| `a.rs` | `-C target-cpu=native` | the same 4 |
| `b.rs` | none, `-C target-cpu=x86-64-v3`, `-C target-feature=+avx2` | 1 × E0133 "call to function `inner` with `#[target_feature]` is unsafe", the intrinsics inside `inner` accepted |

`rustc --print cfg -C target-cpu=x86-64-v3` names `avx`, `avx2`, `bmi1`,
`bmi2` and `fma` among its target features: the instruction sets are on,
and the call is refused all the same. Through Cargo the intrinsic crate
was refused by the same four errors in every mode (`cargo build`, with
`RUSTFLAGS`, with an empty `CARGO_ENCODED_RUSTFLAGS`, `cargo test --doc`,
Clippy, `cargo afl build`, cargo-llvm-cov), each rustc line `-v` printed
carrying the target CPU the next table names; `cargo doc --no-deps`
documented it (exit 0: rustdoc does not judge function bodies' safety).

The baseline, crate by crate mode (exit status; "missing" counts the
`BASELINE-MISSING` lines of the output):

| Mode | Command | Exit | Missing | rustc's `-C target-cpu` (from `-v`) |
| --- | --- | --- | --- | --- |
| build | `cargo build --lib` | 0 | 0 | `x86-64-v3` |
| unit tests | `cargo test --lib` | 0 | 0 | |
| documentation | `cargo doc --no-deps` | 101 | 2 | (rustdoc: none) |
| doctests | `cargo test --doc` | 1 | 2 | (rustdoc: none) |
| Clippy | `cargo clippy --all-targets` | 0 | 0 | `x86-64-v3` |
| fuzz Clippy, as the driver ran it | `env RUSTFLAGS="--cfg fuzzing" cargo clippy --all-targets` | 101 | 2 | none |
| fuzz Clippy by `--config` | `cargo clippy --all-targets --config 'target.x86_64-unknown-linux-gnu.rustflags=["--cfg","fuzzing"]'` | 0 | 0 | `x86-64-v3`, then `--cfg fuzzing` |
| AFL build, as the driver ran it | `cargo afl build` | 0 | 0 | `native` |
| AFL build with the baseline | `env RUSTFLAGS="-C target-cpu=x86-64-v3" cargo afl build` | 0 | 0 | `native`, then `x86-64-v3` (the last wins) |
| coverage | `cargo llvm-cov --lib`; `eval "$(cargo llvm-cov show-env --export-prefix)"; cargo build -v --lib` | 0 | 0 | `x86-64-v3` (`show-env` sets `RUSTC_WRAPPER` and `__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS='-Cinstrument-coverage --cfg=coverage'`, no `RUSTFLAGS`) |
| mutation | `cargo mutants --check --no-shuffle -j 1` | 0 | 0 | |

With `rustdocflags = ["-C", "target-cpu=x86-64-v3"]` added to the
configuration's `[target.x86_64-unknown-linux-gnu]` table:

| Mode | Command | Exit | Missing |
| --- | --- | --- | --- |
| documentation | `cargo doc --no-deps` | 0 | 0 |
| doctests | `cargo test --doc` | 0 | 0 |
| every test | `cargo test` | 0 | 0 |
| documentation, warnings denied by `--config` | `cargo doc --no-deps --config 'target.x86_64-unknown-linux-gnu.rustdocflags=["-Dwarnings"]'` | 0 | 0 |
| documentation, warnings denied as the driver did | `env RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps` | 101 | 2 |

The same `rustdocflags` under `[build]` gave the same two zeros.

On the repository's own tree with both guards in `atomos-hardware`'s
`level.rs` (the staged tree of imagelibraryrecord, 2026-12-28 05:59 UTC,
`atomos-build19`, rustc 1.101.0, cargo-afl 0.18.2 with AFL++ 4.40c; the
fuzz targets' project, each into a target directory of its own), the two
modes the driver ran without the baseline:

| Mode | Command | Exit | What refused it |
| --- | --- | --- | --- |
| AFL build, as the driver ran it | `cargo afl build --locked --manifest-path fuzz/Cargo.toml` | 101 | the second guard, `level.rs:83` (`-C target-cpu=native` names AES, PCLMULQDQ and AVX-512F): "this build is for a processor beyond x86-64-v3 ..." |
| fuzz Clippy, as the driver ran it | `env RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --keep-going --manifest-path fuzz/Cargo.toml --all-targets` | 101 | the first guard, `level.rs:63` (no `-C target-cpu`: x86-64's SSE2 alone): "this build is not for x86-64-v3 ..." |

Each failed in `atomos-hardware` alone ("could not compile
`atomos-hardware` (lib) due to 1 previous error"); the driver's commands
as they now stand -- `RUSTFLAGS="-C target-cpu=x86-64-v3"` after
cargo-afl's own, and `--config` for the fuzz Clippy -- built the same
project with exit 0 (the block's gates, 2026-12-28).

The target features rustc names (`rustc --print cfg`, the same toolchain,
on `atomos-build21`, an AMD EPYC 9V45 as well):

| `-C target-cpu` | `target_feature` values |
| --- | --- |
| none (x86-64) | fxsr, sse, sse2 |
| `x86-64-v3` | avx, avx2, bmi1, bmi2, cmpxchg16b, f16c, fma, fxsr, lzcnt, movbe, popcnt, sse, sse2, sse3, sse4.1, sse4.2, ssse3, xsave |
| `native`, beyond `x86-64-v3`'s | adx, aes, avx512bf16, avx512bitalg, avx512bw, avx512cd, avx512dq, avx512f, avx512ifma, avx512vbmi, avx512vbmi2, avx512vl, avx512vnni, avx512vp2intersect, avx512vpopcntdq, avxvnni, gfni, pclmulqdq, rdrand, rdseed, sha, sse4a, vaes, vpclmulqdq, xsavec, xsaveopt, xsaves |

So a probe that refuses a build lacking AVX2 cannot tell a build for
x86-64-v3 from one for `native`: the AFL build's row above passed it while
built for `native`. AES and PCLMULQDQ, which every processor of the
baseline's has and x86-64-v3 does not name, tell the two apart, and
AVX-512F tells x86-64-v4.

## Conclusion

- Decision 0421's point 5 is written on this measurement: an explicit
  intrinsic is reachable only through `unsafe`, so the picture library's
  format crates forbid it and take their SIMD from the vectoriser over
  safe code built for the baseline first. Where an adoption loses more
  than 3 % to the crate it replaces, by instruction counts and by time,
  intrinsics are written in one vector module of the library that every
  format uses, its `unsafe` the coordinator's to allow and named in
  CONTRIBUTING §3's table by the block that needs it (the coordinator's
  ruling of 2026-12-28).
- The baseline reaches every workspace-wide build and the fuzz build, in
  every mode the driver runs, once the configuration gives rustdoc its
  flags, the driver hands its own flags by `--config`, and `cargo afl` is
  handed the baseline; `atomos-hardware` refuses at compile time such a
  build that lacks one of the baseline's instruction sets, or names AES,
  PCLMULQDQ or AVX-512F beyond it (rule C-PROCESSOR-2), so that it is red
  rather than built -- measured on the tree that holds the guards (the
  last table). A build of one package that does not link
  `atomos-hardware` meets no guard.
- To re-examine: when Rust lets a function the build's own target
  features cover call a `#[target_feature]` function safely, the first
  table changes; `rustc --print cfg` and the probe above say so.
