# 0390 -- The sanitizers' load on the router's VM, and their first runs

**Date:** 2026-12-25
**Question:** Decision 0259 §13 asks the load of a sanitizer run on the
router's VM before it runs there, and its share of the VM's time
(REQ-CI-438); §10 asks AddressSanitizer over the tests of every crate with
`unsafe` or a foreign library and over every fuzz target, and
ThreadSanitizer over the concurrent modules (roadmap M0.135, Q-642). What
does each cost in processor time and disk, on the router's VM beside
fuzzing and the mutants, and what do the first runs report?
**Answer:** **A day's AddressSanitizer round takes 6,389 s of a
processor on atomos-build8 and about 6.2 hours of one on the
router's VM -- 4.3 % of the VM's 144 processor-hours a day -- and
ThreadSanitizer's 194 s there, about 0.2 hours, 0.13 %; but the builds
take about 70 GB of disk where the VM has 7.2 GB free, so that the round
cannot run there as its disk stands.** A processor of the router's VM
compiles about 3.5 times slower than one of atomos-build8. No report of
either sanitizer is in atomos's code or a Rust crate's: AddressSanitizer
reported nothing on the 39 crates' tests with leak detection off, and
nothing on the 16,385 corpus inputs; every data race ThreadSanitizer
reported on the seven exceptions' tests had its top frame in a C library
(libaudit through PAM, Mesa's EGL, OpenSSL's Argon2 threads). Leak
detection reported 26 leaks of atomos-syscall's forked children, which end
by `exit` on purpose, 6 of the exceptions' C and C++ libraries and 9 in the
fuzz corpora, none undefined behaviour; it stays off.
In 24 of the 32 binding users, 122 tests fail under AddressSanitizer
with no report of the runtime's in their directories: the tests'
environments and bounds, not atomos's code (section 3).

*Corrected 2026-12-25, after the measurement* (the block's review): the
selection now reads the graph that builds for `x86_64-unknown-linux-gnu`
(`cargo metadata --filter-platform`), counts a `-sys` package only where
it has a build script, and follows normal dependencies outside the
workspace at any depth; it chooses 47 binding users. Which 32 were
measured is not recorded here, so that the change is named against the
rule as first written, which on the same graph chose 114: it adds
`atomos-openraster` (`png` over `flate2` over `libz-sys`) and drops 68
crates whose one binding was `tempfile`'s Windows-only `windows-sys`,
`atomos-ci` among them; `atomos-image` is chosen for `zstd` over
`zstd-safe` over `zstd-sys`, two steps away. ThreadSanitizer runs, beside
the seven exceptions, the tests of 12 crates named as starting threads of
their own (`atomos_ci::sanitizers::selection::CONCURRENT`). The binding
users' figures below were measured on the earlier set of 32, and
ThreadSanitizer's on the seven exceptions alone.

---

## Input and hardware

- The tree: `develop` at `46b25c9926` (2026-12-25), in a checkout of
  it, the block's tree; Rust 1.101.0 as `rust-toolchain.toml` pins it, with
  the targets `x86_64-unknown-linux-gnuasan` and
  `x86_64-unknown-linux-gnutsan` added by `rustup target add` into a
  rustup home of the experiment's own (`RUSTUP_HOME=target/sanexp/rustup`,
  1.2 GB with both targets; the targets 179 MB and 158 MB).
- atomos-build8: AMD EPYC 9V45, 32 processors, Debian 13, the build VMs'
  host setup.
- The router's VM, a guest of the home router: AMD EPYC 3151, 6 virtual
  processors, 44 GB, a disk of 50 GB with 7.2 GB free (85 % used); load
  average 7.2 to 8.3 over a minute as fuzzing (`atomos-fuzz.service`, Nice
  10, `CPUWeight=40`) and the mutants (`atomos-mutation.service`,
  `CPUWeight=idle`) ran.

## 1. The router's processors against atomos-build8's

The same compilation on both, run three times by each machine's shell:

```sh
rustc +1.101.0 --edition 2021 --crate-type lib --crate-name regex_syntax \
  -C opt-level=0 -g --cap-lints allow -o "$out/lib.rlib" \
  $HOME/.cargo/registry/src/*/regex-syntax-0.8.12/src/lib.rs
```

| Machine | Run 1 (user + sys) | Run 2 | Run 3 | Median |
| --- | --- | --- | --- | --- |
| router's VM, under fuzzing and the mutants | 3.910 + 0.836 s | 3.635 + 0.318 s | 3.706 + 0.342 s | 4.05 s |
| atomos-build8 | 1.154 + 0.136 s | 1.042 + 0.132 s | 1.028 + 0.110 s | 1.17 s |

A processor of the router's VM, loaded as it is, takes 3.46 times as long:
the figures of atomos-build8 below are multiplied by 3.5 for the router.

## 2. The builds

Each on atomos-build8, `/usr/bin/time`, the target directory new, every
command with `PKG_CONFIG_ALLOW_CROSS=1` (pkg-config's crate refuses a
target other than the host's otherwise: measured for zstd-sys, libudev-sys
and gtk4-sys):

```sh
cargo +1.101.0 test --locked --target x86_64-unknown-linux-gnu{asan,tsan} -p <crate>... --no-run
cd fuzz && cargo +1.101.0 build --locked --target x86_64-unknown-linux-gnuasan --bins
```

| Build | Wall | User | Sys | Disk |
| --- | --- | --- | --- | --- |
| AddressSanitizer, the 7 exceptions' tests | 8.35 s | 40.34 s | 16.55 s | 2.5 GB |
| ThreadSanitizer, the 7 exceptions' tests | 13.09 s | 78.85 s | 20.46 s | 2.2 GB |
| both into one target directory, line tables only | 15.28 + 14.29 s | 89.10 + 80.28 s | 23.76 + 18.26 s | 4.3 GB |
| AddressSanitizer, the 32 binding users' tests (first) | 55.21 s | 1,173.54 s | 320.02 s | 40 GB |
| the same, again from new (run 5) | 58.11 s | 1,255.25 s | 326.17 s | -- |
| the same, line tables only | 48.02 s | 1,132.94 s | 273.83 s | 42 GB with the exceptions |
| AddressSanitizer, every target of the fuzz workspace | 37.29 s | 599.37 s | 234.94 s | 30 GB |
| the same, line tables only | 29.01 s | 473.35 s | 151.23 s | 18 GB |

Line tables alone (`CARGO_PROFILE_{DEV,TEST}_DEBUG=line-tables-only`)
spare little but the fuzz workspace's disk, and a report needs its frames'
lines. The round's builds hold about 70 GB at most (the binding users' 40
to 42 GB with the exceptions', the fuzz workspace's 18 to 30 GB): the
router's 7.2 GB free hold the exceptions' 4.3 GB alone.

## 3. The runs

Each crate's tests by `cargo test --locked --target <target> -p <crate>
--no-fail-fast`, the runtime's reports into a directory of the crate's
(`log_path`):

| Run | Wall | User + sys | Reports |
| --- | --- | --- | --- |
| AddressSanitizer, the exceptions' tests, leaks on | 48.3 s | 105.5 s | 32: 26 leaks of atomos-syscall's forked children, 1 failed allocation (atomos-syscall's test of `SIZE_MAX`), 4 leaks under atomos-giac, 1 under atomos-graphics, 1 under atomos-openssl |
| AddressSanitizer, the exceptions' tests, leaks off | -- | -- | none; atomos-syscall's test of memory limits and atomos-graphics' two `libgbm` header tests fail with no report (below) |
| ThreadSanitizer, the exceptions' tests | 47.5 s | 94.8 s | 8 files: data races at `libaudit.so.1` (1), `libEGL_mesa.so.0` (5) and `libcrypto.so.3` (1), each the top frame, and the same failed allocation |
| AddressSanitizer, the 32 binding users' tests, leaks off | 2,661.2 s | 3,674.6 s | none |
| AddressSanitizer, every fuzz target over its corpus (16,385 inputs), leaks on | 236.84 s | 236.22 s | 9, all leaks |
| the same, leaks off | 134.45 s | 135.76 s | none |

The exceptions' runs, by crate (user + sys):

| Crate | AddressSanitizer | ThreadSanitizer |
| --- | --- | --- |
| atomos-giac | 7.43 s | 6.63 s |
| atomos-graphics | 46.04 s | 25.76 s |
| atomos-multiprecision | 12.31 s | 7.68 s |
| atomos-openssl | 30.71 s | 47.43 s |
| atomos-syscall | 7.49 s | 3.00 s |
| atomos-syscall-process | 1.37 s | 1.43 s |
| atomos-textdomain | 0.14 s | 2.88 s |

The binding users' runs, run 5 (wall, user + sys, tests failed): 2,661.2 s
of the clock and 3,674.6 s of a processor in all, the slowest by the clock
`atomos-text-editor` (483.5 s), `atomos-files` (429.8 s) and
`atomos-archive-manager` (268.0 s), by the processor `atomos-manual-build`
(770.3 s) and `atomos-modules` (778.3 s). Eight crates passed whole:
`atomos-archive`, `-archive-encoder`, `-document-scanner-model`,
`-manual-build`, `-oci`, `-pdf-syntax`, `-scan` and `-testkit`.

A breaker in safe Rust for both (run 6): a crate whose test asks
`Vec::<u8>::with_capacity(1 << 41)`, 2 TiB, under
`allocator_may_return_null=0`. AddressSanitizer ended it with status 1 and
ThreadSanitizer with status 66, each with one report in `log_path`'s
directory, `requested allocation size 0x20000000000 exceeds maximum
supported size of 0x10000000000` (ThreadSanitizer's words;
`allocation-size-too-big` in the summary), its frames naming
`planted::reserve` and the test by their sources. `llvm-symbolizer`, which
names them, is LLVM 19's on atomos-build8 and on the router's VM alike
(Debian's `llvm`).

The job's own planted crate, both breakers under their targets (run 7,
2026-12-25, atomos-build8, a toolchain 1.101.0 of the run's own with both
targets): the crate the job writes, byte for byte, its tests run with
`log_path` and `allocator_may_return_null=0` as the job runs them.
`breaker::descends_without_a_bound` under AddressSanitizer ended with
status 1 and one report, `AddressSanitizer: stack-overflow`, its frame #0
compiler-rt's `__asan_memcpy` and #1 `planted::descend` at `src/lib.rs:8:17`,
the summary's kind `stack-overflow`: the breaker the job looks for.
`breaker::asks_past_the_runtime_s_bound` ended with status 66 under
ThreadSanitizer and 1 under AddressSanitizer, each with one
`allocation-size-too-big` naming `planted::reserve`. The stack overflow is
caught by the runtime's handler of the fault and the allocation by its
allocator: neither proves a crate under test instrumented. That the
overflow was met in `__asan_memcpy`, which only instrumented code calls,
shows the planted crate built with the sanitizer, and no other.

What the reports were:

- *Leaks of forked children.* atomos-syscall's tests fork and end the
  child by `exit(3)`, so that its coverage is counted; LeakSanitizer in the
  child sees only the thread that forked and takes the harness's heap for
  lost (26 of 27 reports). Leaks are no undefined behaviour in Rust
  (`std::mem::forget` is safe): the job runs with `detect_leaks=0`.
- *A failed allocation.* A test that asks for `SIZE_MAX` bytes to see the
  allocation fail made AddressSanitizer end the process
  (`allocation-size-too-big`): the job runs with
  `allocator_may_return_null=1`, as the C library answers.
- *The fuzz corpora's leaks.* `drive_compositor`, `drive_fractional_scale`,
  `drive_presentation`, `drive_session_lock`, `drive_viewporter`,
  `read_places_table` and `render_template`: allocations alive at the
  process's end, none a read or a write out of bounds.
- *ThreadSanitizer's races.* The top frames were `libaudit.so.1` (PAM's
  audit, under atomos-syscall's login test), `libEGL_mesa.so.0` (atomos-
  graphics) and `libcrypto.so.3` (OpenSSL's Argon2 threads under
  atomos-openssl): libraries not built for ThreadSanitizer, its blind spot.
- *Tests that fail with no report.* atomos-syscall's
  `the_limits_of_memory...` lowers `RLIMIT_AS`, under which
  AddressSanitizer cannot map its shadow memory; atomos-graphics' two
  tests of the `libgbm` header hand the target's name to clang through
  bindgen, which does not know it (`no constant _GBM_BO_USE_SCANOUT`).
  The binding users' 122 failing tests, in 24 crates, fall in four
  kinds, none a report in a unit's directory: *a window test's child*,
  the test binary the desktop test kit's harness starts again on its
  display with an environment of the variables it keeps
  (`atomos_desktop_testkit::harness`), was given no `ASAN_OPTIONS`, so
  that LeakSanitizer ran in it and in the programs it starts with its
  defaults, wrote its report to standard error and ended them with
  status 1 -- the window tests of the GTK apps (the harness keeps both
  runtimes' options since this block), and in the same way
  `atomos-login-client`'s and `atomos-desktop-kit`'s, whose children end
  with LeakSanitizer's summary; *a test that holds a program
  to a memory ceiling* (`atomos-forecasts`' 96 MiB `MemoryMax=`,
  `atomos-node`'s round) is passed by AddressSanitizer's shadow memory and
  redzones; *a test that reads which libraries a program links*
  (`atomos-feeds`, `atomos-node`) finds `libm.so.6` more, which the
  runtime needs; and *a sandbox* (`atomos-engine`) whose child cannot fork
  under AddressSanitizer's reservations (`TestPTrace() failed to fork
  (errno 12)`). The archive reader's 79 failed where its own reader could
  not read the fixture it had just written, also without a report; this
  block did not establish why.

## 4. The share of the router's VM

A day's round, from the figures above, the builds as from new (an
upper bound: the target directory is kept, and a day's `develop` rebuilds
the workspace's crates, not their dependencies):

| | atomos-build8 | The router's VM (x 3.5) | Of its 518,400 processor-seconds a day |
| --- | --- | --- | --- |
| AddressSanitizer: builds | 2,472 s | 8,652 s | 1.7 % |
| AddressSanitizer: runs | 3,916 s | 13,706 s | 2.6 % |
| ThreadSanitizer: build and runs | 194 s | 679 s | 0.13 % |
| Both | 6,583 s | 23,039 s | 4.4 % |

The builds' AddressSanitizer figure is the exceptions' 56.9 s, the binding
users' 1,581 s (run 5) and the fuzz workspace's 834 s. The job's unit
takes the weight systemd gives it (`CPUWeight=100`), above fuzzing's 40 and
the mutants' idle weight: the round takes its share from the mutants first.

## Conclusion

- The sanitizers' share of the router's VM is small -- about 4.4 %
  of its processors a day -- but their disk is not: the round needs about
  70 GB, the VM has 7.2 GB free. The round cannot run there until its disk
  grows by about 80 GB, or the round shrinks to what fits; the owner
  decides (the block's report, sanitizers).
- AddressSanitizer runs with `detect_leaks=0` and
  `allocator_may_return_null=1`, and a fuzz input without an address-space
  limit; ThreadSanitizer over the exceptions alone.
- Nothing either reported is a find: the first round finds no undefined
  behaviour in atomos's code or a Rust crate's.
