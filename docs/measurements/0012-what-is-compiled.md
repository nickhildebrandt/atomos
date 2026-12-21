# 0012 — What is compiled: x86-64-v3, fat LTO, and a small init

**Date:** 2026-10-04
**Question:** The owner's instruction: optimise what is compiled, not how long
compiling takes; assume a modern processor (AVX2) for `atomos` and for what goes
into an image; optimise `atomos-init` for loading where that is the better
trade. What does each of those buy, measured?
**Answer:** **Assuming x86-64-v3 and switching to fat LTO change the speed of
atomos's own heavy paths by nothing measurable** — the code that dominates is
either already dispatched by processor at run time or bound by memory. Fat LTO
makes `atomos` **7 % smaller**. `atomos-init` at `opt-level = "s"` is the
smallest of three levels, by 3 %. The real gains are elsewhere and are listed at
the end.

---

## Input

Release builds on one machine (AMD Ryzen 7 PRO 8700G, Zen 4, which has AVX2 and
AVX-512), timed with a throwaway release-mode test: the best of five runs for the
image paths, of three for the vault, against the base image `debian:stable-slim`
at `sha256:520c7157b4b1…` (one layer, 3,268 paths, 79 MB as a tree).

## Speed

| Path | Before: `opt-level 3`, thin LTO, no processor assumed | x86-64-v3 (Rust and C) | x86-64-v3 and fat LTO |
| --- | --- | --- | --- |
| Unpacking the layer (gzip, then tar) | 167.3 ms | 167.9 ms | 167.5 ms |
| Folding it into a tree | 11.0 ms | 11.1 ms | 11.0 ms |
| Writing the tree down as a layer | 13.0 ms | 12.3 ms | 12.5 ms |
| SHA-256 over those 79 MB | 31.4 ms | 31.5 ms | 31.8 ms |
| Reading the layer back into a tree | 6.7 ms | 7.3 ms | 7.1 ms |
| Packing the squashfs (libzstd) | 562.2 ms | 580.1 ms | 556.1 ms |
| Deriving the vault's key (Argon2, `Cost::DEFAULT`) | 1,531.9 ms | 1,424.1 ms | 1,522.8 ms |

Every column is within the spread of the others; the vault, which moves the most,
moves by as much between two runs of the same build. The reasons are visible in
what each path is:

- **SHA-256** runs at 2.5 GB/s before and after: `sha2` already detects the
  processor's SHA extensions at run time.
- **libzstd** was compiled with `-march=x86-64-v3` (checked in the `cc` output of
  `zstd-sys`); it already chooses its BMI2 paths at run time.
- **Argon2** at 1 GiB is bound by memory, not by instructions.
- **Unpacking and folding** are `miniz_oxide` and `BTreeMap` work, neither of
  which the processor flags change.

x86-64-v3 is kept regardless — the owner's baseline — and it reaches every path
that is not measured here; this measurement only says it is not where the time
goes.

## Size

| Binary | Before | After |
| --- | --- | --- |
| `atomos` (thin LTO → fat LTO, both x86-64-v3) | 8,158,312 bytes | **7,567,896 bytes** (−7 %) |
| `atomos-init`, `opt-level = 3` | 513,136 bytes | |
| `atomos-init`, `opt-level = "z"` | 504,952 bytes | |
| `atomos-init`, `opt-level = "s"` | | **497,208 bytes** (−3 %) |

Most of `atomos-init`, as it was measured -- static, with its C library
inside -- was that C library and the precompiled standard library, which
none of these settings reach; that is why the difference is small. It is taken anyway:
init computes next to nothing, so what it costs at boot is what is loaded.

## What assuming AVX2 costs

Tried, to see the failure rather than describe it: the test harness started with
QEMU's default processor, `qemu64`, instead of `-cpu host`.

```
traps: init[1] trap invalid opcode ip:7f9316e4e5f2 sp:7ffee67ead80 error:0 in init[b5f2,7f9316e46000+4d000]
Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000004
```

So the harness starts every machine with `-cpu host`, and
[atomos-init](../boot/atomos-init.md#the-processor-it-needs) and
[the VM target](../planning/the-vm-target.md) say what a hypervisor has to
provide. Both acceptance suites pass with it.

## Where the time is, then

Not in the compiler's options. In order of what a build pays:

1. **Packing the squashfs**, 0.56 s on every build, warm or cold. It is already
   spread over every core — 664 blocks at zstd level 15 are about 7 s of
   processor time — so the lever is not compressing again a block whose bytes
   did not change (Q-028).
2. **Unpacking a new base image**, 0.17 s, on every new `stable-slim` — gzip in
   `miniz_oxide`, for which `flate2` offers a faster backend.
3. The allocator, for many small allocations into `BTreeMap`s: `atomos`
   allocates through Debian's jemalloc
   ([decision 0069](../decisions/0069-a-debian-package-for-debian-13.md)).

They are in the [performance log](../planning/performance.md).
