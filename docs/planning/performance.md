# Performance — the standing job, and its log

§13 makes speed part of the work rather than a phase after it: in generation, in
the build, in installation and in the tests, including in code that is already
written, with **one large pass once every feature stands**. This page is where a
candidate is written down the moment it is noticed, so that the pass starts from
a list rather than from memory. A gain is measured before and after, or it is not
a gain (§13).

## Done

| What | Measured | Where |
| --- | --- | --- |
| Debian's packages cached across builds, never stale | A full rebuild of the example from ~50 s to ~41 s; image byte-identical | [measurement 0009](../measurements/0009-the-package-cache.md) |
| The base image's layers kept by digest | Already in place before this log: a warm build fetches only the manifest | [the base image](../build/base-image.md) |
| The manifest an index names kept by digest, like a layer | About 170 ms of every warm build: 1.05 s to 0.88 s for the base image | [measurement 0010](../measurements/0010-the-manifest-by-digest.md) |
| The acceptance tests share their downloads under `target/` (Q-081) | About 8 s of a `merge` run: the two QEMU acceptance tests from 113.8 s with nothing downloaded to 106.1 s with 29 MB of blobs and 202 MB of packages kept. Small, because booting and apt's own work dominate — and the two tests now queue at the shared package cache | This log; `cargo test -p atomos-cli --test qemu --features atomos-cli/qemu`, timed twice in a row |
| What is compiled: x86-64-v3 for Rust and C, fat LTO, `atomos-init` for size | No speed change measurable on the heavy paths — they are dispatched at run time or bound by memory; `atomos` 7 % smaller, `atomos-init` 3 % | [measurement 0012](../measurements/0012-what-is-compiled.md) |
| A registry that does not answer (the unhappy path) | A firewall that drops connections held a build for 60 s and then said `timeout: global`; now 10 s, naming the part that stopped. A large layer over a slow line is no longer cut off at 60 s: the body's bound follows its size | `atomos-oci` client tests; measured against a black-holed address |
| `validate` asking resolvers that do not answer (the unhappy path) | Asked at once instead of one after another: 3.0 s to 1.5 s for the example with two unreachable resolvers, the same notes in the same order | Timed with `atomos validate` against black-holed addresses |
| The folded base image kept in the step store (Q-076) | About 160 ms more: 0.89 s to 0.73 s; image byte-identical | [measurement 0011](../measurements/0011-the-kept-base-tree.md) |
| The initramfs is not compressed a second time | 28 s of every build for 0.67 % of the image | [measurement 0007](../measurements/0007-the-initramfs-compressor.md) |

## Candidates, not yet measured

| Where | What was noticed | Why it might pay |
| --- | --- | --- |
| A package step against a mirror that does not answer | Measured with apt 3.0 against a black-holed mirror: 37 s before `apt-get update` gives up on one source — after the tree has already been written out for the sandbox | Bounding it would mean telling apt how long to wait (`Acquire::http::Timeout`, `Acquire::Retries`), and §13 says that once apt runs, apt decides. Q-079's own request to the archive, once it exists, notices an unreachable mirror before the sandbox is set up, which is the better place to fail fast |
| Packing the image | 0.55 s of every build, warm or cold. **Already on every core**: 664 blocks of 128 KiB at zstd level 15 are about 7 s of processor time, spread over 16 threads. A queue instead of equal shares was tried — 515 ms instead of 520, the same bytes — and is not a gain; the spread between threads is two threads sharing a core, not blocks costing different amounts | The lever is not compressing a block whose bytes did not change: [Q-028](../QUESTIONS.md) |
| A new base image | Unpacking its layer is 0.17 s of `miniz_oxide` on every new `stable-slim` | `flate2`'s `zlib-rs` backend is reported faster; it would be a new transitive dependency |
| Shipping static | When `atomos` ships against musl (§5), musl's allocator is slow for many small allocations, which is what folding a tree is | Measure when the binary is musl; today it is built against glibc |
| Packing the image | The squashfs is packed from scratch on every build, even when every step was a cache hit | [Q-028](../QUESTIONS.md), planned: blocks that did not change compress to the same bytes |
| The sandbox | A tree is materialised to disk and read back for every package step, the whole root filesystem each time | The expensive part of a package step is the tree going in and out, not apt ([measurement 0006](../measurements/0006-the-package-step.md)) |
| The VM disk | The ESP is written as a 1 GiB buffer in memory, of which a few hundred megabytes are the UKI | The FAT writer could stream, as the qcow2 writer does; zero pages cost address space rather than memory, so this matters on a small build machine and not here |
| Validation | `atomos validate` resolves variables, which may run commands, every time it is asked | Correct by design (§14b), and noted only because a slow command is a slow `validate` |
