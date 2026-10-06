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
| Compressed blocks kept by what they hold (Q-028) | A warm build of the example from 5.2 s to 1.9 s; packing was 3.5 s of it. The image is byte-identical | [measurement 0013](../measurements/0013-packing-the-image.md) |
| The folded base image kept in the step store (Q-076) | About 160 ms more: 0.89 s to 0.73 s; image byte-identical | [measurement 0011](../measurements/0011-the-kept-base-tree.md) |
| The initramfs is not compressed a second time | 28 s of every build for 0.67 % of the image | [measurement 0007](../measurements/0007-the-initramfs-compressor.md) |
| A directory's entries found by range rather than by a pass over the whole tree | A warm build of the example from 2.00 s to 1.86 s; image byte-identical | `a54f002`; wall time of a warm build |
| The packed root filesystem held fewer times: the archive sized before it is written, the squashfs compressed and written a window at a time, the tree let go once it is packed, and finally the image packed where it stays inside the initramfs inside the UKI | Peak memory of a warm build from 1570 MiB to 918 MiB; 1.35 s to 1.22 s for the last step alone. Image byte-identical at every step | `e5d757f`, `4f1cdb5`, `cf9bffa`; `getrusage` of the child, old and new binaries alternating |
| Kept layers checked on every core, read from behind their header, and the image hashed while it is written | A warm build from 2.17 s to 1.84 s, on a machine under memory pressure; image byte-identical. Old entries are misses once | `b3df5a5`; old and new binaries alternating on separate caches |
| The ESP of a `vm` disk as the pieces that hold anything, the UKI borrowed rather than copied | Writing the disk from 257 ms to 41 ms, and its peak from 866 MB to 291 MB; the same bytes out | [measurement 0016](../measurements/0016-the-esp-as-pieces.md) |
| Cache entries written without a sync each, and the store walked only when it may be full | Five 50 MiB layers from 278 ms to about 80 ms on a store of 10 000 entries, 1.40 s to 0.30 s on one of 150 000 | [measurement 0018](../measurements/0018-a-walk-per-write.md) |
| The finished tree looked through for private keys on every core, asking first whether a text holds the words at all | 53.6 ms to 4.9 ms of every build for the example; the same verdict | [measurement 0019](../measurements/0019-the-audit-on-every-core.md) |
| The sandbox's tree written, given away, read back and taken away on every core | The boundary on the example's finished tree from 1.63 s to 0.86 s; a build whose steps all run from 76.6 s to 71.2 s on average; image byte-identical | [measurement 0020](../measurements/0020-the-tree-on-every-core.md) |
| The tree handed back through a named pipe, read while it is written | The boundary's median from 1.17 s to 1.04 s on the example's finished tree, nothing of it on the disk | [measurement 0021](../measurements/0021-the-tree-through-a-pipe.md) |
| The registry asked where tokens come from only once per machine | 1.83 s to 1.70 s: one refused request less, three round trips to Docker Hub | `70312df`; old and new binaries alternating |
| The copies the configuration makes run last | A build after the example's `motd` was edited from 65-73 s to 1.4 s: one step runs again instead of thirteen, the kernel's among them | [measurement 0023](../measurements/0023-the-copies-last.md) |
| jemalloc instead of glibc's allocator (Q-098) | The peak of a cold build from 2.4 GB to 1.15 GB, the wall clock unchanged within the noise; mimalloc measured beside it, equal in time, 1.38 GB | [measurement 0025](../measurements/0025-the-allocator-three-ways.md) |
| The name and the timezone after every step that installs a package | A build after the timezone was edited from 65.1 s to 1.3 s, after the name from 72.7 s to 6.8 s; two cold builds bit-identical | [measurement 0024](../measurements/0024-the-name-and-the-zone-late.md) |

## Candidates, not yet measured

| Where | What was noticed | Why it might pay |
| --- | --- | --- |
| A package step against a mirror that does not answer | Measured with apt 3.0 against a black-holed mirror: 37 s before `apt-get update` gives up on one source — after the tree has already been written out for the sandbox | Bounding it would mean telling apt how long to wait (`Acquire::http::Timeout`, `Acquire::Retries`), and §13 says that once apt runs, apt decides. Q-079's own request to the archive, once it exists, notices an unreachable mirror before the sandbox is set up, which is the better place to fail fast |
| A new base image | Unpacking its layer is 0.17 s of `miniz_oxide` on every new `stable-slim` | `flate2`'s `zlib-rs` backend is reported faster; it would be a new transitive dependency |
| The sandbox's tree on a tmpfs | Taking the tree away is 220–300 ms of every package step on btrfs, however many cores ask ([0020](../measurements/0020-the-tree-on-every-core.md)) | Written inside the namespace onto a tmpfs mounted there, it would go with an unmount, and never be written to the disk at all. It moves where the sandbox lives (Q-077) and what a package step holds in memory, so it is the owner's |
| The squashfs writer's bookkeeping | 44 ms of every build for the example's 18 701 paths, a third of it comparing strings in maps keyed by path (callgrind) | Indices instead of paths, resolved once; about 20 ms for rewriting much of the writer |
| Keeping a step's layer | The layer is encoded whole into memory, sealed and then written — a package step's is hundreds of megabytes, held once more beside the tree | Encoding it straight into the cache's file and sealing it afterwards saves its size in memory; hashing each mebibyte as it is made would then be one after another rather than on every core, so what it costs in time has to be measured against what it saves in memory |
| Compressing what does not compress | A block that ends up stored as it was, because compressing did not shrink it, was still searched at zstd's level 15 first — the kernel's modules arrive compressed already | A cheap look first — level 1, or an estimate of its entropy — would skip most of that work; it also decides some blocks at the margin differently, which changes the image's bytes, so it is the owner's |
| Putting a stored layer back | The largest of the example's, 273 MB, takes 100 ms the first time, nearly all of it the memory faulting in, and 26 ms after | Holding it once rather than read whole and then decoded would halve what it costs in memory; the time is the kernel's |
| Validation | `atomos validate` resolves variables, which may run commands, every time it is asked | Correct by design (§14b), and noted only because a slow command is a slow `validate` |
| What the tag means, asked on every build | About 0.5 s of a 1.2 s warm build is the registry's answer, on a line to a registry three round trips away; nothing else is done meanwhile, because every step's address names the base image's digest | Restoring the base tree and the kept steps under the digest the tag meant last time while the question is out, and keeping them when the answer is the same, would hide most of it. Nothing may run in the sandbox on that guess, and an answer that differs throws the guess away — the tag is still asked every time (§13) |
