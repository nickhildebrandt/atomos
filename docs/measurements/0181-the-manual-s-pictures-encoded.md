# 0181 -- The manual's pictures encoded

**Date:** 2026-12-22
**Question:** The manual shows the tests' reference pictures (decision
0087, amended 2026-12-22; roadmap M14.58), each decoded and written again
as PNG by the one encoder of the site's and the manual's pictures
(`crates/atomos-manual-build/src/pictures.rs`, `encoded`). Does it write
the same bytes from the same pixels, does it lose any pixel, how small are
its files beside the ones GDK blessed, and is it worth filtering each
picture six ways rather than one?
**Answer:** The same bytes from the same pixels for all **236** reference
pictures of the workspace, every one decoded back to its pixels exactly.
With each row's filter by the least sum alone, as the site's encoder wrote
until now, the files were **14.3 %** smaller than the goldens (4,829,309
bytes against 5,631,923); filtered six ways, the smallest kept, they are
**27.1 %** smaller (4,106,521), and the 219 window pictures **28.0 %**
smaller than GDK wrote them (3,950,240 against 5,483,236) -- Pillow's
`optimize=True` saves **6.4 %** of the same 219. No filter at all is the
smallest for **182** of the 236: a screenshot's long runs of one colour,
which deflate's matches find whole where a filter turns them into
differences. Six compressions at zlib's best cost **80 ms** a picture in
a release build and **250 ms** in the task's debug build, so the manual's
build makes its pictures on every core. Under the coverage build's
instrumentation the whole manual took **96 s** on 64 cores with a branch
in each filter, and **16 s** with the five filters' predictions computed
without a branch and written out (the same bytes): a branch at every byte
is a counter every thread of the build shares.

---

## Input and hardware

- **Input:** every reference picture tracked at develop b653c876f,
  `git ls-files 'crates/*/tests/golden/*/*.png' 'crates/*/tests/golden/*/*.ppm.gz'`:
  219 window pictures as GDK's `save_to_png` wrote them (all RGBA, 8 of
  them of 256 colours or fewer), and 17 QEMU screens, binary PPM by gzip.
  The timing runs used the first 80 `window.png` files of that list.
- **Hardware:** the development host, AMD Ryzen 7 PRO 8700G, 16 threads,
  under the load of other lanes (load average 3 to 5); one thread.
- **Toolchain:** rustc 1.100.1 (`rust-toolchain.toml`); zlib through
  `flate2`'s `zlib` back end, Debian 13's `zlib1g`
  1:1.3.dfsg+really1.3.1-1+deb13u1.
- **Program:** a throwaway binary outside the repository that included
  `pictures.rs` itself (`#[path]`), so the code measured is the code
  shipped: for each picture, read it (`pictures::read`), encode it twice
  (`pictures::encoded`), compare the two, decode the first
  (`pictures::decoded`) and compare it with the pixels read. The binary
  was deleted after the run.

## Results

| Encoder | 236 pictures, bytes | Against the goldens |
| --- | --- | --- |
| The goldens, as blessed (GDK; gzip for the screens) | 5,631,923 | 1.000 |
| Each row's least sum alone (until now) | 4,829,309 | 0.857 |
| Six ways, the smallest kept (now) | 4,106,521 | 0.729 |

| 219 window pictures | Bytes | Against GDK |
| --- | --- | --- |
| GDK's `save_to_png` | 5,483,236 | 1.000 |
| Pillow 11.1, `optimize=True` | 5,131,150 | 0.936 |
| Six ways, the smallest kept | 3,950,240 | 0.720 |

- **Which way won**, of the 236: no filter 182, the least sum per row 42,
  Paeth 9, up 3; sub and average never.
- **The screens:** the 17 QEMU screens are 156,281 bytes as PNG against
  148,687 as gzipped PPM (12 of them larger): flat screens, which gzip
  of the raw pixels packs as well. They are not shipped as PPM; a page
  takes PNG.
- **Same twice:** 236 of 236. **Lossless:** 236 of 236.
- **Time**, 80 windows, each encoded twice and decoded once: 27.3 s in a
  release build, 89.0 s in the debug build `cargo xtask` runs; the encoding
  alone 12.9 s and 39.6 s, so 80 ms and 250 ms a picture.
- **Under coverage**, `atomos-manual-build manual build` of the whole
  manual, built with `-C instrument-coverage` as stage 2's coverage builds
  it and run with a continuous profile (`%c`), on atomos-build (64 cores):

  | Encoder | Wall | Processor time |
  | --- | --- | --- |
  | A `match` and closures a byte and filter (first written) | 96 s | 2,731 s |
  | The same, `opt-level = 3` for the crate | 91 s | 2,216 s |
  | Five predictions at once, without a branch; rows padded with zeros | 32 s | 892 s |
  | And the five filters written out, not looped | 16 s | 363 s |
  | The same on 4 cores | 22 s | 76 s |

  A profile (`perf record -e cpu-clock:u`) put 85 % of the first in the
  filtering. The processor time beyond the 4 cores' is the threads
  contending for the coverage counters they share; optimising does not
  remove them, as a continuous profile updates every counter in memory.
  The manual's 111 pictures came out byte for byte the same from all four
  encoders. Stage 2's task tests give a manual build half a minute.

## Caveats

- **The bytes are zlib's.** The same pixels give the same bytes with the
  same zlib at the same level; Debian 13's is on every build machine. A
  zlib of another lineage -- zlib-ng, miniz -- compresses otherwise, and a
  change of it changes every picture's bytes, which `cargo xtask manual
  check`'s two builds would still find alike, the pins of the pictures'
  words unaffected, as they are of the pixels.
- **Not oxipng.** oxipng is not installed here and is not a dependency;
  it would add its own filter strategies and zopfli. The six ways are what
  PNG's own filters give with the zlib already linked.
- **One machine's times**, under other lanes' load: the ratio of release
  to debug, not the seconds, is what the parallel build rests on.

## Reproduce

Build a binary that includes `crates/atomos-manual-build/src/pictures.rs`
by `#[path]`, with `atomos-png` and `atomos-error` as path dependencies and
`flate2` (feature `zlib`) and `image-webp` from the workspace's lock, and
run it on the list above; for Pillow, `Image.open(p).save(b, 'PNG',
optimize=True)` over the 219 window pictures.
