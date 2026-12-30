# 0362 -- The rasteriser's arenas, its tiles, and the decode helper after the move

**Date:** 2026-12-24
**Question:** Three numbers roadmap M22.191 (the brief paint) leaves to
this lane:
1. What does each thread of the rasteriser's pool add to the process's
   address space, which a helper's `RLIMIT_AS` counts (decision 0247 §9),
   and does glibc's arena per thread need a bound (`M_ARENA_MAX`)?
2. How long does a tile of 256 by 256 pixels take at 96, 192 and 600
   dots an inch, and how many bytes of the budget does it need at least?
3. Does the decode helper grow, or miss its first frame's budget, once
   its resampler is `atomos-resample` and its seals `atomos-confinement`'s
   `frame`?

**Answer:**
1. **An arena's 64 MiB a thread.** glibc gives each thread that
   allocates an arena of its own and reserves a heap of 64 MiB for it,
   which `RLIMIT_AS` counts whole though little of it is touched: the
   pool's address space grew by 63, 66, 198, 526 and 1,054 MiB above the
   start for 1, 2, 4, 8 and 16 threads (the calling thread's arena among
   them; the heaps stay after the threads end, for the next to take).
   With `GLIBC_TUNABLES=glibc.malloc.arena_max=1` the same draws grew it
   by 16, 18, 23, 31 and 48 MiB: about 2 MiB a thread, its stack and its
   block. **A helper that draws on more than a few threads needs the
   bound**: at eight threads the arenas alone take half a gibibyte of
   address space. The decode helper's eight bands fit the gibibyte of
   margin its `LIMITS` give beside two of the largest frame (526 MiB
   measured at eight threads), with little left over. **The launcher
   bounds them** (added 2026-12-25, the review of this block): every
   helper starts with `GLIBC_TUNABLES=glibc.malloc.arena_max=1` in its
   environment (`atomos-confinement`'s `launch::environment`), which glibc
   reads at the helper's start, before its first allocation -- no
   `mallopt`, so no new `unsafe`. The decode helper's peak address space
   for the first frame of the 24-megapixel photo fell from 579 MiB at the
   median of eleven runs (515 to 643) to 76 MiB (76 each), and its
   processor time stayed: 101.5 ms bounded, 102.2 ms without.
2. **3.4 to 5.4 ms a tile, and 257 to 268 KiB.** A tile from the middle of
   a busy US Letter page -- forty lines of eighty glyphs, a ruled table, a
   gradient, a photograph of 256 by 192 pixels and a group that
   multiplies -- drawn 21 times with the store warm, the median: 5.36 ms
   at 96 dots an inch (8.17 ms cold), 3.64 ms at 192 (4.62 cold), 3.45 ms
   at 600 (3.64 cold). At 96 the tile holds most of the page; at 600 a
   few glyphs. The least budget of bytes a tile drew within from a cold
   store, found by halving: 257 KiB at 96, 258 at 192, 268 at 600 -- the
   block's 256 KiB and the glyphs' coverage. The corpus's heaviest pages
   wait for the interpreter (M22.192), which makes their lists.
   *Note of 2026-12-29 (block geometryadopt, roadmap M22.708):* the
   rasteriser these figures measured, on vello_cpu, has been removed
   (decision 0423: PDF pages and the desktop are drawn by the graphics
   card, printing by the processor through tile programs); the figures
   stay as what it cost. A tile's time on the card and on the print
   drawer is measured by the blocks that build them (01-pagesoncard1,
   01-tileraster1).
3. **No.** Built for release on one machine, side by side: the helper is
   1,443,640 bytes before and 1,440,376 after (3,264 fewer); the first frame of the 24-megapixel photo for
   a screen of 2560 by 1600, 31 runs, took 98.5 ms of the processor at the
   median before (p95 111.7) and 96.3 ms after (p95 102.3), at a load of
   0.71 and 0.60 per processor -- within the 100 ms budget of measurement
   0173 both, and the same within the machine's noise. The test that holds
   the budget (`the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget`)
   passed on the tree. The helper does not link `vello_cpu`.

## Method

- **Arenas:** `crates/atomos-paint/tests/measured.rs`,
  `the_address_space_each_thread_of_the_pool_adds`, ignored, run alone in
  a release build on atomos-build20 (`cargo test --release -p atomos-paint
  --test measured -- --ignored --exact ...`), once as is and once with
  `GLIBC_TUNABLES=glibc.malloc.arena_max=1`. It draws a page of 64 blocks
  at 192 dots an inch on a pool of 1, 2, 4, 8 and 16 threads after one
  draw on the calling thread alone, and reads `VmSize` and `VmPeak` of
  `/proc/self/status`. It holds that sixteen threads grow the space by no
  more than an arena's heap, a stack and a block each.
- **Tiles:** the same file's `a_tile_s_time_and_least_bytes_at_three_resolutions`,
  on atomos-build3, under `nice -n 19` on a shared machine: its times are
  an upper bound. Measured before the review's fixes of the same evening,
  which add the budget's bookkeeping of textures and a dash's work and
  change no pixel of this page.
- **The arenas' bound in the helper:** `confined.rs`'s
  `the_arenas_measured` (within `the_first_frame_measured`, ignored), in
  a release build on atomos-build13 at a load of 0.80 a processor: the
  helper started eleven times with the launcher's environment and eleven
  times with it less `GLIBC_TUNABLES`, its `VmPeak` read from
  `/proc/<pid>/status` once its frame was read. Log:
  `~/tcc/offload-logs/paint-fix1-measure.log`.
- **The helper's resize unoptimised in tests:** the same tests' budget
  test, `the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget`, on
  a quiet atomos-build8 (0.06 a processor), where it judges the absolute
  budget: 338 ms against 140, the decode and resize beside it as slow
  (104 hundredths). The resize had moved into `atomos-resample`, which the
  development profile did not optimise as it does `atomos-picture-loader`;
  it now does (`Cargo.toml`). On the busy build VMs of the gates the
  absolute budget is not judged, which is why they passed.
- **The helper:** a worktree of develop c533a1e053 and this one, each
  built for release on atomos-build20 one after the other, `stat` of
  `target/release/atomos-picture-loader`, and `confined.rs`'s
  `the_first_frame_measured` (ignored) in each. Logs:
  `~/tcc/offload-logs/paint-measure1.log`, `paint-helper-ab.log`.

## Consequences

- The pool keeps the standard library's scoped threads, a block each
  (decision 0247's model), not `vello_cpu`'s `multithreading`.
- Every helper's arenas are bounded to one by the launcher
  (`GLIBC_TUNABLES`), the PDF helper's pool's among them: a thread costs
  its stack and its work, about 2 MiB, not 64. Decision 0247 §9 names the
  variable beside the coverage profile's path.
- `atomos-resample` is optimised in the development profile, as the
  decoders are, so that the first frame's budget measures the helper and
  not the build.
