# 0106 — The compositor's frame time on the headless screen

**Date:** 2026-12-18
**Question:** How long does a frame of `atomos-compositor` take on its
headless screen, on the GPU and on Mesa's software rasteriser, against the
compositor's budget in the desktop's rulebook (R20.2, desktop-quality
FL-13)?
**Answer:** **Within every refresh's budget on the GPU. On llvmpipe,
within the 60 Hz and 120 Hz budgets, and over it at p99 while the host also
builds.**

The test is the worst frame the compositor draws today: three 800x600
windows, each whose whole buffer is read and uploaded again, composited
onto 1920x1080. Two runs on each renderer, of the code as it is handed
over:

| Renderer | Run | Load | p50 | p90 | p99 | Max |
|---|---|---:|---:|---:|---:|---:|
| The machine's GPU (radeonsi) | 1 | 3.4-3.9 | 1.65 ms | 1.86 ms | 2.38 ms | 6.01 ms |
| | 2 | 2.6-3.4 | 1.39 ms | 1.80 ms | 2.10 ms | 2.66 ms |
| llvmpipe, Mesa's software rasteriser | 1 | 3.4-3.9 | 2.53 ms | 3.05 ms | 3.54 ms | 4.20 ms |
| | 2 | 2.6-3.4 | 2.47 ms | 2.96 ms | 3.68 ms | 6.61 ms |

Earlier runs while the code was reviewed, with another build alongside on
the host, gave llvmpipe a p99 of up to 5.46 ms; the GPU stayed under
2.8 ms.

R20.2 gives the compositor 2.0 ms of CPU and 3.0 ms of GPU at 60 Hz (p99),
5.0 ms together. A headless frame waits for the GPU (`glFinish`), so its
time is the two added. Against that sum:

- At 60 Hz (5.0 ms): both fit in every run of the final code. llvmpipe
  was 0.46 ms over at p99 in an earlier run with a build alongside.
- At 120 Hz (4.0 ms): the GPU fits; llvmpipe fits, with 0.3 ms to spare.
- At 144 Hz (3.2 ms): the GPU fits; llvmpipe is over at p99.

Each draw call makes the renderer's context current again, since the
graphics crate's review (decision 0113, GR-3); that costs about 0.3 us a
call, a few microseconds a frame here.

llvmpipe is the renderer of the test machines, not of a desktop. The
budget's split between CPU and GPU cannot be read from a headless frame;
it is measured on hardware (`[pending DQ-8]`).

---

## Input and hardware

The development host: an AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), its
Radeon 780M, 60 GiB of memory, Debian 13, Linux 6.12.121, Mesa 25.0.7. The
host was not idle: its load average is in the table. The
test ran under `nice -n 19`, as every test on this host does.

The compositor is this change's `atomos-compositor`, built with
`cargo test --release`.

## Method

`frame_times_on_the_headless_renderer` in
`crates/atomos-compositor/tests/session.rs`, run alone:

    nice -n 19 cargo test --release -p atomos-compositor --test session \
        -- --ignored --nocapture frame_times
    LIBGL_ALWAYS_SOFTWARE=1 nice -n 19 cargo test --release \
        -p atomos-compositor --test session -- --ignored --nocapture frame_times

- A headless session of 1920x1080 at 60 Hz, with a `wayland-client`
  client in the same thread over a socket pair.
- Three toplevels, each with an opaque 800x600 ARGB8888 buffer in a
  `wl_shm` pool. Each frame, every window attaches its buffer again with
  full damage and commits; one asks for a frame callback.
- The time is `Session::render_us`, the wall-clock time from just before
  the session reads the buffers to just after `glFinish`. It covers:
  - the three `pread`s of 1.9 MB each;
  - the texture uploads;
  - the clear and the three textured quads;
  - the wait for the GPU.
- 60 frames of warm-up are not counted, then 600 frames are.

## What it does not show

- **Scheduling**: whether frames meet their vertical blank, which the
  frame clock decides. That is FL-3's dropped-frame harness on vkms and
  hardware.
- **Damage tracking**: every frame repaints the whole output (D-4 of the
  porting record). Frames that change little will cost less once it
  exists.
- **dmabuf clients**: a GPU client's buffer is imported, not read. Every
  buffer here is shared memory, so the reading cost is the worst case.
- **The split** of each frame between the CPU and the GPU.
- **The clients' requests**: reading them and acting on a commit (its
  callbacks, its damage, its tree's layout compared) happen in the
  dispatch before the frame, outside this time.
