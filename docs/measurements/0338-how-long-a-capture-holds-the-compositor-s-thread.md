# 0338 -- How long a capture holds the compositor's thread: `glReadPixels` against the two-stage read back

**Date:** 2026-12-24
**Question:** How long does reading a 1920x1080 picture back hold the
thread that draws -- the compositor's, whose every client's next frame
waits with it -- when it is read with `glReadPixels` into memory, as
gnome-shell's screenshot and Mutter's screen cast in shared memory read
by what is known of their sources (not yet checked against Mutter's main
branch; the screen cast's next block reads it), and when it is read
through `atomos_graphics::Readbacks` (roadmap M22.81, decision 0219
amended 2026-12-24)? And does the read back's order -- the
copy into the pixel pack buffer sent right behind the drawing, or only
once the drawing's fence signalled -- matter?
**Answer:** **On Mesa's software rasteriser, `glReadPixels` held the
thread 22.3 ms at the median (p95 25.8 ms); the read back held it 0.13 ms
to start, 1.4 ms to send its copy once the drawing was done, and 1.4 ms to
map and copy the pixels out -- 3.0 ms in all, a seventh, and never for
the drawing. A copy sent right behind the drawing held the thread as long
as `glReadPixels` did (58.0 against 58.2 ms at the median, on a machine
under three times the load): llvmpipe packs into the buffer on the
calling thread and waits for the drawing first. So the read back waits
for the drawing's fence before it copies.** On a GPU the copy is the
GPU's own and holds the thread for no time at all; that is not measured
here -- the build machines have no GPU -- and is stage 3's to measure on
the test laptop (section 4).

## 1. The input

A 1920x1080 offscreen framebuffer, RGBA8, cleared red, then forty
1920x1080 quads of a 256x256 texture blended over it at half opacity: the
work the rasteriser is still doing when the read is asked. Each sample
draws a new framebuffer, as every capture of the compositor does, so
that no read waits for an earlier one's. 300 samples of each way, one
after the other in the same process.

The test is `atomos-graphics`'s
`how_long_the_renderer_s_thread_is_held_by_a_read_back`
(`tests/readback.rs`), ignored in the ordinary runs, as a measurement is.
It times, on the renderer's thread:

- `glReadPixels into memory`: `Renderer::read` of the whole frame;
- `a read back started`: `Readbacks::start` -- the fence behind the
  drawing, flushed;
- `its copy sent once drawn`: `Readbacks::finished` at the turn the
  drawing's fence was told -- the copy into the pack buffer and its fence;
- `a read back mapped and copied`: `Readbacks::finished` at the turn the
  copy's fence was told -- the buffer mapped, copied out and unmapped;

and, from the start to the copy's fence told, the whole read back's
latency, the loop's waits on the read backs' descriptor in it.

## 2. The hardware

An Azure Standard_D64ads_v7 build VM (AMD EPYC 9V45, 64 vCPU, 251 GiB),
Debian 13, kernel 6.12.122+deb13-cloud-amd64, Mesa 25.0.7-2+deb13u1,
`llvmpipe (LLVM 19.1.7, 256 bits)` on the surfaceless EGL platform -- no
GPU: the build machines and the desktop's QEMU machine draw this way. The
VM ran other lanes' gates beside it: its load was 37.6 at the start
and 27.9 at the end (one-minute averages of 64 processors).

## 3. The command lines and the numbers

Through the lanes' tool, which syncs the staged tree to the VM and runs
the command there under `nice`:

```
vm-run.sh ~/tcc/atomos-screencast -- bash -c 'cargo test --locked --release -p atomos-graphics --test readback -- --ignored --nocapture how_long'
```

on tree `e2b2dfb80ef970f8c4a04fe4995dc68127d4a96b` (`git write-tree`) over
`a934574743`. Microseconds, 300 samples each:

| What held the thread | min | p5 | p25 | median | p75 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `glReadPixels` into memory | 21,135 | 21,428 | 21,912 | 22,327 | 24,104 | 25,810 | 32,710 | 39,419 |
| a read back started | 113 | 118 | 123 | 129 | 135 | 154 | 187 | 637 |
| its copy sent once drawn | 1,306 | 1,338 | 1,377 | 1,415 | 1,477 | 1,650 | 2,063 | 2,553 |
| mapped and copied out | 1,296 | 1,368 | 1,418 | 1,441 | 1,478 | 1,609 | 2,023 | 2,940 |
| (latency) started until the copy was told done | 22,196 | 22,573 | 22,950 | 23,376 | 25,185 | 26,918 | 30,549 | 37,652 |

The order of the copy, measured before it was changed: the same test with
the copy sent by `Readbacks::start` right behind the drawing (the block's
first form), on another build VM of the same size, under a load of 123:
`glReadPixels` 58.2 ms median (p95 74.1 ms, max 175.0 ms), the read back
started 58.0 ms median (p95 74.9 ms, max 98.2 ms), mapped 0.94 ms median.
llvmpipe's `glReadPixels` into a bound pack buffer waits for the
rasteriser and copies on the calling thread, as into memory; only the
mapping was saved. The two-stage form was measured twice: the run in the
table, and before it, on a third build VM under a load of 34 to 79, 23.1
ms against 0.125 ms to start, 1.41 ms to send the copy and 1.38 ms to map
(medians) -- the table's figures within their spread.

### EGL's display lock

Mesa used to hold an EGL display's lock through `eglClientWaitSync` on a
fence, so that every other thread's EGL call on that display --
`eglMakeCurrent`, which every renderer call makes first -- waited for the
GPU behind it. The test also makes three 1x1 framebuffers, each with the
context made current, right after a read back starts -- while the read
backs' thread waits for the drawing's fence -- and once with no read back
on its way. On the handed tree (another run, atomos-build11, load 99 to
82; its other rows 27.4 ms against 0.17, 1.7 and 1.5 ms at the median):

| Three framebuffers made | min | p5 | p25 | median | p75 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| no read back on its way | 18 | 21 | 25 | 35 | 45 | 48 | 53 | 119 |
| while a drawing's fence is waited for | 7 | 8 | 10 | 13 | 18 | 29 | 49 | 5,237 |

Behind a held lock they would take the drawing's remaining time, some
20 ms; they took microseconds, so Mesa 25.0.7 lets the lock go while a
thread waits (its `egl_relax`). The one sample of 5.2 ms, under a load
of 99 on 64 processors, is not a wait of the lock's length either. A
Mesa that held the lock would make every read back a wait of the
compositor's again: the test is the check for each Mesa the images
take.

## 4. The conclusion, and what is left open

- On the software rasteriser a capture holds the compositor's thread
  about 3 ms instead of 22 ms at 1920x1080, the rest of the read back
  done while the loop serves its clients and draws: the 2026-12-24
  amendment of decision 0219 holds there by this measurement. The 3 ms
  are two copies of 8 MiB on the processor, llvmpipe's into the pack
  buffer and the map's out of it, which scale with the area read.
- The read backs' thread waiting for a fence does not hold EGL's display
  lock on Mesa 25.0.7: the renderer's calls meanwhile took microseconds.
- Waiting for the drawing's fence before the copy is what makes it so:
  the copy sent behind the drawing waited for the drawing on the calling
  thread. The order costs a GPU nothing -- one fence more, waited for by
  the read backs' thread.
- **Open, for stage 3 on the test laptop (Iris Xe, Mesa's `iris`):** the
  same test, `--ignored`, on the laptop's render node, where the copy into
  the pack buffer is the GPU's: the claim is that "its copy sent once
  drawn" and "mapped and copied out" then hold the thread well under a
  millisecond, and that `glReadPixels` into memory holds it for the
  drawing's time. Until it runs there, that is expected, not known.
