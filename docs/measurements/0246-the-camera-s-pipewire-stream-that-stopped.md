# 0246 -- The Camera's PipeWire stream that stopped after a picture: where the frames stop, and whether a person loses a video

**Date:** 2026-12-23
**Question:** Under load, why does the Camera's window test on a PipeWire
daemon of its own,
`a_pipewire_camera_through_the_portal_s_remote_takes_pictures_and_videos`
(`tests/window/pipewire.rs`), record a video with no frame -- 35 of 450
runs at twice the processors in windowflakes' proof (roadmap M0.233)? Are
the frames stopped by the test's camera, by PipeWire, by GStreamer's
pipeline or by the Camera, and can a person's camera stall this way?
**Answer:** **The frames stop in the test's camera, GStreamer's
`pipewiresink` in `provide` mode, at the first turn of its ring of 16
buffers, in every stall; a camera's own node does not stall so, and
whether it writes into a frame the Camera still holds is not shown here
(point 4; answered on 2026-12-29 in section 5: it does, and the Camera
keeps copies since). Driven by
the daemon's driver, the test's camera passed 450 of 450 runs under the
same load. A second defect of the same sink crashed the test's process as
the Camera's stream left it (corrects measurement 0210's reading of that
crash).**

1. **The stall (test's camera).** `pipewiresink` in `provide` mode drives
   the graph itself: each frame it sends starts a cycle
   (`pw_stream_trigger_process`). Between two frames it takes a buffer
   from its pool, and where none is free it waits for its `on_process`,
   which only a cycle calls (`gstpipewirepool.c` `acquire_buffer`,
   `gstpipewiresink.c` `on_process`, 1.4.2). In every stalled run
   PipeWire refused it a buffer as busy (`pw_stream_dequeue_buffer`,
   EBUSY, the consumer's `SPA_META_Busy` mark) at its seventeenth frame,
   the first turn of the 16, while the Camera still held its first frame;
   the sink waited for a cycle only its own next frame would start, and
   sent none again (section 2).
2. **Why the Camera held its first frame.** The first frame stays in the
   viewfinder's branch while the viewfinder starts -- 0.42 to 0.47 s in
   the passing runs logged, 0.54 to 0.75 s in the stalls -- and every
   later frame is given back within a frame or two. At 30 frames a second
   the ring turns after 0.53 s.
3. **The crash (test's camera).** As the Camera's stream leaves it,
   `pipewiresink` frees its buffers on the daemon's thread
   (`gst_pipewire_pool_remove_buffer`), under a frame it is still sending;
   the buffer is not writable (`gst_buffer_remove_memory_range: assertion
   'gst_buffer_is_writable (buffer)' failed`), and the frame is then sent
   through the freed pool data: SIGSEGV (section 3).
4. **A person's camera.** libcamera's and V4L2's nodes run in the daemon,
   are driven by their device, and recycle the buffers PipeWire hands back
   with no busy mark read (`spa/plugins/v4l2/v4l2-utils.c`,
   `spa/plugins/libcamera/libcamera-source.cpp`, 1.4.2: no reference to
   `SPA_META_Busy`). Neither waits as the sink does, so the stall cannot
   happen with them. A GStreamer virtual camera made of `pipewiresink` in
   `provide` mode can; the Camera now says so (roadmap M0.287). **Not
   shown for a camera's own node:** PipeWire's link handed the producer
   back a buffer the Camera still held (the busy refusals of section 1,
   in 278 of e2's 450 runs). A node that reads no busy mark gives such a
   buffer back to its device, which may write the next picture into it
   while the Camera keeps it -- the frame a picture is taken from, held by
   a reference, no copy. Whether it does is measured on the test laptop's
   camera (roadmap M22.347: `tests/held_frame.rs`, a frame held across
   150 and its bytes compared, run by hand with one command, its exit the
   verdict).

**Not reproducible:** the held-frame runs of section 5: they ran on the
test laptop, in the person's session, a person's machine, whose outputs
are not public.

## 1. The runs

On atomos-build10 (Azure, 64 vCPU AMD EPYC 9V45, kernel
6.12.122+deb13-cloud-amd64, Debian 13, PipeWire 1.4.2, GStreamer 1.26.2),
the test's window program built as a debug build (`cargo test --locked -p
atomos-camera --test window --no-run`), each run:

```text
GST_DEBUG="*:2,pipewiresrc:6,pipewiresink:6,pipewirepool:6,basesrc:4" GST_DEBUG_NO_COLOR=1 \
GST_DEBUG_FILE=<run>/gst.log RUST_BACKTRACE=1 taskset -c <cpus> timeout 600 \
  <window program> --exact a_pipewire_camera_through_the_portal_s_remote_takes_pictures_and_videos
```

four runs at once (`xargs -P 4`), all on the processors `<cpus>` beside
`<factor>` x their number of busy loops
(`taskset -c <cpus> bash -c 'while :; do :; done'`), the whole under
`nice -n 19` in the lane's unit on the build machine. The harness passes
`GST_DEBUG` to its child only with windowflakes' change (its review's
finding 3), which the runs of sections 2 to 4 carried in the tree; run c
also passed `PIPEWIRE_DEBUG="2,pw.stream:5"`.

| Run | Tree | Processors, load | Runs | Stalls (video empty, `pipewire.rs:82`) | SIGSEGV |
| --- | --- | --- | --- | --- | --- |
| a | ce1c4a576e | 8, 2 x | 150 | 0 | 2 |
| b | ce1c4a576e | 4, 3 x | 206 (stopped) | 4 (runs 28, 82, 124, 194) | 6 (29, 59, 99, 117, 130, 161) |
| c | as b, `pw.stream` traced | 4, 3 x | 172 (stopped) | 1 (128) | 6 |
| d | camera in the driver's node group | 4, 3 x | 104 (stopped) | 0 | 5 |
| e2 | d, and the camera's stream stopped before the Camera leaves | 4, 3 x | 450 | 0 | 0 |
| f | e2, and the Camera's stall detection (M0.287) | 4, 3 x | 450 | 0 | 0 |

Run a's log levels were written in the wrong order (`*:2` last), so it
holds no PipeWire lines. A third mend tried before e2 -- a `tee` before
the sink, so that the pattern's frames are copied into the sink's buffers
-- hung every run at its start: the sink's `on_param_changed` waits on the
daemon's thread for a pool only its render activates. It was dropped.

## 2. The stalls

In each run the sink took 16 buffers (`add pw_buffer`, 16 lines) and the
Camera's `pipewiresrc` 16. The Camera received 16 frames (`got new
buffer`) and no more; the sink's log ends with one `failed to dequeue
buffer: Device or resource busy`. The Camera's first frame (`got new
buffer` of its first buffer) and its return (`recycle buffer` of that
buffer):

| Run | First frame | First frame given back | Busy refusal | Held |
| --- | --- | --- | --- | --- |
| b 28 | 4.4385 s | 5.0200 s | 4.9218 s | 0.58 s |
| b 82 | 4.2600 s | 4.8797 s | 4.7341 s | 0.62 s |
| b 124 | 3.4493 s | 4.0093 s | 3.9340 s | 0.56 s |
| b 194 | 3.7798 s | 4.3233 s | 4.2799 s | 0.54 s |
| c 128 | 2.9257 s | 3.6778 s | 3.3959 s | 0.75 s |

In the three passing runs whose logs were kept (b 1, 2 and 3) the first
frame was given back 0.43, 0.47 and 0.42 s after it came, 23 to 76 ms
before the sink took its seventeenth buffer, and the stream went on (105
to 113 frames). Every other buffer went back within about one frame.

Run c's `pw.stream` trace shows no `impl_port_reuse_buffer` call: the
buffer reached the sink through the link's buffer exchange, whose
fast-path traces Debian's build compiles out. Which buffer the sink was
refused, and why PipeWire handed it back while the Camera held it, is
therefore not read from the trace; the busy mark is the Camera's hold, and
the Camera held its first frame alone.

**The mend (run d, e2):** the daemon's `Dummy-Driver` and the camera in one
`node.group`, so that the driver -- of the higher `priority.driver` --
drives the camera's group and the sink follows: each cycle calls its
`on_process`, and a refused buffer is passed over at the next. In e2, 278
of the 450 runs met a busy refusal, and none stopped: the five read went
on to 105 to 113 frames.

## 3. The crash

Each SIGSEGV run's log ends, on the daemon's thread, with the sink's
`remove pw_buffer` for its 16 buffers and "all buffers have been removed",
after the Camera's `pipewiresrc` removed its own and went unconnected;
the program's output holds the assertion above just before the harness
says "the tests' process ended by signal: 11 (SIGSEGV)". Measurement
0210 read one such log as `pipewiresrc` freeing its buffers as it stops;
it is the test's sink, whose buffer was in its render at that moment.

**The mend (e2):** before the window closes, the test sets the camera's
pipeline to ready: its threads have ended and no buffer of the daemon's
is held in it, and its node stays on the daemon. Paused instead, the sink
still holds the frame it was sending. e2: no assertion and no crash in
450 runs.

## 4. With the Camera's stall detection

Run f is e2 with the Camera's stall detection (M0.287), on the same
machine and load: the PipeWire test 450 times, the new window test of a
camera that stops sending frames 40 times, and the whole window target
once. The tree handed over differs from f's in four changes: two of form
-- the stall check holds its pipeline through `glib::clone!`, and the
window's first frame reads its pipeline and path in one step --, the
bound of a rate of no frames, which no mode has, held to the floor, and
a camera given up has its stall check taken away at once, not when its
video is finished. Measured on the tree handed over, unloaded, under
coverage: the crate's 42 unit tests and the window target's 105 passed.

| Test | Runs | Passed | Stalls | SIGSEGV |
| --- | --- | --- | --- | --- |
| a PipeWire camera through the portal's remote | 450 | 450 | 0 | 0 |
| a camera that stops sending frames | 40 | 40 | -- | 0 |

The whole window target, unloaded: 105 passed, 0 failed, 1 ignored, in
89 s; exit 0.

Runs h to k (2026-12-24, the review of the block; same machine and
load, on line K's top `b12a7db561`): the window test of a camera that
stops sending frames times its last frame on the source's own thread
now -- the instant the last frame let pass left the source, which it
reaches the tee after -- and asserts the failure came no sooner than the
bound after it, with no allowance; a new window test unplugs a recording
camera whose frames are held and whose sound never ends, so that its
video finishes only at `FINISHING`, and plugs it in again meanwhile.

| Run | Test | Runs | Passed |
| --- | --- | --- | --- |
| h | a camera that stops sending frames | 450 | 450 |
| i | a camera given up while its video finishes (first form) | 100 | 100 |
| j | the pipeline's refusals (frames held under the bound) | 100 | 100 |
| k | a camera given up while its video finishes, plugged in again | 100 | 100 |

Without `retire` taking the stall check away, the last test failed 3 of
3 runs unloaded: the stall the camera given up said failed the window
(`Failed`, not `Viewing`), and stopped the camera plugged in again. Its
first form, which asserted the page left by the unplugging, passed 3 of
3 so: a failure moves no state from `Absent`, which is why it was
rewritten.

## 5. Point 4 answered: a camera's node writes into a frame the Camera holds (2026-12-29)

On the test laptop (HP, image 20261228T2118Z, the UVC "HP HD Camera"
0408:534c through PipeWire 1.4.2's V4L2 node, WirePlumber 0.5.8), in the
person's session, QA ran `tests/held_frame.rs` built at
cameraheldframe's tree (sha256 `f71d9419...`, its stream declared as the
Camera's, `devices::declared`; the tree it was built from is commit
`f7975220e7de`, `refs/qa/cameraheldframe-heldframe1-f7975220e`, git tree
`26c86bfc2c93` on base `246ed522347`): "a frame of 219875 bytes held
across 150 frames, 150 of them unlike it: 178927 of its bytes changed",
exit 101 in 5.75 s. A frame held by reference, as the Camera held a
picture's frame and the first frame the viewfinder showed, is written
into.

**The cause, in PipeWire 1.4.2's sources** (Debian's
`pipewire_1.4.2.orig.tar.bz2`, fetched by `apt-get source
pipewire=1.4.2-1`; the lines read: `src/pipewire/impl-port.c` 263-290,
`spa/plugins/v4l2/v4l2-source.c` 50, 596-603 and 908-950,
`spa/plugins/v4l2/v4l2-utils.c` 1500-1550, `src/gst/gstpipewiresrc.c`
468-503 and 686-706, `spa/plugins/videotestsrc/videotestsrc.c` 545-551
and 778-802. They are PipeWire's work and not in the repository; they
were kept as `pipewire-1.4.2-buffer-recycling.txt`, 6,800 bytes, SHA-256
`d692c38f560747c8038493e23fe6c4b95c3b3340f9517a4f8fb7daa4eb3e5084`):

- The client gives nothing back early: `pipewiresrc` wraps each
  `pw_buffer`, shares its memory into the buffer it pushes and holds the
  wrapper as that buffer's parent, and queues the `pw_buffer` back only
  when the last reference goes (`src/gst/gstpipewiresrc.c` 468-503,
  `buffer_recycle`; 686-706, `gst_memory_share` and
  `gst_buffer_add_parent_buffer_meta`).
- The daemon gives it back regardless: the output port's mixer copies the
  node's `io` to each link and sets its status to `NEED_DATA`, leaving the
  buffer's id in it (`src/pipewire/impl-port.c` 263-280, `tee_process`);
  at its next cycle the V4L2 node queues the buffer that `io` names to the
  driver again (`spa/plugins/v4l2/v4l2-source.c` 930-935,
  `impl_node_process`; `spa/plugins/v4l2/v4l2-utils.c` 1536-1539,
  `v4l2_on_fd_events`), and the device writes a later picture into it. No
  `SPA_META_Busy` is read anywhere on that way.
- The ring sets only how soon, never whether: the V4L2 node offers
  `SPA_MIN(4, max)` buffers (`v4l2-source.c` 600, `MAX_BUFFERS` 32) and
  `pipewiresrc` asks for 16 at least 8; on the test's own daemon the link
  of SPA's test pattern, which offers 2, had 16 (its frames lay in 16
  places), and the held frame was written into all the same; the
  laptop's link had 16 as well (below).

**The mend (roadmap M22.347):** what holds a frame past its passing holds
a copy made at once behind the source, on its streaming thread, before any
queue (`pipeline::Owned`); the viewfinder alone shows the camera's own
buffers. SPA's own test pattern (`spa/plugins/videotestsrc`, two buffers,
`impl_node_process` 793-796) lends as the V4L2 node does, so a window test
holds the same proof without a camera, on the test's own PipeWire daemon.
Both hold what a copy as the Camera makes one keeps; that the Camera's
pipeline holds no lent frame but such a copy -- no queue but the
viewfinder's takes a frame in the memory it passed the tee in -- is held
by a capture test of the window's own pipeline
(`a_raw_camera_s_lent_frames_enter_no_queue_but_the_viewfinder_s`), and
the picture's copy by the pipeline's unit tests.

**With the mend, on the laptop** (2026-12-30 00:07, QA, image
20261228T2118Z, the same camera; `tests/held_frame.rs` built at
cameraheldframe's tree, sha256 `23c534ee...` -- a staged tree of
2026-12-29 about 23:55 whose id was not taken before it changed: it can
no longer be named, and no ref stands for it. Its measurement held the
frame both ways, by reference and as `pipeline::Owned` copies it, and
said the ring and a frame's age beside the verdict (the age since
removed); the tree named above held it by reference alone): "a frame of
195718 bytes held across 150 frames, 150 of them unlike it; a ring of 16
buffers; held by reference, as lent, 175506 of its bytes changed; kept
as the Camera keeps it, 0 changed", exit 0 in 5.73 s. The ring was 16,
not the V4L2 node's 4. The frames' time is not on the monotonic clock as
`pipewiresrc` hands it on: the "age" the run printed, 68 s, was about
the machine's time since its boot, so a frame's time is near nought
there and says nothing of its lateness; a rule for a frame copied too
late (roadmap M22.752) cannot be set from it.

