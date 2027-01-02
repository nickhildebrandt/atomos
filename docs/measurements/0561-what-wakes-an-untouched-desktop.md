# 0561 -- What wakes an untouched desktop

**Date:** 2026-12-30, of runs on 2026-12-26 and 2026-12-27 (block
restwakes; landed as c3cb0508caa on 2026-12-29; roadmap M22.456)
**Question:** The test laptop's eighth round (r8, 2026-12-26) counted 941
and 917 session wakeups an hour at an idle desktop with no app, about
54,000 with the ten apps open, and 2 frames in 2 s at rest, which left the
pointer's and the touchpad's latency claims said and not judged. What of
the person's session wakes at a desktop nobody touches -- by program,
thread and source -- which of those wakeups serve no purpose and can go
at their source, and to what bound can a QEMU test hold the session?
**Answer:** **With no app, the session's wakeups fell from 479 an hour to
299 (302 in one run), and what is left is the bar clock's turn of the
minute: the bar three times a turn, the compositor twice.** Two wakers
without a purpose were taken away at their source. The compositor's
client-deadline thread slept on a condition variable, woken by each
dispatch and again 187 ms later; it now sleeps in the read of a timerfd
armed for the dispatch's first look and disarmed with it, and with the ten
apps open the compositor's wakeups went from 487 to 242 in 120 s. The
Secret Service's minute poll is gone. The bar still wakes three times at
each turn of its clock's minute: by its clock's timer, by the compositor's
answer to Mesa's `wl_display.sync`, and by GTK's frame callback. R22.5's
one wakeup a minute is met per process for the bar, and its three
wakeups a turn become one when the bar is ported to the own interface
library (the coordinator's ruling r144-5; D-20261230-0006-3, roadmap
M22.465); the QEMU test holds the three as a bound against going back.
On train C's pin the session manager's watchdog beat adds one a minute:
359 an hour (M22.626).

These figures were measured before the compositor's watchdog of 10 s
(199e0005ee6, 2026-12-27), which this record does not count. With it, an
untouched desktop wakes about 1,079 times an hour, 720 of them that
watchdog (archreview-r144's count, R144-5); with block watchdogatrest,
whose watched units rest and are not woken by their watchdog, the
session's own QEMU runs counted 389 an hour (fix1qemu3) and 329 an hour
(fix1qemu4) for the whole session (watchdogatrest-fix1's report).

The runs' logs and the block's reports are not in the repository: the
build machines' own lines in the logs name the measuring account's home
folder, and the reports are the lane's to its coordinator.

---

## Input

- **The desktop image** of the QEMU tests' desktop machine
  (`a_desktop_machine` in `crates/atomos-cli/tests/acceptance/desktop.rs`),
  built by each run from the tree it ran on: develop 9a4eb681d9 with the
  block's work staged (2026-12-26), then train C's pin edec6c8370 with the
  block ported onto it (2026-12-27). The person is `ada`; her session is
  the shell's parts, the compositor and the services the session starts.
- **The rest:** every app the session starts opened as a person opens it
  and stopped again, a settling rest (15 s in the first runs, 60 s from
  fix round 1 on), then the judged rest of 120 s with no app. In the runs
  of 2026-12-26 up to qemu5 the claim also rested 60 s and 120 s with
  every app open before stopping them; fix round 1 moved those rests into
  the ignored measurement `what_wakes_and_draws_with_every_app_open_measured`.
- **The trace:** the kernel's trace through the project's one recorder
  (`atomos_frametrace::tracefs`, decision 0225), run in the guest as root by
  `atomos-testd trace-rest` (`crates/atomos-testd/src/rest_trace.rs`,
  `docs/boot/testd.md`, "What wakes at a desktop's rest"): `sched_waking`,
  `sched_process_fork`, the high-resolution timers' arming (the idle
  task's own filtered out) and both kinds of timer's expiry, the
  interrupts' handlers and the local timer's, and the frame trace's
  probes; `/proc` read before and after the rest. The commit as landed
  also traces `workqueue/workqueue_execute_start` and judges the
  compositor by what woke it (`Rest::compositor_beyond_its_causes`); both
  came after the runs below.
- **Attribution** (`crates/atomos-cli/tests/acceptance/desktop_wakeups.rs`):
  a wakeup is the timer's that expired on that processor at that moment,
  with its function, the thread that armed it and for how long; otherwise
  the waking task's, or an interrupt's. A process is the session's by the
  person's user id, the kernel's by `PF_KTHREAD`, the system's otherwise
  (decision 0263's classes). A frame is an atomic commit that sets a
  framebuffer, is not test-only and returns 0.

## Hardware

- **Host:** the project's build VMs, one run each, beside other lanes'
  work: atomos-build5, -build7, -build10, -build11, -build12, -build13,
  -build15, -build19, -build20 and -build21 (the run table names which).
  Each run's log says 64 cores and its load per core at the start (0.06
  to 4.27). The processor's model, the memory, the storage and the host's
  kernel were not recorded with these runs. Measurements 0537 and 0543
  name atomos-build16 and atomos-build5 as Azure VMs of AMD EPYC 9V45
  processors; of the other build VMs these runs used, the runs' logs say
  nothing more.
- **Guest:** the desktop machine's hardware as the harness sets it on both
  trees (`its_hardware`): 2 virtual processors, 3,072 MiB, a VGA display
  (QEMU's bochs-drm, which sends no vblank events), an HDA sound card;
  drawing by Mesa's software rasteriser (llvmpipe). The guest's kernel
  is the image's own; its version is not in the runs' logs.

## Command lines

Each QEMU run, on the build VM from a checkout of the block's tree,
[as a QEMU test is run](README.md#running-a-records-commands):

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- an_untouched_desktop_draws_nothing --nocapture
```

In the guest, for each rest, as root over the secure shell:

```
/usr/lib/atomos/atomos-testd trace-rest <seconds> ada
```

and once after the judged rest, `systemctl list-jobs --no-pager`. The
runs before fix round 1 (qemu1 to qemu5) traced by a root shell script of
the test's own in place of `trace-rest`, with the same events and filter.
The ten apps' rests, since fix round 1 the ignored measurement, are asked
by:

```
cargo test -p atomos-cli --features qemu --test qemu -- what_wakes_and_draws_with_every_app_open_measured --ignored --nocapture
```

No run of the ignored measurement is in the block's records; the figures
with the apps open below are of the claim's earlier form.

## Results

The logs (`qemu1.log.zst` to `qemu10.log.zst`, `port-qemu1.log` to
`port-qemu4.log`) and the block's reports (`restwakes-report.md`,
`restwakes-fix1-report.md`, `restwakes-port-report.md`) are not in the
repository (above).

### The judged rest with no app, every run

Wakeups an hour at the rest's rate, as the test prints them.

| Run | Tree | Build VM | Started | Rest | Session | System | Kernel | Frames | Exit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| qemu1 | 9a4eb681d9, unmended | build5 | 12-26 12:12 | 120.0 s | 479 | 63,808 | 63,868 | 2 | 0 |
| qemu2 | 9a4eb681d9, unmended | build5 | 12-26 12:34 | 120.0 s | 479 | 63,118 | 61,378 | 2 | 0 |
| qemu3 | mended | build20 | 12-26 12:52 | 120.0 s | 299 | 63,088 | 59,308 | 2 | 0 |
| qemu4 | mended, final form | build20 | 12-26 13:07 | 120.0 s | 299 | 63,808 | 60,478 | 2 | 0 |
| qemu5 | the review's mends | build15 | 12-26 13:24 | 118.8 s | 302 | 63,439 | 64,560 | 2 | 0 |
| qemu6 | fix round 1, 15 s settle | build12 | 12-26 16:09 | 120.0 s | 479 | 69,989 | 69,869 | 2 | 101 |
| qemu7 | fix round 1, 60 s settle | build19 | 12-26 16:22 | 120.0 s | 299 | 63,089 | 64,379 | 2 | 0 |
| qemu8 | fix round 1 (65daa2897702) | build11 | 12-26 16:37 | 120.0 s | 299 | 63,569 | 61,319 | 2 | 0 |
| qemu9 | fix round 1 (392baacdbc8a) | build7 | 12-26 17:18 | 120.0 s | 299 | 63,599 | 64,409 | 2 | 0 |
| qemu10 | fix round 1 (224e1b1b0bf7) | build21 | 12-26 18:23 | 120.0 s | 299 | 62,099 | 63,539 | 2 | 0 |
| port-qemu2 | ported onto edec6c8370 | build10 | 12-27 02:27 | 120.0 s | 359 | 62,609 | 67,649 | 2 | 101 |
| port-qemu4 | ported onto edec6c8370 | build13 | 12-27 02:58 | 120.0 s | 359 | 62,129 | 67,229 | 2 | 0 |

The outliers and the runs without figures:

- **qemu5**, 302: its rest lasted 118.8 s, 10 wakeups as in the others.
- **qemu6**, 479 after the mends, red: the 15 s settle was too short once
  the open-app rests were gone. The judged rest held 5 wakeups of
  `wireplumber` (by logind) and 1 of the person's own systemd manager
  (`init.scope`), which the test refused ("systemd (init.scope) woke 1
  times in a rest its clock turned 2 minutes in, 0 a turn allowed"). The
  settle became 60 s.
- **port-qemu2**, red: the pin's session manager woke twice ("atomos-session-
  (atomos-session-manager.service) woke 2 times in a rest its clock turned
  2 minutes in, 0 a turn allowed"); the test then took its beat as one a
  minute (`EVERY_MINUTE`, M22.626).
- **port-qemu1** was stopped while it compiled; **port-qemu3** failed
  before the test, the image build's "Build the image's caches" step past
  its 30 s limit on atomos-build13. Neither has figures.

### The session's wakeups in the judged rest, by source

Counts in 120 s, two turns of the minute; before is qemu1, after is qemu7.
qemu2 had the same counts per process as qemu1, and qemu3, qemu4, qemu5,
qemu8, qemu9 and qemu10 the same as qemu7.

| Process (thread) | Woken by | Before | After |
| --- | --- | --- | --- |
| the bar, `atomos-shell` (main) | its clock's timer (`timerfd_tmrproc`) | 2 | 2 |
| the bar (main) | the compositor's thread (its two answers) | 4 | 4 |
| the compositor (main) | the bar's thread (its commit) | 2 | 2 |
| the compositor (main) | a kernel worker (the flip's event) | 2 | 2 |
| the compositor (`client deadline`) | the compositor's thread (a dispatch) | 2 | 0 |
| the compositor (`client deadline`) | its own timer, armed for 187 ms | 2 | 0 |
| `atomos-secret-service` | its own timer, armed for 60,059 ms | 2 | 0 |
| **The session** | | **16** | **10** |

In qemu7 the bar woke at 48.873, 48.877, 48.877, 108.873, 108.876 and
108.879 s of the rest, the compositor at 48.873, 48.877, 108.873 and
108.879 s. In port-qemu4 the bar and the compositor woke as in qemu7, and
the session manager twice more, at 19.791 and 79.831 s, by a timer armed
for 60,059 ms: 12 in 120 s, "12 allowed; 359 an hour at the rest's rate,
360 at the allowed".

### With every app open (the claim's earlier form)

Counts in 120 s, and the session's wakeups an hour.

| Run | Session an hour | Frames | The compositor | of it `client deadline` | System Monitor | System Settings |
| --- | --- | --- | --- | --- | --- | --- |
| qemu1, before | 69,567 | 4 | 487 | 253 (122 by its 187 ms timer) | 1,801 | 15 |
| qemu2, before | 70,077 | 122 | 485 | 247 (122 by its 187 ms timer) | 1,814 | 16 |
| qemu3, after | 60,988 | 4 | 242 | 0 | 1,759 | 16 |
| qemu4, after | 60,628 | 4 | 240 | 0 | 1,747 | 16 |
| qemu5, after (119.1 s) | 60,937 | 4 | 238 | 0 | 1,744 | 16 |

qemu2's 122 frames, one a second, came where the System Monitor's graphs
or legends were in view in that boot's stacking: it draws each second's
reading. With the System Monitor on top, rests of 60 s: on its Processes
page 41,936 session wakeups an hour and 26 frames (qemu2), 41,157 and 29
(qemu3); on its Resources page, under the resting pointer, 2,584,470 and
2,075 frames (qemu2: its scrollbar's 60 Hz chain, M22.426); on its File
Systems page (`disks` in the logs) 22,378 and 1 frame (qemu2), 22,079 and
1 (qemu3). qemu3 carried a
change that wrote the Resources page's widgets only while it was mapped;
it changed nothing measurable, and was not kept.

### The system and the kernel in the judged rest

Not mended by the block; each named to its owner in M22.456. Counts in
120 s, qemu1 and qemu7.

| Process | Source | qemu1 | qemu7 |
| --- | --- | --- | --- |
| `atomos-realtime` (canary, watchdog) | timers of 250 and 249 ms | 960 | 958 |
| `atomos-time` | the steering service, and its 1 s reading of the hypervisor | 502 | 507 |
| `atomos-time` (`atomos-time-steer.service`) | `atomos-time` | 368 | 360 |
| systemd, PID 1 | its timerfd at 499 ms (the test daemon's start job, M0.466) | 238 | 238 |
| NetworkManager | its own 4 s timer | 31 | 30 |
| `sh` (`atomos-sensors.service`) | its `sleep` loop | 4 | 5 |
| `kcompactd0` | proactive compaction | 235 | 234 |

## Reading

- What the session does at rest is now the bar clock's minute and nothing
  else: every judged rest from qemu3 on held 10 wakeups in two turns
  (299 an hour; 302 for qemu5's shorter rest), 2 frames, and none of the
  compositor's deadline thread or the Secret Service.
- **The compositor's client-deadline thread** was woken by each dispatch
  it slept through, and again 187 ms later (the budget less its judged
  part): two wakeups for each burst of a client's requests. It now sleeps
  in the read of a timerfd that arming a dispatch sets to the dispatch's
  first look and disarming takes back, both under the slot's lock, so a
  client that keeps to the protocol never wakes it. With the ten apps the
  compositor's wakeups halved (487 and 485 to 242, 240 and 238 in 120 s);
  with no app its 8 became 4. Ported onto panelbudget's account on
  2026-12-27, the alarm is set for a call's first look, its account's or
  its budget's, whichever comes first; port-qemu4 saw the thread woken
  0 times.
- **The Secret Service** polled its bus, socket and peers with a 60 s
  timeout that did nothing; nothing in it is due by time, and it now
  waits without one: 60 wakeups an hour gone.
- **The bar's three wakeups a turn** are its clock's timer, the
  compositor's answer to the `wl_display.sync` by which Mesa's EGL
  throttles each swap under GTK's swap interval of nought (the
  shared-memory buffer let go with it), and the frame callback GTK asks
  after every frame, answered at the flip (Mesa 25.0
  `src/egl/drivers/dri2/platform_wayland.c`, GTK 4.18
  `gdk/wayland/gdkglcontext-wayland.c`, read in fix round 1). R22.5 allows
  a process one wakeup a minute, SP-11 60 an hour; the bar wakes 180. The
  rule is kept literally (D-20261230-0006-3, wk-1 (b)), and the two
  exchange wakeups go with the own interface library, which draws a
  frame without a sync throttle and asks a frame callback only where
  another frame follows (M22.465). Until then the test's `AT_A_TURN`
  holds the three as a bound against going back.
- The laptop's 2 frames in 2 s at rest were taken with the ten apps open;
  the System Monitor's reading in view is the likeliest drawer, by
  inference from qemu2, not proven. The laptop's figures on an image with
  this change are QA's.

## What the sources do not say

- The build VMs' processor model, memory, storage and kernel, and the
  guest's kernel version: not in the runs' logs (see Hardware).
- The trees of qemu3 to qemu7 and of the port's runs by fingerprint: the
  reports name the stage of the work each ran on, not its hash; the logs
  say only the base with the index staged (`9a4eb681d9…-dirty`,
  `edec6c8370…-dirty`).
- A run of the test in the form it landed in (c3cb0508caa, with the
  compositor judged by cause and the work-queue event traced): not among
  the block's records.
- The test laptop's figures with this change: QA's, on the next image.
