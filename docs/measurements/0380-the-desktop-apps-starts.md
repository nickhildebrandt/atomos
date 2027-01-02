# 0380 -- The desktop's apps' starts: processor time and wall clock, warm, cold and under load

**Date:** 2026-12-25
**Question:** How much processor time does each app of the kit spend
from its spawn to its first frame's presentation, started alone in the
desktop machine's session by D-Bus activation (decision 0239), warm and
with the page cache dropped -- the figures the start suites' measurement
says each new run against (roadmap M22.32, desktop-quality SP-5,
CONTRIBUTING §5d rule 45)? How
far does the host's load move it, and what guard keeps a loaded run
from being judged? What does a person wait, by the wall clock, alone and
with two busy workers a processor beside the app (SP-7)? How long is an
app's launch, from the launcher's request to the app's `execve` (SE-3)?
And does a slower start show above its figure?
**Answer:** **Warm, the apps spent 264 to 352 ms of processor time at
the median of their quiet runs where the host left six or more quiet
(archive manager 272, calculator 352, camera 285, clocks 264, console
273); cold 497 to 584 ms (archive manager 533, calculator 578, camera
543, clocks 497, console 535, text editor 584). Five apps' runs were
mostly loaded (files, sound recorder, system monitor, system settings,
text editor warm): the median of all their runs, steal among it, was 370
to 576 ms warm and 733 to 897 ms cold. Time the host stole from the
guest is counted as the guest's processes' own (Debian's kernel has no
`CONFIG_PARAVIRT_TIME_ACCOUNTING`), and it moved one app's cold median
from 543 to 828 ms; so the guard is the steal, and a run with stolen time
above a fiftieth of the processor time it measured is repeated, never
judged. Without a stolen tick one app still spent 317 to 515 ms warm
(calculator): the median of fifteen is what holds it. The breaker --
Mesa's shader cache switched off -- took the first app to 786.5 ms, 2.9
times its quiet median. Under two busy workers a
processor, the wall clock rose 1.03 to 1.74 times with the workers in
the system's or the person's background services, and 1.52 to 2.02
times with them in another app's unit, against SP-7's 1.25 and 1.6: on a
host under load, five runs each, not judged. A launch, from the
launcher's `execve` to the app's, both in the kernel's trace, took 34.0
ms at the median of 309 quiet starts and 54.5 ms at the 95th percentile:
above SE-3's 20 ms in 272 of them. A second VM, and the first again in
the evening, found the same image 0.77 to 1.10 times as costly as the
first run; a run of the start gate, while it was one, left four of
twenty rows without a verdict, the host having stolen from too many
runs.** So the starts are a measurement, ignored by the stages (the
coordinator, 2026-12-25: a speed bound judged in QEMU is liveness only),
and `crates/atomos-cli/tests/fixtures/desktop/start-figures.tsv` holds
the last figures, not limits: each row the largest median of the three
runs that had six quiet runs of it or more (section 3.6). They are the
QEMU machine's software drawing, not SP-5's goal of 220 ms warm and
320 ms cold, which is the hardware's and is measured on the test laptop
(roadmap M0.142).

## 1. The input

The desktop machine of `crates/atomos-cli/tests/acceptance/desktop.rs`:
the atomos Desktop image booted in QEMU with 2 vCPUs and 3 GiB, its
display a VGA device, everything drawn in software by Mesa (the
compositor by softpipe, as its unit sets), the person `ada` logged
in by the greeter as a person is. Each app of the kit
(`atomos_programs::desktop()`, role app; ten apps) is started alone, as
a person's launcher starts it: `busctl --user call` of
`org.freedesktop.Application.Activate` on its name, which the session
bus starts the app's unit for. A start runs from the person's service
manager spawning the app's process -- its unit's
`ExecMainStartTimestampMonotonic` -- to the presentation that answered
the first frame callback of its window's first buffer, which the
compositor says on the console:

```text
a window was first presented: process 1234, application org.example.App, at 5678901 us, after 234567 us of its processor time
```

The processor time is the app's process's own
(`clock_gettime(CLOCK_PROCESS_CPUTIME_ID)` of the client's pid, read by
the compositor as it handles the presentation), all its threads; the
time is the presentation's, on the guest's monotonic clock. After each
start the app is stopped, its unit's start limit reset, and its unit
found inactive before the next.

A cold start runs after `sync` and `echo 3 > /proc/sys/vm/drop_caches`
as root. Each app has one warm-up start first, not counted; then the
runs warm, then cold, until fifteen were quiet or thirty were taken.
Then the breaker's fifteen quiet runs, then the starts under load.

The test is `atomos-cli`'s
`started::the_desktop_s_apps_starts_measured_warm_cold_and_under_load`
(`tests/qemu/started.rs`, the work in `tests/acceptance/starts.rs`),
ignored in the ordinary runs, as a measurement is. Its output is kept as
the lane's `measured-3.log` (733 lines, run 1) and `measured-5.log` (run
3, which also read each launch from the kernel's trace, section 3.5).

## 2. The hardware

The Azure build VM atomos-build18 of the pool, AMD EPYC, Debian 13, the
guest's kernel Debian's 6.12 cloud kernel, Mesa's llvmpipe in the guest.
At the run's start the VM's load was 0.49 a core and its promised load
3.00 a core (the run's placement chose it); other lanes' gates ran beside
it the whole run. The host's processors' pressure (`/proc/pressure/cpu`,
`some`, ten seconds) read before each run went from 0.04 to 85 %. **This
is no machine reserved for measuring**, as rule 45 wants for a wall
clock: the wall-clock figures below are this run's, not a claim of the
product's. Run 2, the gate's run of section 3.6, ran on atomos-build19,
its load 1.29 a core and its promised load 2.25 at the start, beside this
lane's own stage 2 and other lanes' gates; run 3 on atomos-build18 again
at 16:26, its load 0.20 a core at the start.

## 3. The data

### 3.1 Processor time, alone

The guard applied after the run to every run's line (the run itself
judged by an earlier guard, its share of the guest's ticks, which let
through 3 stolen ticks of 205): a run is quiet where the guest's
processors' steal between the request and the end, summed over both
(`/proc/stat`, ten-millisecond ticks), is at most a fiftieth of the
processor time measured. Medians in ms; *n* the runs taken after the
warm-up.

| App | Cache | n | quiet | median quiet | median all | least |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| archive manager | warm | 16 | 8 | 272.2 | 287.9 | 248.6 |
| archive manager | cold | 15 | 14 | 533.4 | 534.1 | 477.3 |
| calculator | warm | 17 | 13 | 351.8 | 358.5 | 316.9 |
| calculator | cold | 15 | 15 | 578.2 | 578.2 | 532.4 |
| camera | warm | 15 | 13 | 284.5 | 305.8 | 259.5 |
| camera | cold | 30 | 7 | 542.8 | 828.4 | 483.9 |
| clocks | warm | 16 | 14 | 263.9 | 267.2 | 240.3 |
| clocks | cold | 16 | 13 | 497.1 | 497.1 | 462.2 |
| console | warm | 17 | 14 | 273.0 | 279.5 | 247.7 |
| console | cold | 30 | 6 | 535.2 | 832.9 | 507.3 |
| files | warm | 30 | 2 | 483.8 | 575.5 | 483.8 |
| files | cold | 30 | 1 | 688.3 | 896.6 | 688.3 |
| sound recorder | warm | 30 | 0 | - | 412.9 | 284.8 |
| sound recorder | cold | 30 | 0 | - | 733.0 | 570.1 |
| system monitor | warm | 30 | 0 | - | 386.7 | 335.5 |
| system monitor | cold | 30 | 3 | 557.7 | 763.9 | 528.6 |
| system settings | warm | 25 | 2 | 291.3 | 370.2 | 278.4 |
| system settings | cold | 30 | 2 | 470.2 | 737.2 | 470.2 |
| text editor | warm | 30 | 0 | - | 467.7 | 376.9 |
| text editor | cold | 30 | 14 | 583.6 | 724.2 | 488.1 |

The quiet runs' wall clock, spawn to first frame, warm: archive manager
538 ms, calculator 447, camera 567, clocks 552, console 486; cold 754
(calculator) to 894 (archive manager).

### 3.2 What the host's load does to processor time

The camera's cold runs with three or more stolen ticks spent 820 to 909
ms; its quiet ones 483 to 588. The guest's kernel counts stolen time to
the process that was on the processor when the host took it, so a
process's own processor time in a guest is no measure free of the
host's load. Steal is what the guard reads: the host's pressure read
before a run predicted it badly -- a guard of 5 % pressure refused 25 of
31 runs whose processor time was the quiet runs'.

Steal does not explain all of it: the calculator's warm runs without a
stolen tick split into two groups, 317 to 358 ms and 466 to 515 ms, at
host pressures below 1 %. The median of fifteen holds while fewer than
half fall in the slower group; that the gate's margin is one and a half
times the median rests on this run.

A second run, on atomos-build8 the same morning and stopped after the
first app, gave the archive manager 214.4 ms warm (29 quiet runs) and
387.1 ms cold: the same image's medians differed 1.27 to 1.38 times
between two VMs of the pool.

### 3.3 The breaker

The first app warm, fifteen quiet runs each, with an environment laid on
its unit by a drop-in:

| Environment | Median | 95 % interval |
| --- | ---: | --- |
| none (3.1) | 272.2 ms | |
| `GDK_SCALE=2` (6 quiet runs) | 277.8 ms | 250.7 to 425.2 ms |
| `MESA_SHADER_CACHE_DISABLE=true` | 786.5 ms | 735.6 to 964.3 ms |

GTK reads `GDK_SCALE` on X11 alone; on Wayland it takes the scale from
the compositor, so twice the scale changed nothing. Switching Mesa's
shader cache off compiles every shader of the first frame again on the
processor: 2.9 times the quiet median. It is what the measurement says
beside the first app's figure, the regression a figure must show.

### 3.4 Under load (SP-7)

Two workers a processor (four), each a shell's busy loop, started by
`systemd-run` in the system's services (`system.slice`), in the
person's background (`background.slice`) and in an app's unit of the
person's (`app.slice`); the first three apps warm, five runs each, the
wall clock from spawn to first frame against the quiet warm median of
the same run (the earlier guard's).

| App | System services | Person's background | Another app |
| --- | ---: | ---: | ---: |
| archive manager | 1.21 | 1.03 | 1.52 |
| calculator | 1.74 | 1.58 | 2.02 |
| camera | 1.49 | 1.38 | 1.61 |
| SP-7's bound | 1.25 | 1.25 | 1.60 |

Seven of nine shares are above SP-7's bounds. Five runs each on a host
under load, the calculator's quiet median among the bimodal runs of
3.2: this says the slices give the app no clear precedence over a
background load today, not by how much. It is the question for the
measurement on the test laptop.

### 3.5 Launch: the request to the `execve`

Run 3 read each launch from the kernel's trace: as root, before each
start, tracefs's trace emptied and the `sched_process_exec` event
enabled; after the app stopped, the trace read. The launch runs from the
`execve` of `/usr/bin/busctl` -- the launcher, which asks the session bus
for the activation -- last before the app's process first appears, to
that process's last `execve`, the app's own after systemd's executor's
(`atomos_frametrace::suites::launched`). Of the 443 starts alone, 309
quiet:

| Starts | Least | Median | 95th percentile | Most | Above 20 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| quiet, 309 | 8.4 ms | 34.0 ms | 54.5 ms | 66.7 ms | 272 |
| all, 443 | 8.4 ms | 37.9 ms | 70.3 ms | 90.3 ms | 403 |

**SE-3 bounds this at 20 ms at the 95th percentile; the launch is above
it, at the median already.** It holds `busctl`'s own start, the session
bus's activation, the person's service manager's job and systemd's
executor laying the unit's directives before the app's `execve` -- what
of it is which is not measured here, and the QEMU machine's processors
are slower than the laptop's. Runs 1 and 2 measured only to the spawn
(`ExecMainStartTimestamp`, from the moment before `busctl`, both on the
real-time clock): 597 runs, median 15.2 ms, 95th percentile 30.9 ms --
above SE-3's 20 ms too, without the executor's part. A first try of run
3's reading took the first `busctl` of the trace and once said 1.2 s; it
takes the last one before the app since.

### 3.6 The start gate's run, and the figures

`started::every_app_of_the_kit_starts_within_its_budget_of_processor_time`,
the start gate as it was first built, ran once, run 2 on atomos-build19
(the lane's `budget-1.log`, 37 minutes), against budgets one and a half
times run 1's medians: the median of fifteen quiet runs, ms.

| App | Warm | Cold |
| --- | ---: | ---: |
| archive manager | 228.5 | 409.7 |
| calculator | 281.6 | 508.0 |
| camera | no verdict (4 quiet of 30) | no verdict (11 of 30) |
| clocks | 234.6 | 426.7 |
| console | 228.2 | 457.9 |
| files | no verdict (14 of 30) | 561.2 |
| sound recorder | no verdict (2 of 30) | 427.6 |
| system monitor | 246.7 | 442.8 |
| system settings | 233.2 | 434.0 |
| text editor | 250.6 | 473.4 |

Every verdict was within; the four left without one made the gate red,
with no regression behind it: on a VM shared with other lanes' gates
the host steals from too many runs. A gate of these starts would need a
quiet machine of its own and a verdict "undecided", neither green nor
red. Until both exist, the starts are a measurement (the coordinator,
2026-12-25), the budgets became the last figures, and the gate is gone.

Run 3, on atomos-build18 again at 16:26, the median of the quiet runs
against each row's figure as it then stood, ms:

| App | Warm | Cold |
| --- | ---: | ---: |
| archive manager | 213.9 | 421.9 |
| calculator | 283.6 | 469.5 (12 quiet of 30) |
| camera | 239.2 | 449.0 |
| clocks | 291.3 (9 of 30) | 438.7 (8 of 30) |
| console | 240.5 | 510.5 |
| files | 318.3 | 498.0 |
| sound recorder | 213.5 | 465.4 |
| system monitor | 262.6 | 446.3 |
| system settings | 224.3 | 441.9 |
| text editor | 249.5 | 513.2 |

The same VM gave 0.79 to 1.10 times its morning's medians; the host it
runs on is the machine, not the VM's name. Each figure
(`start-figures.tsv`) is the largest median among the three runs that
had six quiet runs of its row or more -- the slowest machine's, so that
no VM measured gives a lower figure than a row says -- with the run, its
quiet runs and the others' medians in its row. The rows run 1 left
without six quiet runs (files, sound recorder, system monitor, system
settings, the text editor warm) have run 3's or run 2's, whichever is
larger. The breaker, Mesa's shader cache off, took the first app to
609.6 ms in run 3, 2.9 times that run's median and 2.2 times its figure.

### 3.7 The crash cycle (ST-5)

`started::a_hundred_crashes_of_an_app_leave_the_compositor_holding_what_it_held`
on atomos-build18 (the lane's `crash-1.log`): the archive manager
started, presented and killed by `SIGKILL` 100 times in 791 s. The
compositor's descriptors stayed at 40; its PSS was 142,341 KiB after
the first crash and rose, by up to 26 MiB a crash, to between 292,759
and 297,789 KiB from about the 18th, where it stayed, swinging with a period of three crashes.

Its memory map, read after each crash (`/proc/<pid>/smaps`, the lane's
`crash-diag-*.log`), put the growth in one anonymous mapping of 201,552
KiB of which the compositor touched about 54 MiB: read four times twenty
seconds apart with no crash between, it grew from 159,702 to 232,088
KiB of PSS, its `AnonHugePages` from 46 to 142 MiB, the kernel's
`pages_collapsed` by 16 each time. The guest runs transparent huge pages
`always`, `khugepaged`'s `max_ptes_none` 511: each 2 MiB range with one
page touched is made resident whole. The compositor's own state was
clean (counters read in a diagnostic build: its live textures back to 9,
its surfaces' contents and imports to 0 after each crash). What owns
the mapping was not traced; by its size it fits softpipe's tile caches
of its samplers, not checked against Mesa's sources.

With transparent huge pages off for the compositor alone, its `[heap]`
still swung by a window's pixels -- 1082 x 602 x 4 bytes, 2.5 MiB --
reaching 7.7 MiB more by the 12th crash: glibc raises its `mmap`
threshold to the size of each block it frees that it had mapped, and so
serves the next window's pixels from its heap and keeps them there. With
the threshold held at glibc's first, 128 KiB, the heap stayed within
48 KiB over 12 crashes.

With both, 100 crashes left the compositor at 140,132 KiB against
139,643 after the first: 489 KiB, within ST-5's 1 MiB. Its heap still
grew by about 3 KiB a crash (16,396 to 16,728 KiB), not traced: over a
soak it would reach the slack after some 300 crashes.

## 4. What it does not answer

- **SP-5 itself.** 220 ms warm and 320 ms cold are the hardware's goal;
  llvmpipe draws every first frame on the processor here. The test
  laptop's measurement (roadmap M0.142) and virgl's (D-20261224-1346)
  answer it.
- **A reserved machine.** Every wall-clock figure here was taken beside
  other lanes' gates, and on such a machine a start gate leaves some rows
  without a verdict: a gate of these starts needs a VM of its own and the
  undecided verdict, which is why the starts are a measurement.
- **SE-3's sandboxed first frame.** The apps run under the unprivileged
  baseline alone; the sandbox helper (roadmap M22.3) is not built, so
  there is nothing to compare against unconfined.
- **GNOME's apps** (R16.1): the comparison is block 00-gnomebaseline's.
- **The cost of the compositor's held settings**: with its `mmap`
  threshold held, every block of 128 KiB or more the compositor allocates
  is mapped and unmapped anew, and without transparent huge pages its
  memory is mapped in 4 KiB pages; what either costs a frame was not
  measured. Roadmap M22.429 measures both on the test laptop, with and
  without each. Huge pages are off for the compositor alone: block
  idlememory changes the same kernel setting for the whole image
  (measurement 0389), and M22.429 measures the compositor's own against
  it. The apps probably meet the same transparent huge pages, drawing in
  software too; not measured.
- **What of a launch is which**: the session bus's activation, the
  service manager's job and systemd's executor, not told apart.

## 5. How to repeat it

On a build VM, from a checkout of the block, [as a QEMU test is
run](README.md#running-a-records-commands):

```sh
cargo test --locked -p atomos-cli --features qemu --test qemu -- --ignored --exact started::the_desktop_s_apps_starts_measured_warm_cold_and_under_load --nocapture
```

Run 1 took 55 minutes, the machine's build and boot among it; run 3,
reading the kernel's trace around each start, 67 minutes of the test
after the machine's build and boot. Each run's line gives its
processor time, its wall clock, its launch, the host's pressure and its
steal; each app's summary its quiet runs' spread.
