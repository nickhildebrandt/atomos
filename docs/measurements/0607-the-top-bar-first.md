# 0607 -- The top bar first: the moments after serving, before and after

**Date:** 2027-01-01
**Question:** How long after the compositor serves does a person see the
top bar, and what does ordering the switcher, the close dialog and the
clipboard history after the bar's first frame gain (block barbeside,
finding speed-r1-1; roadmap M22.838)? What bound does the panel's start
need so that a slow disk still shows the bar (speed-r17-3)? And what of
the panel's unit set-up is each sandbox setting's?
**Answer:** **On a quiet host the bar is revealed 1.23 to 1.27 s after
serving, against 1.48 to 1.49 s before: about 0.25 s sooner (medians of
21 to 31 boots a kind).** The gain is all before the panel's connection
(0.73 and 0.65 s before, 0.43 and 0.41 s after). From the connection to
the bar revealed stays about 0.84 s: of it, the panel's own connection to
its first frame committed is about 0.40 s, and the 0.42 to 0.46 s from that
frame to "revealed" is the compositor's, from its reveal decided to said.
These boots did not time its parts; in the review's lab (another host,
one boot and six session restarts, the span there 0.32 to 0.88 s) 96 to
100 % of it was the render of the revealing frame, the whole screen in
software, by the compositor's own frame timing, and the wait for that
frame 0.4 to 15 ms. `READY=1` comes with the
panel's first commit that carries its buffer: 0.5 to 2.9 ms after the
compositor maps it at six of seven starts, and 16 ms before the map at
one, where the compositor read the commit late. The expected 0.55 s (lab B of
speed-r1) is not reached: the overview still starts beside the bar, as the
owner's "overview opens whole" keeps it. On a boot disk held to 4 MiB/s
and 60 operations a second the panel's first frame came 21.1 and 22.1 s
after serving, so its start bound is a minute. The panel's unit set-up
is about 40 ms at a warm restart of the unit alone and 80 ms at a
session's start, both on one host at 0.6 to 0.7 of load a core; on a host
at 1.7 to 2.3 it was 134 to 141 ms at a session's start, against 42 to
46 ms with no sandbox, and no setting taken away alone saved more than
about 40 ms, within the spread of the runs.

## Input

The desktop test's image and guest, as
`desktop_session::the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving`
builds and starts it (`crates/atomos-cli/tests/qemu/desktop_session.rs`):
36 machines, each started the first time from a copy of the built disk and
once again, 72 boots a run. The moments are read of each boot's console by
the kernel's stamps, from the compositor's "serving" line on
(`crates/atomos-cli/tests/acceptance/desktop_bar_first.rs`):

- the panel's unit starting and started (`Starting`, `Started` of
  `atomos-shell-panel.service`; before, `Type=exec`: its exec; after,
  `Type=notify`: its `READY=1` once its first frame is committed);
- its connection ("the desktop shell's panel is served");
- the bar revealed ("a client's surface is drawn: the screen is
  revealed");
- the passage's end ("the content was revealed over ...");
- the first part after the bar starting (the switcher's, the close
  dialog's or the clipboard history's `Starting`);
- the overview held ready (`compositor-overview-ready`; said at debug
  priority with the debug detail alone before, so none on tree A; raised
  to info on tree B, and on the line since decision 0352 a debug line of
  the diagnostic record again, read where the machine raises the
  desktop's detail).

The trees, each named by `git write-tree`:

- **A**, the base 0c22042ea206 with the harness alone: `fc54016dc7e4`;
- **B**, the block: the panel `Type=notify` with `TimeoutStartSec=1min`,
  the point `atomos-desktop-bar.target` the three parts start after, the
  panel's providers and quick settings reached after its first frame,
  the overview's held-ready entry at info: `4e4945d26e7d`.

Later changes of the block touch tests and documents alone.

## Hardware

QEMU/KVM guests of 2 processors and 3 GiB, VGA, software drawing (softpipe,
GTK's cairo renderer), on Azure build VMs of 64 cores running Debian 13,
shared with other lanes: tree A on atomos-build3, tree B on atomos-build5.
The harness calls a boot quiet when the host's processors were wanted less
than 5 % of the 10 s before it. Slow disk and lab runs: atomos-build16 and
atomos-build18.

## Command lines

```
vm-qemu.sh ~/tcc/atomos-barbeside -- -p atomos-cli --features qemu --test qemu -- \
  --ignored --exact desktop_session::the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving --nocapture
vm-qemu.sh ~/tcc/atomos-barbeside -- -p atomos-cli --features qemu --test qemu -- \
  --exact desktop_session::a_desktop_started_again_from_a_slow_disk_shows_its_bar_and_fails_no_part --nocapture
```

Runs `atomos-barbeside-qemu-20270101T120028-2197631` (A) and
`atomos-barbeside-qemu-20270101T125450-34717` (B); slow disk
`...T122338-3098674` and `...T125530-66158`. The lab of items 3 and 4
(never committed: marks printed by the shell, a tracefs kprobe on
`do_sys_openat2` of the panel's process, `sched_process_exec`, and drop-ins
in `/run` over the panel's unit taking settings away, one group at a time,
eight restarts each) ran as `...T121942-2966040` on atomos-build16. The lab
of findings 1 and
4 of the block's review (never committed: the compositor's marks at the
panel's surface mapped, the reveal decided and said, with the commit's
buffer size, beside its frame records and each frame's render timed;
the same drop-ins over the panel's and the overview's units,
six session restarts each, `sched_process_exec` traced) ran on tree B's
form as `...T151106-1452493` on atomos-build18.

## Results

Seconds after the compositor served; median, with the harness's 95 %
interval of the median, the 90th percentile and the extremes.

**Started the first time, quiet host** (A: 31 boots, B: 21):

| Moment | A median | A 95 % | A p90 | B median | B 95 % | B p90 |
| --- | --- | --- | --- | --- | --- | --- |
| panel's unit starting | 0.052 | 0.045-0.064 | 0.072 | 0.038 | 0.033-0.057 | 0.062 |
| panel's connection | 0.725 | 0.643-0.894 | 0.964 | 0.425 | 0.383-0.507 | 0.671 |
| panel's unit started | 0.361 | 0.309-0.447 | 0.553 | 0.808 | 0.756-0.877 | 0.968 |
| bar revealed | 1.483 | 1.370-1.719 | 1.963 | 1.228 | 1.171-1.399 | 1.618 |
| passage's end | 2.417 | 2.251-2.728 | 3.071 | 2.166 | 2.074-2.560 | 2.620 |
| first part after the bar starting | 0.029 | 0.024-0.038 | 0.042 | 0.829 | 0.784-0.901 | 0.984 |
| overview held ready | -- | -- | -- | 2.253 | 2.142-2.576 | 2.661 |
| unit starting to connection | 0.673 | 0.596-0.828 | 0.918 | 0.388 | 0.317-0.471 | 0.629 |
| connection to bar revealed | 0.836 | 0.679-0.983 | 1.050 | 0.835 | 0.722-0.983 | 1.098 |

**Started again, quiet host** (A: 30 boots, B: 26):

| Moment | A median | A 95 % | A p90 | B median | B 95 % | B p90 |
| --- | --- | --- | --- | --- | --- | --- |
| panel's unit starting | 0.053 | 0.041-0.056 | 0.075 | 0.033 | 0.027-0.041 | 0.045 |
| panel's connection | 0.645 | 0.560-0.862 | 1.073 | 0.408 | 0.367-0.489 | 0.578 |
| panel's unit started | 0.355 | 0.301-0.392 | 0.551 | 0.811 | 0.792-0.912 | 0.978 |
| bar revealed | 1.488 | 1.352-1.844 | 2.433 | 1.270 | 1.187-1.468 | 1.568 |
| passage's end | 2.395 | 2.219-2.584 | 3.494 | 2.234 | 2.121-2.483 | 2.535 |
| first part after the bar starting | 0.032 | 0.025-0.044 | 0.048 | 0.843 | 0.802-0.941 | 0.993 |
| overview held ready | -- | -- | -- | 2.266 | 2.145-2.538 | 2.749 |
| unit starting to connection | 0.593 | 0.495-0.771 | 0.993 | 0.383 | 0.336-0.462 | 0.541 |
| connection to bar revealed | 0.879 | 0.744-1.016 | 1.314 | 0.843 | 0.782-0.979 | 1.165 |

All boots, any host (36 each): the bar revealed at 1.511 and 1.543 s on
A, 1.310 and 1.349 s on B (first time, again); its extremes 1.217 to
2.918 s on A, 1.087 to 2.426 s on B. The compositor served 6.221 and
7.412 s after the kernel's start on A, 6.080 and 7.378 s on B. No boot of
either run was revealed at the handover frame's deadline (0 of 72 each).

**The order at a boot** (tree B's desktop test, its journal): the panel's
unit started at +1.012 s, the first part after the bar at +1.023 s. On
tree A every part started within 0.05 s of the panel.

**The breakers** (tree B's desktop test, the session started again for
each): a panel that fails at once released the parts 0.129 s after
serving; one that never draws, its bound shortened to 10 s, held each of
them 10.17 to 10.18 s; a switcher killed while the panel was starting
again came back 0.18 s after systemd's kill (its console). A second run
of the test, on the block's later tree: released at once after 0.48 s,
held 10.11 to 10.14 s, back after 0.19 s.

**A slow disk** (the boot disk held to 4,194,304 bytes and 60 operations
a second by QMP's `block_set_io_throttle` before `systemctl reboot`): the
panel's connection at +10.32 and +10.37 s, its first frame committed at
+21.1 s (parts starting beside it, the point's old form) and +22.1 s (the
block's form), the screen revealed at the handover frame's deadline
(+3.03 s); every part active, `Result=success`, `NRestarts=0`.

**The panel's connection to its first frame** (the lab, boot marks and
ten warm restarts with every open traced):

- At the boot, from the connection to GTK's style applied took 0.50 s
  with three other GTK programs starting beside it; a warm restart alone
  takes 0.12 to 0.24 s from the exec to its first paint.
- Before the first paint it reads its libraries, the settings, the
  keymap (xkb), the icon theme, the Settings' entry with the MIME cache
  (about 15 ms warm), and the fonts; and, on tree A, every app's entry
  for the search providers and the buses' answers for the quick settings
  (about 50 ms at the boot, all of it before the first paint ended), which
  tree B does after the frame.

**The panel's first frame, `READY=1` and the reveal** (the review's lab,
the boot and six session restarts, the compositor's marks beside
systemd's `Started` of the panel):

- The compositor maps the panel's surface at its first commit that
  carries a buffer (215x33 or 285x33). systemd's `Started` of the panel,
  its `READY=1`, came 2.9 ms after that map at the boot and 0.5 to 0.7 ms
  after it at five of six session restarts; at the sixth 16 ms before it,
  the compositor reading the commit late while it drew a frame. `READY=1`
  is not told before the drawn commit.
- The reveal is decided at the same dispatch as the map; "revealed" is
  said once that frame is drawn. The map to "revealed" took 0.883 s at the
  boot and 0.320 to 0.428 s at the restarts. Within it, the frame that
  reveals was drawn -- the compositor's own timing of its render, begun
  to done (`session/mod.rs`, said as "a frame of Virtual-1 drawn in ...
  us" with the frame records on) -- in 882 ms at the boot and 318 to
  425 ms at the restarts: the whole 1280x800 screen in software
  (softpipe), 1,024,000 pixels damaged. Before the render began, from the
  map, passed 0.4 ms at the boot and 0.5 to 15 ms at the restarts (the
  render's start taken as the line's stamp less its time): the wait for
  the compositor's frame is at most 4 % of the span.
- The map came 1.73 s after serving at the boot and 0.68 to 0.80 s at the
  restarts.

**The panel's unit set-up, warm and alone** (warm restarts of the panel's
unit alone, eight a form, the time from the unit's start to its program's
exec; median, least to most):

| Form | Median (ms) | Least-most (ms) |
| --- | --- | --- |
| as built | 42.0 | 29.7-49.4 |
| as built, again at the end | 36.9 | 32.2-57.1 |
| no seccomp filter | 25.0 | 21.6-41.4 |
| no seccomp, no IP/device BPF | 42.0 | 25.6-71.9 |
| no seccomp, no BPF, no private network | 32.1 | 27.9-42.1 |
| none of the sandbox | 12.5 | 6.5-20.5 |
| all but the private network | 28.8 | 26.5-34.0 |
| all but the mount namespace's settings | 25.2 | 19.7-34.9 |
| all but the IP/device BPF | 36.9 | 34.3-46.8 |

At a session's start (the same lab, on atomos-build16 at 0.63 to 0.73 of
load a core, eight session restarts, tree B's form as built, every exec
traced) the panel's set-up took 80 ms (median, 52 to 166), the overview's
92 ms (65 to 172) and the parts after the bar 118 to 124 ms.

**The set-up at a session's start** (the review's lab, on atomos-build18
at 1.71 to 2.25 of load a core: six session restarts a form, each taking
the setting away from the panel's and the overview's units at once, which
start together; the same time from the unit's start to its exec, only the
shell's execs traced; median, least to most, in ms):

| Form | Panel median | Panel least-most | Overview median | Overview least-most |
| --- | --- | --- | --- | --- |
| as built | 134.1 | 97.0-165.2 | 134.5 | 72.5-191.7 |
| no seccomp filter | 99.8 | 78.1-183.2 | 126.0 | 114.3-158.1 |
| no mount namespace's settings | 102.4 | 70.8-171.8 | 106.4 | 93.6-129.7 |
| no private network | 121.7 | 57.4-161.6 | 129.6 | 71.9-235.1 |
| no IP/device BPF | 125.6 | 90.7-261.1 | 126.8 | 79.2-174.1 |
| none of the sandbox | 46.2 | 20.0-181.3 | 41.5 | 29.9-121.0 |
| as built, again at the end | 140.9 | 84.1-209.3 | 140.4 | 84.2-229.1 |

The two labs give the same quantity, the as-built set-up at a session's
start, as 80 and 92 ms (panel, overview) and as 134 to 141 ms. They differ
in the host and its load (atomos-build16 at 0.6 to 0.7 of load a core
against atomos-build18 at 1.7 to 2.3; the guests' processors share the
host's), in what was traced (every exec against the shell's alone) and in
the runs (eight against six); their spreads overlap (52 to 172 against 73
to 229). The host's load is the likeliest cause, an inference: neither lab
ran on the other's host. Each figure stands for its host; a comparison is
read within one lab, never across the two.

## Reading

- The ordering works as designed at the boot and at each start: the
  parts after the bar start within 0.02 s of the panel's first frame
  (`READY=1`), and the panel's connection comes about 0.3 s sooner, as
  it shares the two processors with the overview alone.
- The bar is revealed about 0.25 s sooner, not the 0.55 s of lab B. What
  remains: the panel's own 0.40 s from connection to first frame, much of
  it GTK's start beside the overview's (the owner's "overview opens
  whole" keeps the overview beside the bar), and 0.42 to 0.46 s from the
  panel's first frame to the compositor's "revealed". Traced in the
  review's lab: `READY=1` comes with the panel's first commit carrying its
  buffer (at one start of seven 16 ms before the compositor's map, which
  read the commit late), so the time after it is the compositor's, from
  its reveal decided to said, not the panel's. In that lab, 96 to 100 %
  of it (0.32 to 0.88 s) was the render of the revealing frame, the whole
  screen in software, by the compositor's own frame timing, and 0.4 to
  15 ms the wait for that frame; the 72 boots of trees A and B did not
  time it, so their 0.42 to 0.46 s is read as the compositor's and its
  parts are not given. A block that would shorten it draws less of the
  screen or draws it faster; the handover's frame (decision 0269) is the
  compositor's, not this block's. The connection to "revealed" is the
  same on both trees (0.836 and 0.835 s): the compositor's span after the
  panel's frame is in both, and the providers' 50 ms that tree B moves
  after the frame lies within the spread of the boots.
- The overview is held ready 2.25 s after serving, after the bar: its
  first configure waits for the session's first picture (M22.738's ruling
  2), as designed.
- The slow disk's start is dominated by reading the programs (the panel
  connects after 10 s, draws after 21 to 22 s); ordering the parts after
  the bar did not make it sooner there. A minute passes it 2.7 times.
- The set-up's shares, warm and alone, are of the order of 10 to 17 ms
  each for the seccomp filter, the mount namespace and the private
  network, a few milliseconds for the BPF programs, within the spread of
  eight runs. On that one host (atomos-build16, 0.6 to 0.7 of load a
  core), the panel's whole set-up at a session's start is about twice the
  warm one (80 ms against 37 to 42 ms), measured. Within the review's lab
  on a loaded host (atomos-build18, 1.7 to 2.3), the sandbox's part of the
  set-up at a session's start is about 90 ms (134 to 141 ms as built
  against 46 and 42 ms with none), and each setting taken away alone saves
  0 to 40 ms, within the spread of six runs (the two as-built forms differ
  by 6 to 7 ms in their medians and by up to 44 ms in their extremes): no
  one setting holds it. That the sandbox's part grows at a session's start
  from the warm 30 ms is not measured on one host: the 30 ms is
  atomos-build16's warm figure, the 90 ms atomos-build18's loaded one.
  That the 0.29 s of speed-r1 was the contention of four units starting at
  once is inference too: this block's tree starts two at the session's
  start, and four were not measured. No setting is taken away.

## The three reds read again

The red "the session was revealed only at the handover frame's deadline,
no client drawn" (`crates/atomos-cli/tests/acceptance/desktop.rs`) came in
three runs of 2026-12-29 on loaded hosts. On this block's trees no boot of
either measuring run met it (0 of 72 each), which on quieter hosts says
little of those runs' conditions. Each, read again:

- **q2-r3** (`chancereds5-runs/qemu/q2-r3.log`, atomos-build16 at 1.35 to
  3.41 of load a core): the panel connected at 26.33 s, 0.75 s before the
  deadline at 27.08 s, with no frame of its own by then. The block takes
  the three parts' starts off the panel's path: its connection comes about
  0.3 s sooner on a quiet host. Addressed in part: the panel's own 0.40 s
  to its first frame and the compositor's 0.42 s to "revealed" stay, so a
  host as loaded can still meet the deadline.
- **p3startset** (`foldtrainx-runs/p3startset-bcf91744863.log`): the
  panel's unit was started (`Type=exec`, its exec) at 42.87 s, 2.47 s
  after the session's first frame, its connection at 43.11 s, the
  deadline at 43.40 s. The log (lines 2883 to 2886) shows the four shell
  units started within 65 ms of one another (42.86 to 42.93 s) and holds
  no `Starting` line and no serving line: where the 2.47 s went it does
  not say. That the other parts' starts and set-ups delayed the panel is
  inference; a lateness before all four (the host's load, systemd's
  queue) is none the ordering removes. Addressed in part: the panel's
  unit now starts 0.03 to 0.04 s after serving and no part starts beside
  it but the overview, which still does.
- **foldtrainsys-n1** (`foldtrainsys-n1-qemu.log:1484`): no line of the
  panel before the deadline; the four GTK programs of the shell said their
  first line (GTK's accessibility-bus warning) only at 20.1 to 20.3 s.
  Addressed in part, as q2-r3: three of the four no longer start beside
  the panel; a start as slow as that still meets the deadline.
- **The slow disk** (this block's own harness): revealed at the deadline
  in both runs (+3.03 s), the panel's first frame at +21 to +22 s. Not
  addressed: the deadline is decision 0269's, and the start is spent
  reading the programs from the disk.

## What carries over to the own user interface library

Decision 0393 replaces GTK, libadwaita and GLib with a library of atomos's
own; the three decisions after the brief that answer it
(D-20261231-1832 and D-20261231-2118-5, the messages' format and the
study's record of messages and their translations, accepted;
D-20261231-2118-11, an app's element tree to `atomos-mcp` alone and no
accessibility bus) touch none of this block's cuts. Each cut:

- **The point after the bar and the panel's start bound**
  (`atomos-desktop-bar.target`, `Type=notify`, `TimeoutStartSec=1min`):
  units of the image, of no toolkit; they carry over as they are while the
  shell's parts are units (a re-lay by 00-sessioncompose as the person's
  units keeps the same ordering in that manager).
- **`READY=1` at the first committed frame:** carried as a requirement,
  not as code. The panel tells it at its GTK frame clock's first
  `after-paint`; the own library must give the shell the same event -- the
  first frame of a surface committed with its buffer (0393 point 7: it
  draws into the application's own DMA-BUFs) -- and the port of the panel
  tells `READY=1` there.
- **The providers and the quick settings after the first frame** (R12.4):
  carried; the work is the shell's model's on the bus (0393 point 11,
  `atomos-dbus`), and only where it is asked moves, not how.
- **What the library removes by itself:** GTK's start, 0.50 s at the boot
  beside the other GTK parts, is the toolkit's and goes with it; so does
  its look-up of the accessibility bus at every start, which
  D-20261231-2118-11 leaves without a bus to find.
