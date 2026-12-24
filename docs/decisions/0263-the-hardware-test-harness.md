# 0263 -- The hardware test harness: a program copied to the machine, a controller in the CI folder

**Date:** 2026-12-22 · **Status:** accepted (the builder's, under the
owner's "the laptop is entirely yours; test, test, test", voice 2026-12-22,
and Q-586: the test laptop runs the hardware tests by itself) ·
**Paragraphs:** §3, §5, §5d rule 3, §7, §10, §15.15 · **Roadmap:**
[M22.33](../planning/roadmap.md), M22.102 ·
**Measurement:** [0184](../measurements/0184-the-test-laptop-s-hardware-claims.md)

## Context

Since Q-586 (2026-12-18) the test laptop signs releases and runs the
hardware tests by itself: suspend, battery, power, a GPU reset, the dock,
60 Hz fluidity; R-112 (2026-12-20) settled that latency is measured in
software, from an input's evdev timestamp to the presentation of the frame
that shows it. The desktop's rulebook names what only a real machine can
show: a suspend test that trusts the wall clock's view of sleep (R22.55,
SP-16), battery against GNOME 48 (SP-20), the compositor's suites on a real
GPU (R22.57), the pointer's input to latch (FL-8, R22.28). Until now there
was no way to ask a real machine any of it. The laptop proved why it is
needed the morning this was decided: the whole desktop rendered on the CPU
with softpipe for want of a render node in the compositor's sandbox, and
nothing but a person's eye noticed.

Three constraints shape the answer:

- **The laptop runs a shipped image**, not a test image: no test daemon,
  no libinput or evtest tools, no Python, and its root file system is a
  verity-held image under an overlay.
- **The CI's driver links nothing of the product** (decision 0059): the
  commit-msg hook builds it from a tree whose product may not build, so
  `atomos-ci` cannot link `atomos-syscall`, and uinput's requests are
  ioctls, which only `atomos-syscall` may make (§3).
- **Every tool of the project lives in the CI folder** (the owner's rule,
  decision 0225), and only `atomos-ci::process` starts programs (§15.15).

## Decision

**Two halves.**

- **The program, `atomos-hardware-harness`**, a crate of its own: the
  claims, each `run(machine, settings) -> Record`; the injector; the
  record's format; the journal entry. It links `atomos-syscall` (uinput),
  `atomos-frametrace` (the recorder and the latency judgement) and what
  every program links -- the C library's own parts alone at run time (libc,
  libm and GCC's unwinder), which its tests
  hold, so the one file runs on any Debian 13 machine.
- **The controller, `cargo xtask hardware`**, `atomos-ci`'s task, as
  `frametrace` is: it copies the program -- built on a build machine and
  named with `--program`, as nothing is built where the controller runs --
  over SSH, starts it as root, reads its record, keeps the trend, and runs
  what needs a second machine: the reboot and the rollback. It holds a
  command line to the program's own bounds (the most cycles, seconds and
  samples, `suspend`'s least sleep) before it asks a machine anything. It starts `ssh` alone, through
  `atomos-ci::process`, listed in `ci/tools.tsv`; the program is copied
  over it, its bytes on `install`'s standard input.

**How it reaches the machine, and how it is kept out of every image.**
The controller copies the program into `/run/atomos-hardware-harness/`
(mode 0700, root's), a memory file system a reboot empties, and starts it
as a transient unit of root's, detached: its record goes to a file beside
it, and the controller asks over new SSH connections whether the unit has
ended, an unreachable machine waited out to the claim's deadline, then
reads the record and removes the unit and its output; the program itself
stays in `/run` until the machine reboots. A claim that sleeps
the machine never rides one SSH session: the first full run carried the
record back over the session the claim was started in, and three 60 s
sleeps with 4 s awake between them let SSH's keepalives lapse, so the
controller gave up on a claim that held (measurement 0184). No module installs it,
no image's file names it, the Debian package's assets do not list it
(`ci/release-flags.sh` finds none), and the direction table lets no crate
depend on it. Its virtual input devices are uinput's: only root opens
`/dev/uinput`, the devices exist while the program runs and end with its
descriptors, and nothing in an image's normal path starts the program.
That is the same line the test daemon holds -- in test images alone
(§5) -- drawn at the machine's memory instead of the image's layer.

**A record** is one JSON line: the claim, the requirements it traces to,
a verdict, every number measured as an integer in a named unit, and the
evidence as sentences. The verdicts:

| Verdict | Meaning | Program's status |
| --- | --- | --- |
| `held` | the machine did what the claim says | 0 |
| `failed` | it did not: a defect of the machine or of atomos | 1 |
| `invalid` | the measurement says nothing of the machine (the trace lost events, or its vblank handlers ran late) | 75, made again |
| `unmet` | what the claim needs is not there (mains power for a battery's drain, no Wi-Fi network configured): neither pass nor failure | 0, said; the controller ends with 2, as the CI's skips |
| `recorded` | measured for the trend, no bound yet (SP-20's bound is GNOME 48's figure, not yet frozen) | 0 |

**Into the diagnostics standard.** Each record is also said to the
machine's own journal as one structured entry in journald's native
protocol: `MESSAGE_ID=7d7c86db3e4546c5a5ce95cbb7efa89f` (every record of
the program), a priority by verdict (6, 4, 3), `ATOMOS_CLAIM`,
`ATOMOS_VERDICT`, `ATOMOS_REQUIREMENTS`, a field per measure and the record
whole. The machine's log then holds what was measured on it beside what
its services said at the time, readable centrally by the journal's own
means; when the diagnostics standard (01-diagnostics) lands, the entry is
held to it.

**The trend.** The controller appends each record, with the time, the
machine, its boot id, its image (the verity root hash on its command line)
and the program's version, to
`$XDG_STATE_HOME/atomos/hardware/<machine>/trend.jsonl` -- the XDG place
for a machine's history, as the CI keeps its own (decision 0144). The
dashboard's hardware panel reads that file: the dashboard's generator is
the coordinator's, outside this repository, and the panel is handed to it
as a patch with this block -- the newest record of each claim, its
verdict, its measures and the trend of its first measure. **A record's
first measure is its headline**: the bounded number its trend is drawn by
-- the slowest resume, the 95th percentile, the hottest zone, the frames
dropped, package power -- never a count of what was done; the program puts
it first (`Claim::headline`), the rest in the order measured.

**The claims** (the table in measurement 0184 holds their first numbers):

| Claim | Asks | Requirements |
| --- | --- | --- |
| `suspend` | s2idle cycles woken by the RTC; resume latency by the wall clock, the alarm's instant fixed to the RTC's second tick; the hardware's sleep share from the kernel's `last_hw_sleep`; no failed cycle; the compositor alive after. Sleeps of at least 10 s: the sleep is entered up to 2 s after the alarm is armed, and an alarm that fires first leaves the machine asleep with nothing to wake it | R22.55, SP-16, M22.33 |
| `lid` | a virtual lid closed makes logind sleep the machine, the RTC wakes it, opened again, the resume within 1.0 s; the lock (R22.48) is named in the evidence, unasked until the lock screen exists (M22.11) | R21.4, M22.33 |
| `power` | package power by RAPL at idle, the battery's drain where it discharges, interrupts a second | SP-20, SP-11, M22.33 |
| `thermal` | all cores loaded; the hottest zone against its lowest real trip, no thermal throttling | M22.33 |
| `gpu` | the render engine's time of the session's compositor's DRM client grows while it draws (the driver's engine by name: i915 `render`, xe `rcs` cycles, amdgpu `gfx`, ...), through a render node or the card node alike -- the laptop's hand fix gives it `card0` alone | R22.57, M22.33 |
| `pointer-latency`, `touchpad-latency` | uinput motions at random phases, each marked in the kernel's trace before it is written; input to latch judged by the fluidity harness (decision 0225) against a refresh and a millisecond at the 95th percentile | FL-8, R22.28, M22.102, R-112 |
| `overview`, `window-switcher` | the shell's two keyboard animations on the machine's own panel, keys typed through a uinput keyboard: Super let go opens the overview (250 ms), the switcher's popup fades out on Alt's release (100 ms); each run marked as the fluidity harness's trigger, judged per run and as a batch with dropped frames gated (decision 0225), while each of the overview's frames still redraws the whole output (D-36); the recorder starts before the keys, and a run that fails half-way is finished -- its held keys let go -- and closed as a whole run is, never escaped (Escape alone reaches the focused window, Alt+Escape cycles the windows). Asked of the coordinator's shellpolish decision of 2026-12-22: it holds before M22 is "Feature done" | R22.53, FL-3, FL-20 to FL-22, D-36, M22.33 |
| `camera` | a capture node bound to its driver | R22.22, M22.33 |
| `sound` | a card with playback and capture | M22.33 |
| `wifi` | `wpa_supplicant` asked over the system bus (`fi.w1.wpa_supplicant1`, the interface's `CurrentAuthMode`), as the project's Wi-Fi claims ask it: associated by SAE alone | the cryptography standard of 2026-12-13, M22.33 |
| `reboot` (controller) | the machine reboots into the same image, its host key unchanged (StrictHostKeyChecking against the key known before), the reason logged in its journal first; files of `/run` named with `--restore` put back after | decisions 0033 and 0065 (the host key sealed to the TPM), M22.33 |
| `rollback-trial`, `rollback`, and `reboot --rollback` (controller) | a version that cannot start, put on trial through the machine's own boot counting, falls back by itself to the version it runs (below) | Q-320, M9.19, decision 0102, M22.33 |

**Sleep through the kernel, and through logind.** The `suspend` claim
writes `mem` to `/sys/power/state` itself, with s2idle chosen: it measures
the kernel's and the hardware's sleep, without logind's inhibitors,
`PrepareForSleep` or systemd-sleep in between, so that a slow resume is
the machine's and not a client's. The person's path -- logind deciding to
sleep, on the lid -- is the `lid` claim's, which closes a virtual lid and
lets logind act; it arms its alarm beyond logind's 30 s hold-off after a
boot or a resume, so that a sleep logind starts late is still woken.

**The input injector is M22.102's**: a uinput pointer, touchpad and lid
switch through `atomos-syscall`'s new uinput requests, marking the trace
(`frametrace input motion`) just before each event at a random phase. A
guest's latency suites use the same program, copied in.

**The rollback, through the machine's own boot counting** (the
coordinator's decision of 2026-12-22: proven on a QEMU image first, then
run on the laptop unattended, each run logged with its reason). Q-320
keeps the version before as a second entry, started automatically when a
new one does not come up. M9.19's stage-3 tests prove it for an update
written into the other slot. The laptop takes no updates: its versions
are installed beside, so the trial is made of what it runs.

- **Arming** (`rollback-trial`). The program writes one Type #1 entry, one
  try counted (`atomos-rollback-trial+1.conf`), onto the ESP the loader
  started from. The entry is the running UKI with the image's own command
  line and `atomos.rollback-trial` added, under the image's sort key and a
  version above every one. systemd-boot starts it first and counts its try
  off. With Secure Boot off the stub hands the kernel that line;
  atomos-init refuses a line that departs from the image's own (decision
  0102), and on a counted boot it starts the machine again a minute later.
  systemd-boot then starts the version the machine ran. No version is
  built, and nothing of the running one changes.
- **The guards.** The program writes the trial only where it can fall
  back and where it touches nothing else. Otherwise nothing restarts, and
  the record is `unmet` -- or `invalid` where what a guard reads is there
  and cannot be read, to be made again:
  - Secure Boot is off, and this boot is not itself counted.
  - The firmware starts this boot's entry again: no `BootNext`, and
    `BootOrder` led by `BootCurrent`.
  - The loader's ESP is the one partition udev knows by its PARTUUID (a
    copy of the disk would share it), a partition of a disk the running
    root is read from -- never another disk's ESP, such as the laptop's
    internal NVMe's.
  - The mount table (read by `atomos-mounts`, §5d rule 28) names where
    that partition is mounted, and what the machine finds there, and at
    the entries' directories under it, is that partition's file system by
    its device numbers: nothing mounted over it sends the entry elsewhere.
  - The fallback is the version that runs now. The loader is told to
    start nothing in particular: no `LoaderEntryDefault` or
    `LoaderEntryOneShot`, no `default` in its `loader.conf`. The first of
    the entries it listed this boot (`LoaderEntries`, in its menu's order)
    is the running UKI, and no UKI or entry came onto the ESP since.
  - No trial is left from an earlier run.

  An XBOOTLDR partition's entries are not looked at: atomos keeps its UKIs
  on the ESP and its images have none. An entry not written whole and put
  on the medium is taken away again. The controller logs the
  reason before it restarts the machine; a fault between arming and the
  restart -- the restart refused, the machine still in the boot it armed
  in, among them -- has the harness judge the trial, which takes it away,
  and the row is `invalid`.
- **Judging** (`rollback`), after the restart: the boot is uncounted, the
  machine runs the UKI the trial named, and the trial was counted off
  once (`+0-1`). The controller adds the same image and host key. The
  trial is taken away whatever is found. A trial the controller could not
  judge -- the machine back with another host key, as the laptop's image
  before 7d6bda84c comes back -- is judged and taken away by `run
  rollback`, the one half `run` asks; arming alone is never asked, as the
  next restart of anyone's would make the trial.
- **The proof.** The QEMU test `a_counted_entry_that_cannot_start_falls_back_to_the_version_before_by_itself`
  (`atomos-cli`, the QEMU tier) starts a test image from the same template
  and proves each step on the product's own systemd-boot and atomos-init.
  Measurement 0184 holds the laptop's run.
- **What it does not prove.** An update with a spoiled root written into
  the other slot, or a trial under Secure Boot: M9.19's stage-3 tests
  prove those in QEMU, and on the laptop they wait for its first update.

**What this does not build, and why:**

- **Battery under a video** needs a video player in the image (M22.28)
  and the battery discharging (the laptop is on mains power; its firmware
  offers no forced discharge).
- **The acoustic loop** (a tone played and recorded) needs the person's
  PipeWire; **the camera's frames** go through the portal and PipeWire
  (06-camerapath, M22.91 to M22.93); **the lock before sleep** is M22.11's.
- **GPU reset triggers, the dock and Thunderbolt, 200 suspend cycles in
  one run**: the program takes `--cycles`; the reset and the dock wait for
  their rows of M22.33.

## Alternatives

- **Claims of the test daemon.** The test daemon answers claims the build
  derived from a configuration, in test images; a hardware claim is a fixed
  measurement of a machine running a shipped image. Putting it there would
  put the daemon on the laptop's image, which a test image is not.
- **The program as a task of `atomos-ci`.** It would link `atomos-syscall`
  into the driver, which decision 0059 forbids; the manual's builder is a
  program of its own for the same reason.
- **A module that installs the harness in the laptop's image.** It would
  ship a root program that injects input in an image a person uses; the
  copy into `/run` keeps it out by construction.
- **Shell over SSH.** A script with `cat`, `echo` into sysfs and `rtcwake`
  measures with the shell's clocks and parsers and cannot make uinput
  devices; every tool of the project is Rust in the CI folder.

## Consequences

- The laptop is asked by `cargo xtask hardware run --machine
  root@192.168.1.171 --program <the harness built on a build VM> <claim>`
  from the coordinator's machine; a build VM cannot reach the home network.
- A claim's bounds are measured on the laptop before they gate, and said
  with the measurement they rest on (0184).
- The dashboard's hardware panel and the diagnostics standard read the
  same records; neither needs a second format.

## Amended 2026-12-24: the thermal claim counts what it says and records what decides it; sleep and lid split every resume

The test laptop's measurement of 2026-12-23
([0336](../measurements/0336-the-test-laptop-s-heat-and-resume.md)) found three
faults of the instruments, not of the machine; this amendment mends them
(block laptopharnessclaims). What `thermal` holds the machine to is
unchanged: whether it should judge the state past PL1's window rather
than a 30 s turbo burst is put to the owner (2026-12-23) and waits for the
owner's word.

- **Throttling is counted once per physical core and per package.** The
  kernel shows a core's `core_throttle_count` under each of its
  processors, and the claim summed them: one P-core's 167 events were said
  as 334. Each count is now taken once for the processors the kernel lists
  as one core (`topology/core_cpus_list`) or one package
  (`package_cpus_list`), the time throttled
  (`*_throttle_total_time_ms`) is measured beside the events
  (`core-throttle-time`, `package-throttle-time`), and each core and
  package that throttled is named.
- **What the load starts from is recorded.** Whether the 30 s load reaches
  the processor's regulation point followed the temperature it started at
  (events in all 7 runs from a package at 30 °C or more, none in the 4 from
  27 to 29 °C), which no record kept. Every zone's temperature at the
  load's start is said, the package's own sensor (`x86_pkg_temp`) measured
  as `package-at-start`, and the fans -- ACPI's `Fan` cooling devices by
  their state, the hardware monitors' `fan<N>_input` by their speed -- at
  the load's start and end.
- **The load's instruction mix is pinned.** The spin loop is an integer
  increment, a load, a test and a branch. atomos builds everything for
  x86-64-v3 (decision 0301); a copy built for v2 only to compare held
  byte for byte the same loop (measurement 0336). It is a function of its
  own, and a test
  decodes it from the test's own memory as built -- the crate's tests
  optimised as a release is -- against x86-64's baseline integer
  instructions: no vector instruction, none a later level adds, no call.
- **`suspend` and `lid` split each resume into its phases** by the
  kernel's own tracepoints, so that a slow resume says what grew the first
  time it happens (the laptop's 1.14 s did not come back in 13 traced
  cycles). A tracefs instance of the harness's own
  (`instances/atomos-hardware-harness`), on the `boot` clock, made for the
  claim and taken away after it, records `power:suspend_resume` and
  `power:device_pm_callback_start` and `_end` -- and `drm:drm_vblank_event`
  where the kernel offers it, a DRM driver loaded; without it the resumes
  are split all the same and say their first frame was not recorded --
  each cycle between two marks of the wall clock. Eight phases follow each
  other from the alarm to the harness running again and sum to the
  resume the wall clock measured: the platform's wake (to the kernel's
  clock running again), the platform's resume before the devices', the
  devices' noirq, early and main resume, their completion, the thaw, and
  the harness's return. Beside them: the slowest three devices'
  callbacks with their phases, any that failed, the platform's wakes in
  the sleep, and the first blank delivered after the thaw. A resume over
  its bound names the phase that grew most against the run's resumes
  within it, or its longest where there are none; the slowest resume's
  phases are measured (`resume-max-<phase>`, `lid`'s `resume-<phase>`).
  The split is evidence and never the verdict: an instance that cannot be
  made, or a trace that lost events, leaves the resume unsplit and says
  why. The trace's lines are read by `atomos-frametrace`'s one reader of
  tracefs's format (`line`), which the frame trace reads by too.
