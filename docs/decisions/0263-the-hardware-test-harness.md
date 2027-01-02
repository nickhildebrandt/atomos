# 0263 -- The hardware test harness: a program copied to the machine, a controller in the CI folder

**Date:** 2026-12-22 · **Status:** amended; accepted (the builder's, under the
owner's "the laptop is entirely yours; test, test, test", voice 2026-12-22,
and Q-586: the test laptop runs the hardware tests by itself) ·
**Paragraphs:** §3, §5, §5d rule 3, §7, §10, §15.15 · **Roadmap:**
[M22.33](../planning/roadmap.md), M22.102 ·
**Measurement:** [0184](../measurements/0184-the-test-laptop-s-hardware-claims.md), [0521](../measurements/0521-the-test-laptop-s-seal-opening-and-its-disk-s-restore-rate.md), [0248](../measurements/0248-the-apps-motions-on-the-test-laptop.md) ·
**Amended by:** [0343](0343-the-statistics-of-every-measurement.md): the
verdict `undecided`, a latency claim's run whose samples did not decide its
budget, its runs on a machine and image combined by `cargo xtask hardware`;
and 0343's amendment of 2026-12-28: the `app-memory` claim's starts judged
by their median's confidence sequence in place of rule 45's sign test;
[0414](0414-one-system-for-testing-measuring-and-debugging.md): the claims
answered by atomos-testd, the program's copy onto a machine of atomos's and
its SSH controller gone with the block labagent;
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (2026-12-27): the claim
`undriven-graphics`;
[0400](0400-the-way-to-sleep-and-back-held-in-memory.md) (proposed: the
`lid` claim measures the system disk's reads around every lid)

> **Amended 2026-12-30** (block eventlogholds, finding norms-r4-8,
> REQ-TPM-34): `boot-authority` judges PCR 7 through the one gate the PCR 7
> prediction applies (`Verified::believed` of atomos-attestation): an
> event of PCR 7 whose type its digest does not bind -- an authority or
> `db` relabelled so, the replay still holding -- fails the claim naming
> the event, and so does the separator's error form, whose digest the
> replay now holds to the value 1 (PFP section 3.3.2.2) in every SHA-2
> bank the log carries, as the firmware's measurement error; a firmware's
> SPDM events (`EV_EFI_SPDM_DEVICE_POLICY`, `EV_EFI_SPDM_DEVICE_AUTHORITY`,
> whose digests PFP 1.06 table 27 makes of their data, a variable of
> `devdb`) are held to their data and believed where they name `devdb`,
> and not judged, so an SPDM-capable machine holds the claim as any other;
> the firmware's debug mode measured in PCR 7 is said as a warning and
> counted (`firmware-debug-mode`), never a verdict by itself
> (D-20261223-0423-2).

> **Amended 2026-12-31** (block workspacesfull, roadmap M22.7, rule
> R20.3's workspace switch and touchpad swipes): the claims
> `workspace-switch` and `workspace-swipe`, the desktop's slide to the
> workspace on the right, by Ctrl+Alt+Right and on after three fingers
> that swiped across a virtual touchpad are lifted, each judged as
> `overview` is, over the desktop's one duration from the slide's first
> frame. Both act in the person's session, after a quiet seat. The
> frames under the swipe's fingers are judged too (the coordinator's
> ruling on the block's second review, decision 2): its steps after the
> first two are timed by the display's blanks as `files-resize`'s are, a
> quarter of a refresh after one, a refresh apart, and each is shown by
> the next refresh, none dropped.

> **Amended 2026-12-31** (block laptopdmabuf, roadmap M22.5): the claim
> `dmabuf`, that an app of the kit draws on the GPU into buffers it
> shares with the compositor as DMA-BUFs, read from the app's own DRM
> clients and the compositor's catalogue entry by its identity, on a
> renderer the `renderer` claim holds. It starts nothing, by choice: an
> app's unit runs it as a `GApplication` service, which shows no window
> until a launcher's `Activate` reaches it on the person's session bus,
> which the harness does not reach, and opening it through the
> overview's search would make it a claim that acts in the session; it
> reads the Calculator as the person opened it. Its breaker is the same
> app opened with Mesa's software rasteriser forced in its environment,
> which must read as no render work on the GPU and leave the claim
> unmet.

> **Amended 2026-12-30** (block energyworkloads, roadmap M22.750): the
> claims `typing` and `scrolling`, the desktop's energy while a person
> types and scrolls, every power counter the machine keeps read in one
> place for every claim that measures a span, and a person's own input
> told apart -- "Amended 2026-12-30: the desktop's energy under a
> person's work" below. They write only a scratch of their own in the
> person's home, which they take away, and the backlight
> a lit rest sets; the text editor keeps the scratch file among its
> recent documents, as it keeps every file opened in it.

> **Amended 2026-12-29** (block laptopzfs): the claims `seal-opening`
> and `restore-rate`, what only the test laptop can show of its TPM's
> opening and its disk's rate before it leaves on 2027-01-02.
> `seal-opening` asks the TPM nothing and writes nothing: it reads this
> start's journal, IMA's list and the firmware's Secure Boot variable.
> `restore-rate` writes one scratch file of its own and removes it, and
> nothing else. The
> device vault sealed and opened on the machine's TPM is no claim: the
> harness reaches machines that carry the TPM Software Stack without its
> loader of TCTIs (`libtss2-tctildr`), which atomos's binding links, and it
> links no library a machine under test may lack.

> **Amended 2026-12-29** (block laptopappstarts, roadmap M0.631): the
> claim `app-starts`, each kit app's start cold and warm timed phase by
> phase, a measurement held to no bound; the harness makes a tracefs
> instance of its own and adds the start suites' probes to the kernel's
> one list of probes for its run alone, removing exactly them on every
> path, a leftover of a failed run first. `app-memory` and `app-starts`
> start an app by one protocol, `crate::starts`, and open it as the person
> opens it (`crate::launcher`), in a session in front and unlocked: Super,
> and the app's item in the overview's dock clicked by the harness's
> placing pointer (`crate::dock`) -- every app the shell shows, the
> D-Bus activatable entries gio's `should_show` keeps of the machine's
> desktop entries (an app its `Exec` starts the shell does not offer), in
> the desktop's one
> order of names (decision 0205) then by ID, as the shell's dock holds
> them (D-20261224-1450-2), each item 64 logical pixels wide in a centred
> row, its icon's centre 54 above the screen's bottom, the screen as the
> compositor said it in the journal; the overview's opening lies before
> the clock, which starts as the button is pressed; the first new window
> must be a process's of the app's own unit, another's or none makes the
> start invalid, said with the app that came -- a place reckoned wrong is
> no silent error. Never through the search: typing a name into it starts
> each app that answers searches, the app itself among them (a guest
> showed it, 2026-12-29), whose process then runs before the clock and
> beside the start. An app's unit left running before its start is
> stopped through it and said. An app started by its unit alone shows no
> window (`--gapplication-service`; the coordinator's finding on the test
> laptop): no app is started so. An app the dock does not show is said
> not measured. The search's way -- Super, the shortest beginning of the
> app's name of letters QWERTY, QWERTZ and AZERTY type alike that begins
> no other entry's name's word, Return -- stays in `crate::launcher` for
> a figure of its own, the person's way by name. `app-starts-uncached` runs the same starts with
> `MESA_SHADER_CACHE_DISABLE=true` set in the person's manager for the
> run and unset at its end, whatever ended it. What `app-starts` sets up
> in tracefs is bound to its run's life, not to its orderly end (the
> coordinator's finding on the test laptop, where a killed run's probes
> kept the frame claims' from being set until a restart): its instance
> and its group of probes are named by its process
> (`instances/atomos-hardware-harness-starts-<pid>`,
> `atomos_harness_starts_<pid>`), and what a run that is gone left --
> its process no longer the harness's -- is taken away before every
> claim and by the unit that ran it once it stopped, whatever stopped it
> (`ExecStopPost=atomos-hardware-harness sweep`); never another's, never a
> live run's.

> **Amended 2026-12-28** (block stormqueues, roadmap M4.222): the claim
> `storm`, the base's start timed while a fork bomb fills the workload,
> the laptop measured before any bound of it gates; the harness starts
> programs for it alone -- systemd's client and its bomb's processes, by
> `pidfd_spawn` (ci/owners.tsv). A bomb's process grows only in
> `workload.slice`, whose bound of tasks holds it: its word run anywhere
> else starts nothing and says why.

> **Amended 2026-12-23** by [decision
> 0256](0256-one-standard-of-logging-and-diagnosis.md) (the diagnostics
> block), as "Into the diagnostics standard" below foresaw: each record's
> entry is the catalogue's message `hardware-claim` (its identifier
> unchanged), encoded by atomos-journal's one encoder with the place in
> the source that said it, its fields as below and the record whole; the
> harness still sends it itself, so that a failed send is said to the
> controller.

> **Amended 2026-12-28** by [decision
> 0414](0414-one-system-for-testing-measuring-and-debugging.md) (the
> owner's D-20261227-1526-4: no single measuring program for the test
> laptop; testing, measuring and debugging one system), its point 2: one
> device agent. The claims of this record -- with their verdicts, which
> become the one result record's, their captures and the privacy check
> that guards them, and the statistics of decision 0343 -- move into
> atomos-testd, which a lab device carries by the lab fitting set of a
> test image: made by `atomos test` from the UKI a build wrote, its root
> the shipped one byte for byte, signed by the lab project's key and
> installed by the update path. The program copied over SSH into a
> machine's `/run`, and `cargo xtask hardware`'s run and remote code, go
> with the block labagent, which deletes the crate and that code; until it
> lands they stand as the one existing form, a stopgap
> (D-20261227-1526-3) whose row on `ci/temporary-code.tsv` the block
> stopgapwords2 lays with the other standing stopgaps, and nothing new is
> built into them. The
> alternative "Claims of the test daemon" was refused below because the
> daemon would then lie on the laptop's image, which a test image was
> not; a lab image is a test image, its fitting declared and its root
> unchanged, so that reason falls away. The reason given against a module
> that installs the harness -- a root program that gives input in an image
> a person uses -- holds for every shipped image, which never carries the
> agent; the test laptop, on which "anything may be done"
> (D-20261225-0413-2), carries it declared in its lab image, reached only
> through the agent's own door and typing only into an unlocked session
> whose search is focused. What stays of this record's form: the copy for one run onto a
> foreign reference system that cannot carry a fitting -- GNOME on the
> test laptop, measured against atomos (D-20261224-0540). The program
> copied there is then atomos-testd, and what reaches the foreign system
> and copies it is `atomos test`'s runner, which takes `compare` in as the
> lab target's comparison of two systems; labagent builds that copy before
> it deletes this one, so the comparison never loses its carrier. The
> rows of the standing stopgap on `ci/temporary-code.tsv` name labagent's
> roadmap row, M3.330. The record below is kept as the history of the
> present form.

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
  `atomos-frametrace` (the recorder and the latency judgement),
  `atomos-node` (the journal's one reader of its format, for `renderer`)
  and at run time the C library's own parts (libc, libm and GCC's
  unwinder), Debian's liblzma and libzstd, which journald's compressed
  fields need and dpkg itself pre-depends on, and, since 2026-12-23,
  OpenSSL's libcrypto and libssl through `atomos-cryptography`, for
  `capture kdf`'s Argon2id: its tests hold that list, so the one file runs
  on any Debian 13 machine, and on the desktop's image, which has no dpkg
  but these libraries, OpenSSL 3's one package of both (`libssl3t64`)
  among them (amended 2026-12-23, below).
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
| `undecided` | a latency claim's samples, at their most, decided neither way (decision 0343): its runs on the machine and image are combined until they do | 75, made again |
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
machine, its boot id, its image (the verity root hash on its command line),
the program's version and what drew the machine's frames, to
`$XDG_STATE_HOME/atomos/hardware/<machine>/trend.jsonl` -- the XDG place
for a machine's history, as the CI keeps its own (decision 0144). The
dashboard's hardware panel reads that file: the dashboard's generator is
the coordinator's, outside this repository, and the panel is handed to it
as a patch with this block -- the newest record of each claim, its
verdict, its measures and the trend of its first measure. **A record's
first measure is its headline**: the bounded number its trend is drawn by
-- the slowest resume, the 95th percentile, the hottest zone, the frames
dropped, package power -- never a count of what was done; the program puts
it first (`Claim::headline`), the rest in the order measured. The
controller reads the file back too: a latency claim's runs on the machine
and image are combined by the product of the e-values each stopped at, so
a claim run again after a red cannot pass by chance (decision 0343,
point 8).

**What drew the frames.** A figure of a claim that judges a GPU's frames is
a GPU's only where a GPU drew them. The session's compositor says once, as
it opens the screen, `draws with <renderer> on <node>`, ending `, on the
GPU` or `, in software` (`atomos_compositor::kms`). After each claim the
controller reads the last such line of that boot from the session unit's
journal (`atomos-desktop.service`) into the row's `renderer`, the
compositor's own words, or `unknown` where no line in them names one. It
never takes another boot's line, and never guesses. The pointer's and the
touchpad's claims (decision 0289), whose budget is a GPU's frame, are then
judged by it:
- drawn in software, they fail, unless they were unmet;
- with the renderer unknown, a figure they held or recorded is invalid, to
  be measured again on a compositor that names it.

A trend therefore never mixes a software rasteriser's figures into a GPU's.

**The claims** (the table in measurement 0184 holds their first numbers):

| Claim | Asks | Requirements |
| --- | --- | --- |
| `suspend` | s2idle cycles woken by the RTC; resume latency by the wall clock, the alarm's instant fixed to the RTC's second tick; the hardware's sleep share from the kernel's `last_hw_sleep`; no failed cycle; the compositor alive after. Sleeps of at least 10 s: the sleep is entered up to 2 s after the alarm is armed, and an alarm that fires first leaves the machine asleep with nothing to wake it | R22.55, SP-16, M22.33 |
| `lid` | a virtual lid closed makes logind sleep the machine, the RTC wakes it, opened again, the resume within 1.0 s; the lock (R22.48) is named in the evidence, unasked until the lock screen exists (M22.11) | R21.4, M22.33 |
| `power` | package power by RAPL at idle, the battery's drain where it discharges, interrupts a second | SP-20, SP-11, M22.33 |
| `thermal` | all cores loaded; the hottest zone against its lowest real trip, no thermal throttling | M22.33 |
| `gpu` | the render engine's time of the session's compositor's DRM client grows while it draws (the driver's engine by name: i915 `render`, xe `rcs` cycles, amdgpu `gfx`, ...), and every DRM node the compositor holds is a card's primary node: it draws on the card logind hands it (decision 0293's amendment of 2026-12-28) | R22.57, M22.33, 0293 |
| `renderer` | the lines each running compositor wrote to the journal in this boot, read by its process and the boot's id with the shipper's reader of the format (decision 0095): held where each says a GPU's driver on the card logind hands it (`draws with ... on /dev/dri/card..., on the GPU`, since this decision's amendment of 2026-12-28) and Mesa says nothing of a shader cache; any line of Mesa's about one fails it, as does a renderer named on another node than a card's; a compositor drawn by the processor leaves it unmet, answered on a machine with a GPU, never held | M22.285, R22.57, measurement 0237 |
| `cursor-plane` | the virtual pointer moved so that it shows, then each cursor plane i915 says shown in `i915_display_info` (debugfs, read-only) held to 64x64 pixels, the smallest size its planes recommend, which holds the ordinary pointer up to scale 8/3 -- a plane of 256x256 cost the lit, idle laptop 267 to 277 mW (measurement 0391); a pointer of the accessibility sizes takes a larger plane on purpose; no plane shown is unmet | M22.419 |
| `pointer-latency`, `touchpad-latency` | uinput motions at random phases, each marked in the kernel's trace before it is written; input to latch judged by the fluidity harness (decision 0225) against a refresh and a millisecond at the 95th percentile | FL-8, R22.28, M22.102, R-112 |
| `gestures` | the virtual touchpad of up to four fingers (four multitouch slots, the `BTN_TOOL_*` key of each count of fingers) played through libinput: two fingers moved together (scrolling), a pinch of two drawn apart, a hold of two kept still past libinput's hold timeout, a swipe of three and of four fingers, a frame every 10 ms and 700 ms between gestures; recorded, its client's side judged by the test that asks it -- the QEMU tests that put the program on a machine's `/run` over SSH: the desktop machine's, where a GTK program under the pointer hears the scroll, the pinch and the hold and no swipe of the desktop's, a kiosk's GTK window, which hears every swipe too, and a kiosk's page, which Chromium zooms by the pinch (added 2026-12-25, touchgestures) | M22.425, M22.33 |
| `pointer-motions` | the virtual pointer, a uinput mouse of relative motions, moved through libinput: `--samples` steps (10 by default) of 4 pixels one way and back, a refresh at 60 Hz apart, the device taken away after; recorded, its client's side judged by the test that asks it -- the QEMU test of a kiosk's page that locks the pointer, which hears the steps as `movementX` through the lock; the act alone, reading nothing of the display, so that the test leans on no other claim's order (added 2026-12-29, pointerlock) | M22.373 |
| `drawing` | a virtual touch screen (direct, two multitouch slots) and a virtual pen (direct, `BTN_TOOL_PEN`, its tip's `BTN_TOUCH`, `BTN_STYLUS` and pressure, its axes of a resolution libinput takes a tablet by), both spanning a 1280 by 800 space, played through libinput: a finger's stroke to the right, then the pen brought near, its tip down and drawn to the right pressing harder each step, lifted and taken away, a frame every 10 ms and 700 ms after each stroke; recorded, its client's side judged by the QEMU test of a kiosk's GTK window, which hears the touch through `wl_touch` and the pen through tablet-v2 (added 2026-12-29, inputdevices) | M22.155, M22.33 |
| `overview`, `window-switcher` | the shell's two keyboard animations on the machine's own panel, keys typed through a uinput keyboard: Super let go opens the overview (250 ms), the switcher's popup fades out on Alt's release (100 ms); each run marked as the fluidity harness's trigger, judged per run and as a batch with dropped frames gated (decision 0225), while each of the overview's frames still redraws the whole output (D-36); the recorder starts before the keys, and a run that fails half-way is finished -- its held keys let go -- and closed as a whole run is, never escaped (Escape alone reaches the focused window, Alt+Escape cycles the windows). Asked of the coordinator's shellpolish decision of 2026-12-22: it holds before M22 is "Feature done" | R22.53, FL-3, FL-20 to FL-22, D-36, M22.33 |
| `workspace-switch`, `workspace-swipe` | the desktop's slide to the workspace on the right on the machine's own panel: Ctrl and Alt held and Right pressed through the uinput keyboard; or a uinput touchpad of up to four fingers taken beside it, three fingers put down a centimetre apart, moved left together ten steps of a third of a millimetre -- the first two ten milliseconds apart, the rest a refresh apart, each a quarter of a refresh after a blank of the display's, a fling, a third of the way --, held still 50 ms and lifted, the desktop going on over the desktop's one duration. Each run's trigger marked before the key or the lift, judged as `overview` is from the slide's first frame; the swipe's frames under the fingers judged too, from its first timed step, its own trigger, each step shown by the next refresh and none dropped, a step off its phase making the run invalid, and a refresh longer than 20 ms, at which a step a refresh would not fling the desktop on, timing no step and making the run invalid; Ctrl+Alt+Left takes the desktop back; a run that fails half-way lets go its keys and lifts its fingers -- held still 200 ms first, so that they fling nothing --, and switches back only a workspace it switched to | R20.3, M22.7, FL-3 |
| `files-resize`, `files-resize-reference` | Files' grid over a folder of 10,000 files the claim lays out in the person's home, its window resized from its left edge a logical pixel at each refresh -- the placing pointer's steps timed a quarter of a refresh after the panel's blanks -- from the middle of the screen to its left edge and back, judged per run and as a batch with dropped frames gated (decision 0225) and each step shown by the next refresh; the folder opened by the overview's search, the window placed by the compositor's tiling and its drag, the 5,000th item focused and five selected by the grid's keys; GNOME Files, opened by its operator, recorded beside it (amendment of 2026-12-25 below) | M22.398, M22.394, R22.53, FL-3, FL-20 to FL-22 |
| `typed-at-once`, `clicked-at-once` | the overview used at once after Super, with no pause for it: the app's name (`--app`: Files, or Weather) typed at a fast typist's 40 ms a key and Return, or its dock item clicked a stroke after Super; held where the app's own window was the first presented after Return or the click within 10 s, failed where another's or none was; recorded: the time from Return or the click to that window's first presentation, and from Super to the compositor's word of the opening where it says one; the app stopped by its unit afterwards; run once after each start (added 2026-12-29, firstoverviewclick) | R21.7, M22.738, M22.32 |
| `app-motion` | every motion of the desktop's apps a key starts, against decision 0257's table: views crossfaded and places faded in (200 ms), bars revealed (GTK's 250 ms), dialogs' floating sheet opened (332 ms) and closed (126 ms; libadwaita 1.7's spring, its first whole millisecond within epsilon), menus shown at once -- in the twelve apps of the desktop (the Weather and the Document Scanner among them; a list moves with its view, never by a key of its own, and the Scanner's scan is not pressed). A marked test machine's alone, after a quiet seat; a text cursor's blink told apart by GTK's rhythm, the person's settings left alone (below). Each app is started anew before its steps through the person's own service manager -- `RestartUnit` on its private socket, done at its job's `JobRemoved` -- so that its new window is in front, focused, on its first view; keys are pressed by their place on the keyboard, which a QWERTY or QWERTZ layout -- the laptop's German among them -- gives the meanings the apps' shortcuts name (AZERTY or Dvorak would not). Per step, five runs: the first frame after the keys (two refreshes at the 95th percentile), the frames dropped between the motion's first and last new frame (none), a stillness within its duration a freeze whose blanks are dropped, and its length (between half its duration and the duration and two refreshes); the keys back to the first view are pressed inside the recording, so that a menu's one frame is a change the fluidity harness can judge (measurement 0248) | R20.6, R20.11, FL-3, FL-17, FL-20 to FL-22, M12.94, decision 0257 |
| `click-after-drag` | a click after a drag reaches a button: the Calculator, started anew, dragged by its header bar through the placing pointer, spanned over the output's mode -- the window must follow, two new frames at least -- and its primary menu's button, where the drag took the window, clicked: a new frame within 600 ms of the click is its answer (a menu draws at once). Three runs; the places are the QEMU reference's, moved with the one connected output's centre, as new windows are centred. A marked test machine's alone, after a quiet seat; the entry's blink told apart by GTK's rhythm. The fault block pointergrab mended: a menu's grab refused by the compositor left the app taking no press | R23.2, decision 0116 |
| `camera` | a capture node bound to its driver | R22.22, M22.33 |
| `camera-path`, `camera-record` | the Camera started as its desktop entry starts it, by its unit in the person's manager on its private socket, and worked by the harness's keyboard with its own keys, which leave its mode setting on the claim's last (the Camera says no mode, so the person's is not known to be put back, and the record says so); its window's states, its frames' way, its encoder and its failures read from its journal by the catalogue's words (`atomos_journal::message::camera`); where the window says `asking` and no state within 3 s of it, the portal is asking, and the harness answers once by Return as the machine's person -- assumed to be the dialog's grant: no such dialog exists yet, and whether a keyboard's Return may grant a camera is M22.175's open requirement -- the record saying whether it was asked; the grant is not withdrawn after, its withdrawal carried by the permission service (M22.174); the frames timed by the display's trace with every blank counted, each flip a frame shown. `camera-path`: the picture mode chosen first, as the Camera keeps its mode from one start to the next; the first picture -- the first flip from the Camera's word that it showed its first frame -- from the start and from the camera's opening, the latter held to 1 s (M22.178), the frame rate and the frames dropped while the viewfinder shows (`--seconds`, 10), read two ways, none allowed by either: the frames the Camera says the camera sent the viewfinder as the mode changes (`camera-frames-counted`) against the frames shown by then, two on their way, and the frames' own period around a frame -- the lower median of the times between the frames near it -- stretched past half a refresh; and the video and picture modes switched by R and P, each switch the longest time the viewfinder stood still around its key, never 2 s. `camera-record`: twenty seconds (`--seconds`) recorded in the video mode from the recording's start, a person's countdown waited out; an end before the shutter's second press fails it, which is then not pressed; the encoder that ran named from the Camera's line by the table that writes it, the share of a processor the Camera's unit spent and the frames dropped, none, read two ways: the frames the Camera says the camera sent the video against those that reached its encoder, and the frames' own period on the screen from the recording's start to the second press; the video's playing waits for a player (M22.28), and the claim is unmet until one is. The Camera's folders -- `Camera` under the person's pictures and videos directories by their `user-dirs.dirs`, or under the home -- are listed by name before the Camera starts and again once its unit is stopped, by both claims, and every capture that came meanwhile is removed by that exact name on every way out, beneath the root with no symbolic link followed and in a folder the person owns; one not removed makes the run invalid. No frame, pixel or video is read. A session with no Camera portal is unmet; a camera held by another program (the window failed, or no frame), no encoder of video, a refused or absent camera, a recording ended early or unfinished, a dropped frame or a viewfinder still at a switch fails. The bounds are figures: asked once the base they measure has landed (the measuring order of 2026-12-30) (added 2026-12-29, cameraclaims) | M22.33, M22.299, M22.178, R22.17, R22.20, R22.22, 0223, 0330 |
| `sound` | a card with playback and capture | M22.33 |
| `wifi` | `wpa_supplicant` asked over the system bus (`fi.w1.wpa_supplicant1`, the interface's `CurrentAuthMode`), as the project's Wi-Fi claims ask it: associated by SAE alone | the cryptography standard of 2026-12-13, M22.33 |
| `app-memory` | the session's renderer first, by `renderer`: a machine with no GPU, or one whose render engine the `gpu` claim's reader does not know, leaves it unmet, a session in software on one with a GPU or a renderer not proven makes it invalid; then each kit app alone and without a document, none of the person's running, opened as the person opens it -- its item in the shell's dock clicked by the harness's placing pointer (`crate::launcher`, `crate::dock`) -- and stopped by its unit in her manager on its private socket, cold after the page cache dropped and warm; once its own process ran work on the GPU's render engine and its unit settled, the proportional set size of the unit's processes held to the harness's budgets by rule 45's judgement of the median -- its 99 % confidence sequence after each start, the most starts undecided judged by their median and said so (amended 2026-12-28, decision 0343's amendment) -- a start during a memory stall taken again; an app drawn in software fails | R22.9, R16.3, R22.7, R20.1, M0.142, ESC-2, measurement 0396 |
| `app-starts` | each kit app alone, opened as `app-memory` opens it (`crate::starts`, `crate::launcher`) -- its item in the overview's dock clicked, its first new window its own unit's --, the first app opened once first and not counted, so that a way of opening that shows no window ends the run at once; cold after the page cache dropped and warm after its own start, a stall on memory of the start's own -- its app's groups' and the compositor's -- counted with the start and said beside it, a start during which the rest of the machine stalled more than 5 ms beyond it taken again (the coordinator's word of 2026-12-29); each start recorded in the run's own tracefs instance (`instances/atomos-hardware-harness-starts-<pid>`, clock `mono`) with the start suites' probes in the run's own group and their events and `sched_process_exec`, what a gone run left swept before every claim and by the unit's `ExecStopPost`, its first frame the compositor's journal entry for the window's process: the processor time to it, the wall clock from the click and from the spawn, the launch from the click to the app's `execve`, its major page faults, the GPU its process drew on and the phases as the QEMU suite reads them; per app and cache the median of the counted starts, 15 by default (`--samples`, at most 45); a start without its app's `execve`, from a trace that lost events, or asked cold and found warm is taken again; a start in software, a teardown that failed or a series short of its starts makes the run invalid, the person's app running leaves it unmet; recorded, held to no bound; a cached run recorded then opens each app once more with its dock item clicked half a second after Super, as a person's quick click comes, whether its window came and its first frame's time from the click said and counted apart (`early-opened`, `early-unopened`), judging nothing | R16.3, R22.9, R22.7, SP-5, SE-3, M0.142, M0.631, measurement 0184 |
| `app-starts-uncached` | `app-starts`' starts with Mesa's shader cache off: `MESA_SHADER_CACHE_DISABLE=true` set in the person's manager for the run and unset at its end, whatever ended it; `app-starts` refuses to run while it is set | R16.3, SE-3, M0.631 |
| `app-searches` | five kit apps -- the Console, Files, the Calculator, the Clocks, the Text Editor -- opened as the person opens them by name: Super, the start of the name no other app's name starts a word with typed into the search, Return; per start the spawn of the app's own main process against Return ("started by the search N ms before Return", or after it), its first frame from Return, and every other unit the search started meanwhile, named with its spawn; the app's own units stopped before and after each start, the other providers never during the run and only at its end; warm, 5 starts of each by default (`--samples`, at most 15), a start not read taken again, at most twice as many; per app the medians; the person's app running leaves it unmet, an app short of its starts or a unit not stopped invalid; recorded, held to no bound | R16.3, SE-3, M0.631 |
| `idle-memory` | what the desktop holds at rest: every process's proportional set size from its `smaps_rollup`, read once the session's compositor has run five minutes, the harness's own control group apart; the logins' and the system's parts, the anonymous memory in transparent huge pages, the ten largest processes, the app units that ran in a login -- the owner's measure is of a desktop with none, logged in to afresh and rested five minutes (roadmap M22.424) --, and `free`'s in use, the page cache and the kernel's allocations beside. Recorded for the trend until GNOME's figure on the same machine is measured the same way, the owner's bound (added 2026-12-25, block idlememory, [measurement 0389](../measurements/0389-the-idle-desktop-s-memory-against-gnome-s.md)) | M22.424, M22.32 |
| `storm` | each storm four transient units in `workload.slice`, each the harness's own fork bomb -- a tree of processes each starting two of itself and ending, at once again where the kernel refuses one, as the exhaustion claim's shell bomb does, the shipped image carrying no shell -- for `--seconds` (50), and every 5 s the base's start as `exhaustion:fork_bomb`'s `spawns` asks it, `systemd-run --wait --collect` of `true` into `base-agent.slice`, timed from asked to returned; the bombs stopped, 10 s of rest, `--cycles` storms (6); the starts past 2 s and past 5 s, those that never began, the median and the longest, and the storms with a start past 2 s, recorded and held to no bound yet; never on a machine read under `--root`, and a bomb's word outside `workload.slice` starts nothing | M4.222, 0152 |
| `seal-opening` | this start's opening of what the TPM seals, read from this boot's journal alone, the TPM asked nothing: the unit that opens the SSH host key before `sysinit.target`, from systemd's message that it is starting to the one that its start job is done or it failed, and the TPM Software Stack's lines of its process, until its next start, that a session was refused for a PCR measured while it was open (`TPM_RC_PCR_CHANGED`, 0x128), each a session started again; IMA's measurements of the start and how many are kernel modules', and the Secure Boot state; what was not read is said. The vault's openers are not read: the keyring's start is no word that the vault opened, and a passphrase waits on a person. Recorded, run once after each start; an opening that failed or never ended fails it, a start with none is unmet (added 2026-12-29, laptopzfs) | 0065, M8.30, M20.4 |
| `restore-rate` | one scratch file of the harness's own in `/srv/work`, made new and never one there before: a mebibyte of `SplitMix64`, drawn once and each of its pages numbered, so that neither compression nor deduplication makes it smaller, written a mebibyte at a time for `--seconds` (30) or `--samples` mebibytes (16,384), never past what leaves a fifth of the file system free, synced, read back whole past the page cache (`O_DIRECT`; ZFS's ARC answers it from OpenZFS 2.3 on only, which the claim does not ask), removed by its name, and nothing removed where it could not be made; the time a gibibyte takes each way, recorded; a file left by a run cut short is said, never removed (added 2026-12-29, laptopzfs) | 0054, M19.4 |
| `dmabuf` | the compositor's catalogue entry of DMA-BUF buffers, found by its identity among its process's entries of this boot, read where the `renderer` claim holds its renderer -- a GPU's driver on its card, judged by that claim from the same entries -- on a GPU the `gpu` claim's reader knows, refused as `app-memory` refuses (one judge of each): served (`compositor-dmabuf-served`) on such a renderer, which serves version 5 with its device's main tranche -- not served fails it on a machine with a GPU, a renderer not held leaves it invalid, no GPU or one the reader does not know unmet; then the kit's Calculator as the person opened it -- the process of its unit's group that runs its program; the claim opens nothing -- its own process's DRM clients read (`drm-usage-stats`): held where one of its clients' GPU render engine ran work and that client shares GPU buffers (`drm-shared-<region>`: exported as DMA-BUFs or held by a second handle; on Wayland, the buffers it hands its compositor), on the compositor's own device (`drm-pdev`); no client that ran render work, on the GPU sharing nothing, or on another GPU fails it; not open leaves it unmet; its breaker, the app opened with `GSK_RENDERER=ngl`, `GDK_DISABLE=vulkan` and `LIBGL_ALWAYS_SOFTWARE=1` in its environment, read back from it, leaves it unmet where it ran no render work, the reason said, and invalid where it drew on the GPU all the same | M22.5, R20.1, 0256 |
| `undriven-graphics` | every PCI function of every NVIDIA card, which no driver takes (decision 0407): no driver bound to its graphics function, every function's runtime power management suspended, and the card in D3cold where its port has ACPI power resources, with its port's power state and the port's ACPI real power state said; a machine with no NVIDIA card but the one the firmware booted on leaves it unmet; its breaker the kernel's default `on` left in `power/control` | 0407, M22.666 |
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
  version above every one. The program then names it the loader's next
  start alone (`LoaderEntryOneShot` = `atomos-rollback-trial.conf`;
  amended 2026-12-28, roadmap M8.32: an ESP atomos owns names its system
  entries as loader.conf's `default`, which the trial's ID does not match);
  where the firmware does not take the variable, the entry is taken away
  again and nothing is armed. systemd-boot starts the trial and counts its
  try off. With Secure Boot off the stub hands the kernel that line;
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
    `LoaderEntryOneShot`, no `default` in its `loader.conf` but atomos's
    own, which names every version's system entry
    (`atomos_image::entries::DEFAULT`, roadmap M8.32). The first of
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

**Amended 2026-12-23 (roadmap M22.285, measurement 0237).** The
`renderer` claim reads the journal's files, and the harness links what
their reader needs. Neither other way was taken: `journalctl` started by
the program is an external command no paragraph of §15 grants it, and a
second reader of the format beside the shipper's would be two ways of one
thing. Moving the shipper's entry reader into `atomos-journal`, beside the
format it reads, with the decompressors handed in, would keep the harness
to the C library alone; that is the way should a machine under test ever
lack Debian's two libraries.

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

## Amended 2026-12-22: captures, with a privacy check that refuses the archive

The decemberplan (its section 2, accepted by the owner 2026-12-22; block
laptopcapture1, roadmap [M22.186](../planning/roadmap.md)): the test
laptop goes on 2026-12-31, and what only it can show -- its firmware's
versions, its panel's EDID, its i915 frame traces, its input devices'
descriptors, its power and thermal files -- is recorded now, so that
fixtures, fuzz seeds and QEMU replays stand in for it from January. **One
more claim kind, not a second tool**: `capture <topic>` of the same
program, asked as a claim is, and `cargo xtask hardware capture` beside
`run` and `reboot`.

**The topics** (tier 1 of the plan; tiers 2 to 4 extend the same
mechanism):

| Topic | What it records | For |
| --- | --- | --- |
| `firmware` | DMI strings without serials, the microcode, the Management Engine, the ESRT's entries, each disk's model and firmware revision (sysfs alone), the kernel log's lines about firmware and each firmware file they name by name, size and SHA-256 -- never its bytes | M17.3's inventory, M9.9's canary keys, Q-594 |
| `display` | each connector's status, modes and EDID with the panel's serial taken out and its checksum made again -- an EDID with a DisplayID extension, whose own serial is not taken out, is not kept at all; each card's PCI ids and driver; i915's PSR and DMC state from debugfs's read-only files | the EDID reader's seed (`read_edid`), M22.9, M22.33's PSR |
| `frames` | the `pointer-latency`, `touchpad-latency`, `overview` and `window-switcher` claims run as they run alone, every trace each records kept (the idle baselines among them), its record, and each motion trace's latencies a line each | `atomos-frametrace`'s i915 fixtures, re-judged offline (M22.31, M22.102) |
| `input` | each device's sysfs description, capabilities and properties, its event node's udev properties without serials, its HID report descriptor, and each absolute axis by `EVIOCGABS` -- never an event: no typing, no motion | M22.102's cloned devices, M22.163 |
| `power` | every file of the directories `atomos-power` reads its settings in -- the frequency policies and their driver's, each processor's power directory, the firmware's ACPI directory without its tables, a ThinkPad firmware's `thinkpad_acpi` -- copied whole, so that no source but `atomos-power` names a setting's file (decision 0202); each power supply's `uevent` and the files of its charge control (`charge_control_start_threshold`, `charge_control_end_threshold`, `charge_behaviour`, `charge_types`, `charge_type`; amended 2026-12-28, M22.704); the thermal zones and trips, the cooling devices, RAPL's zones and limits, the backlights; a supply's serial never | `atomos-power`'s laptop fixture (M12.48, M12.50) and its fuel gauge's (M22.704) |

**The privacy check comes first, and refuses.** Before a topic reads
anything, the program gathers on the machine every identifier it holds
(`capture::identifiers`): the DMI serials, asset tags and product UUID;
every MAC -- the interfaces', the radios', a Bluetooth adapter's from
debugfs, the ARP neighbours' -- each with the IPv6 interface identifier
made of it; disk serials, WWNs, EUIs and NGUIDs, partition, partition
table and file system UUIDs from sysfs and udev's database (the internal
disk and its Windows by those alone, never their sectors); the machine
id and the boot id; the TPM's endorsement keys, made again by
`TPM2_CreatePrimary` with the TCG's default L-1 and L-2 templates under
the endorsement hierarchy and flushed at once -- the same key every
time, persisted or not, and nothing of the TPM written -- and systemd's
storage root key; the host names; the people's user names, real names
and their words (UID 1000 to 60513, as decision 0122 counts them, from
the password file, userdb and `/home`); every network and access point
`wpa_supplicant` knows, neighbours' among them; batteries', USB devices'
(a root hub's is its controller's PCI address, the same on every machine
of a model, and is none), displays' and input devices' serials; the
global IPv6 addresses and their 64-bit prefixes. Beyond the plan's list,
the last five kinds are there because the machine holds them and each
tells it apart.

Each identifier is searched in every form a program writes it in
(`capture::privacy`): text in any ASCII case, and in UTF-16LE as
Windows' registry and UEFI write it; bytes raw, reversed (Bluetooth's
order) and in hexadecimal bare, by colons, by dashes and parted once by
a dash (a FAT volume's serial, an MBR partition's id); a UUID in network
order, in a GUID's mixed order (GPT, SMBIOS, UEFI) and as text; a
number's bytes and its digits; a key by every piece of 32 bytes at every
8, raw and in hexadecimal. A value read as a number whose eight digits
or more are also whole hexadecimal bytes -- a WWN
`naa.5000039781234567`, an MBR table's id `00123456` -- is searched as
both, since its digits do not say which it is. The archive is refused --
nothing written, the record `failed` naming the kind, the member, the
offset and the form, never the value -- where any occurs in a member's
name or bytes or in the archive's own bytes (amended 2026-12-26, below: a
member that holds one is withheld alone where the rest passes whole); and
every record the capture says, whatever its verdict, is held to the same
check before it leaves: one that would name an identifier -- a refused
member named for a Bluetooth mouse's address (since 2026-12-26 withheld
without its name), an unread userdb record named for its person -- says
only that its evidence was withheld. **It fails closed**:
a source -- a file or a directory -- that is there and cannot be read
makes the capture `invalid` (the check would not know what to look for),
and an identifier shorter than four bytes -- a host named `pc` -- cannot
be told apart from other bytes and fails it. So does an identifier that
is a word the program writes itself: the test laptop was named `laptop`,
and its first `frames` capture was refused for the touchpad claim's own
sentence about "the laptop's own touchpad" -- the check cannot tell the
program's words from the machine's, and refuses rather than guesses. The
program's sentences are not bent around a host's name, nor its own prose
exempted (a record names members and paths): a machine the harness
captures is named with a name that is no word, the test laptop `kq7zvx`
since 2026-12-23 (the coordinator's decision on the block's review,
taking effect with its next image). What identifies nothing is left out
by construction: firmware placeholders (`To be filled by O.E.M.`), a
value all of one byte (the loopback's MAC), a number below 2^24. The
breakers are one test a kind, each laying out the kind's source,
gathering, and refusing an archive that holds it as a program writes it:
in `capture::tests`, but for the networks and access points the
supplicant knows and the endorsement key as the TPM makes it, which are
gathered through a supplicant and a TPM of the test's own and so are in
`capture::identifiers::tests`.

**Two tiers.** The program writes an archive the check passed to
`/run/atomos-hardware-harness/capture-<topic>.tar` (mode 0600, atomos's
own tar writer, decision 0135, every member dated the epoch and owned by
root, so that the same files are the same bytes). The controller pulls it
over a fresh connection, holds it to the length the record says, keeps it
in the private archive -- `$XDG_STATE_HOME/atomos/hardware/<host>/
captures/` or `--archive`, a directory of the user's alone (0700) that
is refused where it is inside a Git repository, since the repository is
mirrored publicly within minutes -- as a file of mode 0600 named for its
time and topic, and takes it away on the machine. Only small files derived
from a capture are committed, each beside its generator (§5d rule 32).

**Never captured**: no ACPI table is read in tier 1, so neither the
Windows product key (MSDM) nor HP's AML or logo; firmware files are named
and hashed, never copied; no camera frame; no input event; foreign
networks' names are gathered only to be refused.

**Two calls the program makes, placed where they belong.** The kernel's
SHA-256 (`AF_ALG`), which PID 1 had alone, moved to
`atomos_syscall::net::alg`, written once for both (§5d rule 28); and
`EVIOCGABS`, an event device's absolute axis, is `atomos_syscall::evdev`,
the request's one `unsafe` site named in the count of `atomos-syscall`'s
`raw` modules.

**What it does not catch.** An identifier in a form the table does not
list -- base64, a hash of it (systemd's application-specific machine ids),
a compressed stream -- and one the machine does not hold when it captures.
A capture of tier 2 that reads the TPM's event log or the Secure Boot
variables (laptopcapture2b) adds the forms those hold -- base64 among
them -- to the table before it is written.

## Amended 2026-12-23: the display's planes, the sleeps' timeline, and the gestures

The decemberplan's tier 2, display and input (#5, #12), and its tier 3's
recorded gestures (#9), on the same claim kind, the same privacy check and
the same two tiers (block laptopcapture2a, roadmap
[M22.284](../planning/roadmap.md)); nothing of the check changed:

| Topic | What it records | For |
| --- | --- | --- |
| `kms` | each DRM card asked, never changed: opened to read and told it is understood with universal planes and atomically, nothing set or committed (where no compositor holds the card's master, the kernel makes the open master until it closes, and nothing is done with it); every CRTC's, connector's and plane's every property -- its kind, who may set it, its value now, its bounds and enumeration --, each plane's CRTCs and formats, each blob a property holds now but a connector's `EDID` (`capture display` keeps that with its serial taken out), and each plane's `IN_FORMATS` read: its formats with their modifiers (`atomos_syscall::drm::FormatModifiers`, fuzzed as `read_format_modifiers`) | a device described without the hardware for the compositor's KMS model (M22.9: the cursor plane, modifiers) and the scanout tranches it offers its clients |
| `suspend` | the `suspend` claim run as it runs alone (`--cycles`, `--seconds`), with `/sys/power/pm_print_times` and `pm_debug_messages` switched on for its cycles and put back after, each read back (the claim says it whenever either is on, since their printing lengthens a resume); for each sleep the kernel's log opened where it stands before it and read once the claim has measured the cycle, so that no reading of the capture's is timed as the resume, and only a sleep's lines kept (each device's callback and its time, each phase's time, the time asleep -- from s2idle's entry to its resume by the log's own clock, or, for a sleep that clock stops in, the time timekeeping was suspended --, the freezing and thawing); before the first sleep and after each, `suspend_stats`, `intel_pmc_core`'s readable files in debugfs, the low-power idle residencies, the wakeup sources and the last wakeup's interrupt -- never `wakeup_count`, whose read waits while a wakeup is in progress; the sleeps the machine had since boot before the first, and what the first took more than the later ones | the plan's observation that the first sleep after a boot resumes slower than the later ones, confirmed or refuted offline (M22.33's S0ix, R22.48) |
| `gestures` | made in the owner's presence: for `--seconds` (180 by default), while the person follows the topic's written script -- one finger, taps and clicks, two-finger scrolling and pinching, three- and four-finger swipes, a resting palm, then the script's keys --, the events of every node udev calls a touchpad's, a keyboard's or one with keys, each frame (the events up to an `EV_SYN`) kept whole only where its keys are all buttons (`BTN_*`, a touchpad's touches and clicks) or the script's keys -- Super, Alt, Tab, Escape, the arrows, the volume, brightness, microphone and radio keys, none of which writes -- and where it holds a key if it holds a scan code; every other frame left out whole, its timing with it, and only counted; and each touchpad's HID reports (`hidraw`), only where every input device of its HID device is known from udev's database to be no keyboard and to have no keys; every read timed on the wall clock, the clock the kernel stamps events with; each device kept as `libinput record` keeps it (version 1 of its file format, `capture/gestures/<event node>.yml`, which `libinput replay` reads): its description -- its name, identity, every type's codes, every absolute axis's range, fuzz, flat and resolution, its properties, its HID report descriptor and the udev properties libinput reads -- and its frames and HID reports in the order they came, timed since the recording began; the script shown by `cargo xtask hardware capture gestures` before the recording starts (`atomos-hardware-harness script` writes it), and the recording's start and end said there as they come and to the machine's journal; unmet where no touchpad's events could be recorded | the touchpad replayed through `/dev/uhid` and the keyboard through uinput in QEMU with the machine's quirks (M22.102) |

**What tier 1's "never captured" becomes.** "No input event" stays the
rule of every topic but `gestures`, and `gestures` keeps no event of a key
that writes, whatever is typed while it records, on whatever device: the
keys it keeps are a list of the program's, none of which writes, and a
frame with any other key is left out whole, its scan code and its time
with it (**no free typing**, by construction, not by the person's care). A touchpad's motion identifies
nothing. Its tier-2 sibling (laptopcapture2b) adds its own topics after
these three.

**Read, never changed.** `kms` sets no property and commits nothing; the
DRM capabilities it sets hold for its own open alone. `suspend` changes
two switches of the kernel's log, and puts them back; it sleeps the
machine only as the `suspend` claim does, each cycle woken by its RTC's
alarm. `gestures` opens its nodes to read and never grabs them: the
session receives everything as before.

## Amended 2026-12-23: tier 2's topics, and a scrub through the check

The decemberplan's tier 2, #13 to #19 (block laptopcapture2b, roadmap
[M22.303](../planning/roadmap.md)), on the same mechanism and the same
check; laptopcapture2a's topics (`kms`, `suspend`, `gestures`) are its own
amendment.

| Topic | What it records | For |
| --- | --- | --- |
| `tpm` | the firmware's TCG event log and systemd's measure log, each kept under its path with every identifier written over in place by the check (below), so that each still reads as its format lays it out; every PCR of every bank from sysfs; the fixed properties (maker, family, firmware version) by one `TPM2_GetCapability`, its answer -- the variable properties a TPM answers after them (its lockout counter, its permanent flags) taken out -- and a table -- never the endorsement key, no object loaded, no NV index written, no authorisation tried | M8.40, M4.27, M9.19 |
| `variables` | efivarfs by an allowlist of name and vendor alone: the Secure Boot state (`SecureBoot`, `SetupMode`, `AuditMode`, `DeployedMode`, `VendorKeys`, `SignatureSupport`), `PK`, `KEK`, `db`, `dbx`, `dbt`, `dbr` and the defaults of the first five, kept whole and refused on an identifier; `BootOrder`, `BootCurrent`, `BootNext`, `Timeout`, `OsIndicationsSupported`, and each `Boot####`, scrubbed through the check -- never a vendor's variable or a MOK list | M4.26, M17.3; `read_load_option`, `read_variables` |
| `sound` | ALSA's cards, devices, PCMs and version (`/proc/asound`), each card's identifier, HDA codecs, PCM descriptions and displays' ELDs (a maker and a model, no serial), its sysfs description and driver, and the names of the UCM files its driver is given -- no device opened, nothing recorded | `read_sound_cards`; M22.18, decision 0241 |
| `camera` | each V4L2 node's sysfs description and driver, and a USB camera's identity and descriptors as it sent them -- UVC's controls, formats, frame sizes and intervals among them -- never its serial, and no node opened | the UVC gadget of M22.178 |
| `wifi` | each radio's sysfs files but its addresses, each wireless interface's device and driver, cfg80211's regulatory domain; `wpa_supplicant`'s `Capabilities` and `EapMethods` and each interface's `Capabilities`; of each access point only what the supplicant parsed (`Frequency`, `Rates`, `Mode`, `Privacy`, `RSN`, `WPA`), one withheld whose lines the check still finds an identifier in -- never an SSID, a BSSID, the raw elements (WPS names a neighbour's router by model, serial and UUID, which the check cannot know, and the elements' one reader links OpenSSL) or a scan of the harness's; no nl80211 (`atomos-syscall`'s netlink has no generic family yet) | `read_bss_ies`, `read_supplicant_properties`; M21.30 |
| `bluetooth` | each adapter's sysfs description and device, the controller's description in debugfs by an allowlist (HCI version and revision, maker, LMP features, LE states, class) -- never its addresses, keys or the devices it knows -- and every radio's switch (`rfkill`) | M22.20's `BlueZ` stand-in |
| `devices` | each PCI function's identity, class, link and power state, driver and place in the tree, and its configuration space's 64-byte standard header -- never the extended capabilities, where PCIe's Device Serial Number would be; each USB device's identity, strings and descriptors and each interface's class and driver, a serial never; and the processor's features the cryptography chooses by (`aes`, `vaes`, `vpclmulqdq`, `avx2`, `sha_ni`) and whether its cores are of two kinds | `read_usb_descriptors`; M17.3, M8.40; M19.28 |
| `kdf` | Argon2id through `atomos-cryptography`'s one password derivation at today's cost and the floor (`m=128 MiB, t=3, p=4` and `m=64 MiB, t=3, p=4`), 30 times each after one not counted, the costs in turn, unpinned; each time, the processor it ended on and its kind of core; each cost's distribution and its noise; the processor's features and kinds of core as `devices` says them, mains or battery and the package's temperature before and after -- the governor, energy preference and platform profile being atomos-power's alone to read (decision 0202) -- a passphrase and salt of the harness's own, no person's | M19.28, measurement 0245 |

**A source that holds identifiers by its nature is scrubbed through the
check, never by a second list.** A boot entry names its partition by GUID,
the event log measures the boot disk's GPT and systemd's record of the
machine id: the check would refuse each whole. Such a topic hands the
source to `Check::scrubbed`, which overwrites every place any of the
check's own patterns finds -- a pattern of text's letters and digits by
`0`, its punctuation kept (`3c:52:82:0a:bc:de` becomes
`00:00:00:00:00:00`, so that a name's shape -- its spaces and punctuation
-- is left, never a letter), UTF-16LE a character at a time, letters
beyond ASCII too; a pattern of bytes by noughts, whatever its bytes read
as -- keeping every length, so that the structure still reads, and says in
how many places it wrote over each kind, never a value. The access points
a scan names are not scrubbed: the `wifi` topic withholds one whole
(above). What the scrub leaves is held to
the check like every other member. Sources that are public by nature --
the Secure Boot databases' certificates and hashes -- are never scrubbed:
an identifier there is refused, since a scrub would corrupt them.

**The forms of 2026-12-22's last paragraph.** The event log (TCG PC Client
PFP) and the variables (UEFI 2.11; *amended 2026-12-30*, boottexts: the
edition cited was 2.10) hold the machine's identifiers in forms the table
already has: GUIDs in a GUID's mixed order, a MAC's bytes, a
variable's name in UTF-16LE, text; neither holds base64. What they add is
a **digest over an identifier** (the GPT event's, a boot entry's, systemd's
`machine-id` record's, and the PCRs they extend), which no search can find.
In the private archive these digests stay, and the `tpm` record says so:
a digest over an identifier links two captures of one machine and
confirms a guessed identifier, so this is no part of the rule above that
an archive holds no identifier in any form but an **acceptance, the
coordinator's (session `atomos`, 2026-12-23, 20:48 CET)**: without the
digests the log does not replay. The private copy stays in the
developer's private archive (0700), never enters the repository, and goes
with the laptop's archive when the laptop goes. Whatever the repository
takes from it is synthetic or scrubbed in every form. The committed copy
-- every event's data scrubbed and its digests made again over what is
left -- is a generator's over the one event-log reader,
`atomos_attestation::event_log` (lane pcr7replay, archreview-r28 R28-3),
M8.40's.

**Not captured** in tier 2: the person's sound server (PipeWire's
PulseAudio-protocol view), whose socket and cookie are the session's; V4L2's
own enumeration (`VIDIOC_ENUM_FMT` and its sizes and intervals), which is
`uvcvideo`'s reading of the descriptors the `camera` topic keeps and would
be a new `unsafe` request of `atomos-syscall`'s; a frame, a recording, a
scan the harness starts. Each has its row (roadmap): the access points a
supplicant that manages the radio parses, the raw elements' synthetic
seeds and nl80211's view M22.310, V4L2's enumeration M22.311. **The
Argon2id derivation's time** (roadmap M19.28) is the `kdf` topic: the
derivation atomos uses is OpenSSL's, so the harness links OpenSSL
(above) rather than a second program timing it. Tier 4's ACPI capture
must leave MSDM out by name: the check does not know the Windows product
key.

## Amended 2026-12-24: the firmware's and the TPM's claims (roadmap M9.81)

Three claims ask what only a machine's own firmware and TPM can prove of
Q-489's condition (research ms-own-keys §6.2), each traced to M9.67,
Q-489 and this decision:

| Claim | Asks | Requirements |
| --- | --- | --- |
| `boot-authority` | the firmware's event log replayed to the PCR 7 the kernel reads; every `EV_EFI_VARIABLE_AUTHORITY` of `db` an entry of the `db` the same log measured, each measured once -- never the image's signer, so images of two signers under one `db` certificate give one PCR 7 (L2); each variable's event held to the digest it extended, since the replay proves the digests and the claim judges the data; PCR 7's events believed by the prediction's one gate, an event its digest does not bind, an SPDM event of no `devdb`, or the separator's error form failing it, a firmware's SPDM events of `devdb` believed and not judged, the firmware's debug mode a warning (amended 2026-12-30); unmet while Secure Boot is off, invalid where the log is not this boot's | M9.67, Q-489, 0065, 0263 |
| `unlock-policy` | the TPM opens decision 0065's seal as systemd opens it -- `PolicyPCR` of PCR 11, `PolicyAuthorize`, then `PolicyPCR` of PCR 7 and 12 by their values -- in its per-signer form (0065 as amended) and its delegated form (47-planesigner1's addendum, reference `atomos-floor`), each by its signed approvals of PCR 11 as it is, and refuses seven breakers -- a stranger's key, another image's PCR 11, a signer never delegated to, the administrators' `.pcrsig`-shaped approval, an approval offered under another reference, a delegated signer's stale approval, a seal made under another PCR 7; each breaker refused by the command and the format-1 error number the design rests on (the parameter, handle and session bits masked), a refusal otherwise failing the claim; a format-0 warning (no room, yielded, a rate) no refusal and the claim invalid; the TPM's digests and Names held to what a build computes offline; its lockout counter read before and after, and unmoved (L3's TPM half). Left out: the addendum's floor term and epoch term, `PolicyNV` over indices the claim would have to define and write -- 47-planesigner1's on swtpm | M9.67, Q-489, 0065, Q-202, 0263 |
| `tpm-parameters` | `TPM2_TestParms` of RSA 2048, 3072 and 4096 and P-256, P-384, and of 1000 bits, which every TPM refuses; each RSA size taken made, signing and its signature checked in the TPM; RSA-2048 required (every PCR policy key), the rest recorded (L5) | M9.67, Q-489, Q-202, 0263 |

**How the TPM is asked.** As bytes over `/dev/tpmrm0` (TPM 2.0 Parts 2
and 3; `atomos_hardware_harness::tpm`), the TPM shared with every program
of the machine and, on the test laptop, with Windows. So the claims make
nothing that outlives them: keys and seals in the null hierarchy, public
keys loaded into the owner hierarchy only for a signature's check, each
flushed once used -- `unlock-policy` flushes everything still loaded at
the end whatever failed, and the resource manager flushes what a program
left when it closes the device; no write of non-volatile memory, no
definition, no PCR extended, no authorization but the empty one; every
object `noDA`. The records carry digests, never a key, a certificate's
bytes or a serial.

**One reader, one computation, one way to the TPM** (amended 2026-12-24,
block firmwareclaims; the coordinator's ruling of 2026-12-24 23:56).
`boot-authority` reads the event log by atomos's one reader of it and
holds it to the kernel's PCR 7 by the one computation of PCR 7
(`atomos_attestation::event_log`, archreview-r28 R28-3): the log replays
to the value the TPM holds, and every event of PCR 7 whose digest the
profile says is of its data -- a variable's, an action's, a separator's,
an authority's -- extended its data's digest; the harness keeps no reader
of its own. An authority in PFP 1.05's form, its digest of its
`EFI_SIGNATURE_DATA` alone, binds the entry and not the variable it
names: it is judged by its entry alone -- from `db` if the measured `db`
holds it, not from `db` if not, never a loader's -- and counted as the
measure `authorities-of-their-entry-alone` (the coordinator's ruling of
2026-12-25), so that a firmware of that form still answers L2.
`unlock-policy` holds the TPM to the one arithmetic of a TPM's policies a
build signs by (`atomos_cryptography::tpm_policy` since 2026-12-31,
before it `atomos_image::pcr`), which refuses a PCR no PC has rather than
leave it out; atomos-cryptography is a crate every domain reaches. The
reader of signature lists is atomos-image's, a crate of the build's
domain, reached from the test domain by an edge named in
atomos-conformance's domain table. The harness's one SHA-256 -- the
claims', the Names', and the firmware capture's, which was the kernel's
-- is OpenSSL's, which the program links since the `kdf` capture (above).
Every command the harness asks a TPM -- the claims' and the capture's
endorsement keys and fixed properties -- goes through one layer
(`atomos_hardware_harness::tpm`: one channel for the device and a
software TPM's socket, one framing, one reading of a response); the
capture keeps the capture alone.

**Proven before the laptop is asked**: against a TPM simulated in the
harness's tests (the policy rules, every breaker, every misbehaviour), by
oracle tests against swtpm through the program itself -- on its socket,
without the kernel's resource manager, so the laptop's run is the first
through `/dev/tpmrm0`: an invalid first run is asked once more before
anything is reported, and both runs are recorded (the coordinator's
ruling of 2026-12-24; a guest running the program against swtpm through
the resource manager is 47-planesigner1's O3). Not yet on OVMF: the
acceptance test written for it -- a UKI signed by a leaf whose authority
is the one entry of `db`, so that the entry and the signer are two and
the claim holds only if EDK2 measured the entry; the breakers Secure
Boot off (unmet) and another boot's PCR 7 (invalid) -- stood in the test
kit, which may not link the harness's library (C-DEPS-3, §5d rule 4),
and waits for its place among the harness's own tests. An authority
that is no entry fails the claim in the harness's own tests alone: no
firmware at hand measures one.

**What stays open after the laptop's run.** L2 -- the one check Q-489's
condition rests on (ms-own-keys §6.2) -- is not answered by it: Secure
Boot is off on the laptop in December (dezember.md item 6), so
`boot-authority` is unmet there and proves only that the firmware's log
is the boot's. The one way to answer L2 on this firmware before the
laptop goes on 2027-01-02 is the owner's question Q1 of the
firmwareproof report, one boot with Secure Boot on under the factory
keys; L1, L3's firmware half and L4 wait for the project's keys in `db`.
L6 is struck (M9.67 as amended 2026-12-24: modules are signed by the
release's module key, M24.14). **Amended 2027-01-01** (the owner's
answer D-20261229-0241, 2026-12-29): the laptop goes on 2027-01-02, not
2027-01-04; his earlier word D-20261224-1452-3 is replaced by it.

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


## Amended 2026-12-24: the desktop at rest and its attack surface, read alike on atomos and GNOME, and a comparison

The owner's order of 2026-12-24 (roadmap [M22.353](../planning/roadmap.md),
[measurement 0337](../measurements/0337-gnome-48-on-the-test-laptop.md)):
GNOME is measured once on the test laptop, and atomos is held against it.
**One harness reads both desktops**, so the claims that compare read
nothing a desktop says about itself -- only the kernel's files -- and run
unchanged on GNOME's system, copied into its `/run` as on atomos's.

**Three claims more:**

| Claim | Asks | Requirements |
| --- | --- | --- |
| `idle-lit` | one pointer motion through uinput -- the person's last touch, so that every run starts alike -- and ten seconds for it to settle; the backlight (the firmware's, else the platform's, else a raw one) at 500 per mille; then the session alone for ten minutes, the display looked at once a minute by the DRM core's own account of its atomic state (debugfs `dri/<n>/state`, a CRTC `active=1`, which every atomic driver writes, whichever compositor drives it); a run the display blanked in at any look, or whose backlight the desktop changed, is `invalid` | SP-11, SP-20, SP-22, M22.353, M22.33, 0263 |
| `idle-blanked` | the same touch; the desktop's own blanking waited for (at most 10 min), then ten minutes; `unmet` where it does not blank, `invalid` where a look sees the panel lit again | SP-11, SP-20, SP-22, M22.353, M22.33, 0263 |
| `attack-surface` | the processes with a person's rights, the sockets listening by whether they answer the loopback or the network (never an address), the Unix sockets accepting, and each partition's processes under seccomp, `NoNewPrivs`, their own mount or user namespace (counted only where both links were read), and with capabilities | M22.353, M22.33, 0263 |

Both idle claims read the `power` claim's measures -- RAPL, the battery
where it discharges, the interrupts -- through its one reading of start and
end, and are `invalid` where the kernel's count of suspends moved during
the run. They read the processor time of the control groups (`cpu.stat`'s
`usage_usec`, which counts a process that started and ended within the run
too; the kernel's threads by their own times), each thread's voluntary
context switches as its wakeups, and every process's proportional set
size, by **partition**: the session -- a person's slice,
`/user.slice/user-<uid>.slice` for a user id from 1000 to 60513 (decision
0122) -- the system, a greeter's and root's logins among it, and the
kernel's threads; the harness's own control group is in none, so that what
measures is not measured. The processes are read outside RAPL's window, so
that reading them costs no measured power. One accounting module does it
(`accounting`), for every claim that needs it. The harness knows GNOME's
compositor (`gnome-shell`) beside atomos's, so that the injector's wait
for a compositor to open its device and the record's naming of the
desktop hold on both.

**The comparison is the controller's**: `cargo xtask hardware compare
--reference <trend> --candidate <trend> [--again <trend>]` reads two
trends -- GNOME's frozen, atomos's -- and compares each figure of its
table (the harness's `data/figures`) by the bench's statistic, never a
second one (`bench::statistics`, which gains the same estimate on a
count's own scale): better, equal within noise, worse or undecided, by
measurement 0337's rule -- the candidate's two trends of the day (A B A)
compared together, the least change the figure's floor or how far the two
are apart, and a figure undecided where they drifted apart beyond the
floor or are too few runs to tell, unless it is worse, which no drift
excuses. A figure one trend lacks, or with more
than 60 runs a side, is said not comparable; a trend that mixes images is
refused (65). It ends 1 where a figure is worse.

The controller does not look at a resting machine while it is measured:
an idle claim's unit is looked at first once its window has passed however
late it began -- the touch's settling, a blanked run's longest wait for
blanking, its rest and a minute -- then once a minute, for ten minutes
more; the harness's `data/bounds` holds the idle claims' times the
controller sizes this by, as it holds the command line's bounds.

## Amended 2026-12-25: each app's memory on the GPU (roadmap M0.142, measurement 0396)

> **What now holds, 2026-12-28** (block sessionroad; the coordinator's
> ruling on its review, finding 1; the owner's D-20261227-1526-4, roadmap
> [M22.709](../planning/roadmap.md)): the way this amendment opens apps --
> each app's unit started through the person's manager, beside the session
> -- is overtaken. A test opens an app as a person does, by the session
> driver's `open_as_a_person` (Super where the overview is closed, the
> app's name typed into its search, Return), and knows its window by what
> the compositor tells the test agent. The compositor tells it only on an
> image whose test layer lays the fitting `road`, and the laptop's image
> has none. So the claim moves with the harness into atomos-testd on the
> lab image (block labagent), and opens its apps through testd's `open`.
> Until then `app-memory` stays red on the test laptop, named so, and
> labagent ends that by 2027-01-31; the text below holds only for the
> harness as it stands.

The `app-memory` claim starts the person's apps. It asks her service
manager as root on its private socket, `/run/user/<uid>/systemd/private`,
which systemd 257 opens to root as to her own user and on which it lets
root manage her units -- the same way `atomos-power` asks the system's
manager on `/run/systemd/private` -- so the harness needs neither her
session bus nor her identity, and starts nothing by an external command.
It links `atomos-programs` for the kit's apps and `atomos-peer` for the
name of each app's unit, both pure Rust; the program's libraries are as
before. Its budgets are the harness's table, `data/budgets`, written in the
columns of atomos's one table of budgets (decision 0279 section 4), so
that the table takes the rows in as they are once it lands. The claim
never stops what it did not start: a kit app's unit active, or any process
in the person's `app.slice`, leaves it unmet before anything starts, and
each start looks again. The person's manager is interim: decision 0239's
supersession of 2026-12-23 makes each app a unit of the system's manager in
her root-owned slice (block appunits, M22.238), and the claim then asks the
system's manager on `/run/systemd/private` -- its socket, its slice and its
unit names are what change.

## Amended 2026-12-26: the lid splits its closing too

One lid closing of fourteen on the test laptop took 943 ms where the others
took 51 to 82, and nothing recorded could say where the time went: the
claim's own trace covered that very window and recorded no event of it
(the lidfreeze study of 2026-12-26, its M2; block lidphases, roadmap
M22.466).

- **`lid` records the closing in a tracefs instance of its own**
  (`atomos-hardware-harness-closing`), beside the resume's, each with its
  own buffer of 4 MiB on each CPU, so that a busy closing can never cost
  the resume's split an event: `sched:sched_process_exec`, filtered in the kernel to
  systemd-sleep; `cgroup:cgroup_freeze` and `cgroup:cgroup_notify_frozen`;
  `sched:sched_switch` filtered to uninterruptible switches
  (`prev_state == 2`, the `D` the scheduler reports for an uninterruptible
  and a killable wait alike), with a `stacktrace` trigger of the same
  filter that records each such task's kernel stack; and the sleep's own
  steps, to find `suspend_enter`. `suspend` writes the sleep itself and
  records no closing. Where the kernel offers one of these events not, no
  closing is recorded and the record names the event; where the closing's
  instance cannot be made, set up or begun, it is taken away and the record
  says why: the resume is recorded all the same. Its frames are named by
  symbol alone (`sym-offset` and `sym-addr` off), and a frame the kernel
  could not name is said as an address, not by it. The wall clock is read
  for each instance's first mark after its buffer was emptied, which waits
  for every CPU to leave it. The closing's recording ends as soon as the
  harness runs again, before the resume's runs on.
- **Four phases, from the lid to the sleep's entry, without a gap:**
  `exec` to systemd-sleep's start (logind's answer, PID 1's job), `request`
  to PID 1's first freeze of a control group under `user.slice`
  (systemd-sleep's start and its call to PID 1), `freeze` to `user.slice`
  frozen, and `entry` to `suspend_enter`. A freeze counts only where PID 1
  wrote it: a user's manager freezes the groups delegated to it, and that
  is no step of the sleep. The phases sum to the lid-to-`suspend_enter`
  time and are measured as `closing-<phase>`; the lid's moment is tied to
  the trace's clock by the cycle's first mark, as the alarm is, and a lid
  before that mark leaves the closing unsplit. `closed-to-sleep` keeps its
  meaning, the lid to the harness's last look before the sleep, which also
  holds the file systems' sync and the processes' freeze after
  `suspend_enter`.
- **The sleep after its entry is measured too, whether or not the phases
  are:** `closing-suspend`, from `suspend_enter` begun to `machine_suspend`
  begun -- the file systems' sync, the processes' freeze, the devices'
  suspend. The four phases and it sum to the time from the lid to the
  machine's suspend, which holds `closed-to-sleep` and the steps after the
  harness's own freeze. The laptop's lid cycle of 2026-12-23, recorded
  before this amendment, took 489 ms there, 64 us of it the sync.
- **The sync is measured apart** within it (`closing-sync`,
  `sync_filesystems` begun to ended after `suspend_enter`, before
  `machine_suspend`), with what the kernel had not yet written
  just before the lid closed (`dirty-before-closing` and
  `writeback-before-closing`, `/proc/meminfo`'s `Dirty` and `Writeback`):
  QA's rounds M1 and M1b of 2026-12-26 found the slow closings to be that
  sync -- 0.254 and 0.868 s against 4 to 7 ms -- while the person's slice
  froze within 65 ms. `sync_on_suspend` stays on: data on the disk before
  sleeping is worth more than a second nobody sees, the session already
  frozen and the screen dark. The device the sync flushed is not recorded:
  the unwritten pages explain a slow sync.
- **No bound judges a closing yet:** its own part, from the lid to the
  person's slice frozen (`closed-to-frozen`, the first three phases), is
  measured and said; its bound comes with a measurement record of QA's
  rounds, which roadmap M22.466 owes, as every bound of this decision is
  measured on the laptop first (measurement 0184). Today's figures are
  `closed-to-sleep`'s: 50 to 92 ms for the fast closings over 29 lids, an
  upper bound of `closed-to-frozen`, not its measure. The sync gets no
  bound: it is the disk's and the person's own writes'.
- **Who held the freeze:** when PID 1 wrote the slice's own freeze, its
  last write -- the `freeze` phase before it is PID 1 writing, after it the
  tasks stopping; the last control group to freeze (the latest frozen
  under the slice that the kernel did not say frozen only because a member
  froze: an ancestor said in the same task right after its member, with no
  other event of that task between), the
  task in whose context the kernel said it frozen, and the tasks that went
  into an uninterruptible sleep in it from the lid to the slice frozen --
  by their group after the resume, or by being that task -- each with its
  count, when it last did, before or after the first write, and the stack
  of that sleep after the scheduler's own frames. The cgroup freezer wakes
  only an interruptible sleep, so such a task holds its group's freeze
  until its wait ends, whether it began before the freeze or within it.
- **Privacy:** a task is named by its program's file name only where the
  program lies under `/usr/` but not `/usr/local/`, the image's, and is
  seen from the machine's own root and mount namespace, not a container's
  or a `chroot`'s: the system's and the desktop's programs.
  Another is said as a program of the person's own, by its process; a
  task that ended as one that could not be named. The task's own name,
  which a script or a thread chooses, is not said. A control group's unit
  is said only where the image defines it (under `/usr/lib/systemd/`) or
  systemd and logind name it by a number (`user-1000.slice`,
  `session-c1.scope`, `init.scope`); another as a unit of the person's own.
  No command line and no window title is read.
- **Missing steps are named, never guessed:** a trace without one of the
  phases' steps leaves the phases unsplit and says which -- a sleep that
  freezes no session (`SYSTEMD_SLEEP_FREEZE_USER_SESSIONS` off) writes no
  freeze -- and the sleep after its entry is measured all the same; one
  without the entry leaves the whole closing unsplit. A kernel stack that
  is its CPU's first record in a trace that lost events -- its switch
  overwritten -- is passed over, and the loss said.
- **A slow closing keeps its trace:** over 200 ms by the looks -- the
  laptop's usual closings lay within 51 to 82 ms -- the whole trace is
  written to `/run/atomos-hardware-harness/lid-<the lid's wall-clock
  nanoseconds>.trace`, mode 0600, in the directory only root reads and the
  next boot empties; the record says where. It stays on the machine: the
  driver pulls no trace home. Unlike the record, the kept trace holds what
  the kernel wrote -- every task's own name and every control group's path
  -- for root alone to read there.
- `atomos-frametrace`'s line reader reads the kernel's stacks
  (`<stack trace>` and its ` => ` frames); the frame trace refuses them, as
  its recorder sets no such trigger.

## 2026-12-27: the lid says whether the disk was the cause

([decision 0400](0400-the-way-to-sleep-and-back-held-in-memory.md), block
sleepinmemory, roadmap M22.625; archreview-r73's R73-18, item 3.) A disk
may sleep inside itself where the kernel cannot see it: the test laptop's
USB SSD answered its first read after 45 idle minutes in about 880 ms. The
`lid` claim reads the system disk's statistics (`/sys/block/<disk>/stat`,
the kernel's `Documentation/block/stat.rst`) just before the lid closes and
again once the resume is recorded, and measures what was read between:
`system-disk-reads`, the reads completed, and `system-disk-read-time`, the
milliseconds they took together, and says both. The system disk is the
parent of the partition atomos-init names in `/run/systemd/volatile-root`,
the one the system was read from. With the way to sleep held in memory a
closing reads nothing; a slow closing with a read that took long is the
disk's, and one without a read is not. No bound judges them: they say the
cause, as the phases do.

And a platform that sleeps in S3 -- QEMU's, and a laptop whose firmware
does not idle in low power -- reports no time in its deepest state: the
kernel shows `/sys/power/suspend_stats/last_hw_sleep` only where the
firmware says it idles in low power (`ACPI_FADT_LOW_POWER_S0`). The `lid`
and `suspend` claims took the missing file for a failure and closed no lid;
they now say "not reported by the platform, whose firmware does not idle
in low power", measure no `deepest-state`, and hold the sleep to every
other bound, so that the lid runs in the QEMU test of decision 0400 as on
the test laptop.

## Amended 2026-12-26: the trend and the captures in the CI's own state

The controller is the CI's driver, and its state is the CI's own
directory, never atomos's: `$XDG_STATE_HOME/atomos/` is the state of
`atomos` itself, which keeps its journal key there and refuses a directory
of any mode but `0700` (decision 0101), and the CI's histories left it for
`$XDG_STATE_HOME/atomos-ci/` (roadmap M0.125). The trend and the private
archive follow them: `$XDG_STATE_HOME/atomos-ci/hardware/<machine>/
trend.jsonl` and `.../captures/`, in place of the `atomos/hardware/` the
trend and the two tiers above name. The state directory is found by the
one reading of the XDG base directories the driver and the product share
(`atomos-directories` since 0200's amendment of 2026-12-27: an absolute
`XDG_STATE_HOME`, else `.local/state` in an absolute `HOME`, else
refused), roadmap M0.296 and M22.621. A
trend kept in the former place is not moved (no compatibility before 1.0,
decision 0082).
## Amended 2026-12-26: a host name of the harness's own words ends a capture before it measures; a member that holds an identifier costs itself alone

The test laptop's round 9 (block capturewords, roadmap
[M22.457](../planning/roadmap.md)): `capture frames --cycles 100 --samples
100` ran whole, a quarter of an hour, and then refused its archive for a
host name in `capture/frames/touchpad-latency/record.json` -- the
touchpad claim's own sentence about "the laptop's own touchpad's
sampling", on a machine still named `laptop`. The check stays as it is:
a name of the machine never leaves it, in any member, in any case, and
neither a sentence nor a key of the harness's is exempted. What changes
is what a refusal costs, and when it is known.

- **A host name the harness writes itself is found before the first
  measurement.** The words the harness writes from its source -- its
  records' keys and verdicts' words, its members' names, the marks it
  writes into the kernel's trace, its claims' sentences -- have one
  definition: the program that runs, built from them. Before a topic reads
  anything, each host name of the machine is searched, as the check
  searches an archive, in the capture's record as it stands then -- its
  claim, its keys, what was gathered: the words it composes as it runs,
  `capture-power`, which its program holds only in pieces -- and in the
  program's own executable (`/proc/self/exe`); found in either, it ends
  the capture `failed`, nothing measured, saying that the name occurs in
  the harness's own program or in the capture's record -- a name the
  harness may write, not one it surely does -- and to name the machine by
  a name that is no word (as above); where the record itself holds the
  name, it says only that its evidence is withheld, and that. It is no
  second list and needs none kept: a word the harness gains is in it by
  being built. It may stop a capture whose archive would not have held the
  word -- the program holds more than one topic writes: its libraries'
  texts, its paths, its code -- and it misses a word composed later
  from pieces (a member's `trace-<n>`), which costs that member alone
  (below); it never passes one: what is written is held to the check
  whatever it found, and a program that cannot be read, or is not there,
  leaves the check to the end alone, said so. Host names alone: the person
  names the machine; the people's names and the networks' -- a
  neighbour's among them -- are no one's to rename for a capture, and the
  program holds the words of the paths it was built under.
- **A member that holds an identifier is withheld alone.** Each member is
  held to the check by its name and by its bytes; one in which an
  identifier occurs is left out, and the rest is written only where the
  archive they make passes the check in its every byte -- what straddles
  two members, or the tar's own fields. Otherwise nothing is written, as
  before, and so where every member held one. The record says each member
  withheld, by kind, place and form -- by name only where its name holds
  nothing of the machine -- counts them (`withheld-members`), and stays
  `recorded`, so that the controller pulls what was written. What the
  check does not catch (above) is unchanged, with one consequence: a
  member that holds an identifier only in a form the table does not list
  was kept out before whenever another member held one in a listed form,
  and is written now -- a coincidence the check never relied on. And the
  capture's own record is held whole as before: one that holds an
  identifier still leaves no archive.
- **Not done: the harness's own words told apart by where they stand.** A
  key or a verdict's word of a record the harness serialised could be
  exempted by its place in the typed record. It would not have saved the
  case above, a sentence, which this decision exempts never (a sentence
  carries members' names and paths); a host named as a key is found before
  the measurement anyway; and the exemption's places carried from the
  record's text into the tar's bytes, where the whole archive is searched,
  would be one more thing to get exactly right in the one check that must
  not be wrong.
## Amended 2026-12-25: a window resized at the display rate, driven as a person drives it

> **What now holds, 2026-12-28** (block sessionroad; the coordinator's
> ruling on its review, finding 1; the owner's D-20261227-1526-4, roadmap
> [M22.709](../planning/roadmap.md)): "tells no one where a window is"
> below no longer holds. The compositor tells the test agent each window's
> area and every configure the window acknowledged, by its observation.
> It tells this only on an image whose test layer lays the fitting `road`,
> and the laptop's image has none. So `files-resize` moves with the
> harness into atomos-testd on the lab image (block labagent). There it
> opens the folder through the session driver, and reads the window's
> place and its configures from the compositor. Until then the claim stays
> red on the test laptop, named so, and labagent ends that by 2027-01-31;
> the text below holds only for the harness as it stands.

Block resizehardware, roadmap [M22.398](../planning/roadmap.md) (the
coordinator's ruling on filesgrid's review, 2026-12-24): M22.394's window
test holds Files' grid at every pixel of a resize in software, its frame
times said and never bound; `files-resize` holds the same resize to the
laptop's panel and GPU, and `files-resize-reference` records GNOME Files
beside it.

**Nothing outside an app can set its scene, so the claim drives it as a
person does.** The person's session bus refuses root (`dbus-daemon`'s
policy admits the bus's own user alone), Files serves no
`org.freedesktop.FileManager1` (its porting record holds it for R14.2's
amendment), the compositor has no keyboard resize (its porting record,
D-23) and tells no one where a window is (M22.82), and C-PROCESS-2 grants
no transient unit outside the Console's host. So the claim types and
points:

- **Keys go only to a session in front and unlocked.** After the
  brief's half hour without input the session is locked (atomos-settingsd
  locks it at five minutes idle), and its lock screen would take the
  folder's name and Return for a password. Before its first key, and again
  once the folder is open -- the reference's operator may take minutes --
  the claim asks logind on the system bus where the compositor's session
  stands (`GetSessionByPID`, `Active`, the `LockedHint` the compositor
  sets): locked or behind another session the claim is unmet and types
  nothing; where logind does not say, it is invalid and types nothing.
  The brief's half hour without input is kept before the run -- the
  laptop's person is away -- and its operator unlocks the session just
  before asking each claim: the unlock ends the idle time, and the claim's
  own keys keep the session from locking again while it runs.
- **The folder** is laid out by the claim -- `filesgrid` in the home of
  the compositor's own user, 10,000 empty files of that user's -- and
  taken away by the names it gave them. The claim runs as root in a folder
  the person writes, so it works by names in folders it holds open, never
  by a path: the home reached beneath the root with no symbolic link
  followed and owned by the person, each file made new without following
  one and given by its own descriptor. A folder there already is no run's
  to touch, and the claim is unmet until it is taken away. Super, its name
  and Return open it through the overview's search, whose Files section
  finds it (decision 0262); the name is typed by keys that write it on
  QWERTY, QWERTZ and AZERTY alike. For the reference its operator opens
  it within five minutes, in GNOME Files 51 started as a client of the
  session from a throwaway root file system: a Debian root with GNOME
  Files unpacked in a folder of the laptop, entered as the person with
  the home, the session's runtime folder (its Wayland socket and session
  bus) and `/dev`, `/proc` and `/sys` bound in, and `nautilus
  ~/filesgrid` started there. Not a GNOME live medium: the reference is to
  run in the claim's own session, on the same compositor, panel and
  trace, and a live medium brings another compositor and no atomos
  session for the claim to find. Either way the claim waits for the
  folder's listing, heard by inotify (the folder opened and closed), never
  for a while: for Files it watches the folder only once its search's
  walks are over -- the search provider lists the folder as it walks the
  home for each query typed, each walk within its 400 ms budget under the
  shell's second -- just before Return, so the listing heard is the
  window's. The window is closed with Ctrl+W only once it was heard
  listed: before that the window in front may be the person's.
- **The window's left edge is put where the claim knows it**: Super+Left
  tiles the window, and Super held with the button pressed on its first
  column and the pointer taken to the middle of the screen shakes it
  loose -- floating under the pointer at the same share of its width,
  none, with its own size, as Mutter's drag has it. A placing pointer of
  absolute axes, each value a logical pixel of the space the compositor
  maps an absolute pointer onto (libinput's `(value - minimum) * width /
  (maximum - minimum + 1)`), presses in the client's resize border left of
  that edge and steps a pixel at a time. The logical space and the refresh
  are the panel's as the compositor says it at its start
  (`<connector>: ..., <width>x<height> at <hertz> Hz, scale <scale>`),
  read with the shipper's reader of the journal as `renderer` reads it.
- **The scene** is set by keys. Ctrl+2 shows the folder as a grid
  whichever view the person last chose -- Files' and GNOME Files' key for
  it -- and the grid's own keys, counted in items so that they reach the
  same item at any width, set the rest: Home, Right 4,999 times,
  Shift+Right four times, Ctrl+Left four times -- the 5,000th focused, it
  and the four after it selected.
- **One step a refresh, by the display's blanks.** A client lays out one
  size a frame; two steps between its frames would be one frame and a
  blank without one. Each step is sent a quarter of a refresh after a
  blank -- early in the refresh, with three quarters of it left for the
  compositor to pass the size on and the client to lay it out and commit
  before the next blank, and far from the blank, where a client's frame
  begins -- timed on the monotonic clock DRM stamps the blanks by from the
  latest blank in the trace recorded so far (`Tracefs::so_far`, which
  reads `trace` without consuming it) and waited for by an absolute timer;
  each is marked before it is sent, and a run whose step came more than an
  eighth of a refresh from that moment is invalid
  (`Invalidity::InputOffPhase`), the harness's timing and not the
  client's.
- **Each step shown by the next refresh.** Files holds only with no frame
  dropped and the first step's frame shown by the blank after it (its
  p95 within a refresh), tighter than the two refreshes the shell's
  animations are given (FL-22): a later step shown later than the first
  leaves a blank without a new frame, a dropped frame, so with none
  dropped every step was shown as soon as the first. A batch with the
  frames a refresh late fails by this bound alone, and its record says
  so. The resize runs from the middle
  of the screen to its left edge and back, so that the window ends as wide
  as it began and the size Files keeps for its next window is its own.
- **Every key and button held is let go on every way out**: the injector
  keeps what its keyboard and placing pointer hold and lets each go before
  it takes them away, whatever the claim's own script let go before.
- **What drew the frames** judges both, as it judges the latency claims:
  drawn in software they fail, with the renderer unknown a figure is
  invalid (`ON_A_GPU`).

**What it does not read.** The selection, the focus and the scroll
position are set by keys and not read back after the resize: the image
serves no accessibility bus (M22.39), and nothing else outside the app can
say them. The window test holds them at every width; the record says they
were not read. The first carrier that can read them is M22.39's bus; the
read-back and its unit test (a held selection broken) are M22.398's open
part until then.

**What it cannot tell apart.** A new frame is the primary plane's
(decision 0225); where the compositor draws the pointer into its frames
rather than on a cursor plane, each step's pointer motion draws a frame
whether Files laid the step out or not. The laptop's i915 shows the
pointer on its cursor plane; the trace cannot say which was used until
the recorder probes the cursor (M22.102).

**The widths.** The window widens from the size it opened at -- half the
screen -- to the screen's left edge and back, so that it ends as wide as
it began and the size Files keeps for its next window is the person's
own. The narrow widths, from R23.7's 360 to half the screen, where the
fewest columns hold the most rows laid out anew at each pixel, are not
resized on hardware yet: a sweep through them crosses the widths M22.397
has yet to admit (401 to 501, 601 to 641), where a step changes no size
and its blank would count as dropped. They are M22.398's open part, to
be swept -- to 360, then to the screen's edge, then back -- once M22.397
admits every width; the window test (M22.394) resizes them in software
meanwhile.

**Its time.** A run is a step a refresh across twice the half screen --
about 27 s at 1,536 logical pixels and 60 Hz, 64 s at 3,840 -- and the
reference waits up to five minutes for its operator. `cargo xtask
hardware run` gives a resize claim 70 s a run (`--samples`, ten where it
says nothing) and fifteen minutes besides, rather than the two seconds a
sample the latency claims' motions take; `--within` still says it alone.

## Amended 2026-12-25: an animation is judged over its own desktop's durations

Block overviewframes (roadmap M22.401). The `overview` and
`window-switcher` rows above say 250 ms and 100 ms: gnome-shell's
`ANIMATION_TIME` and `POPUP_FADE_OUT_TIME`. atomos's compositor takes the
desktop's one duration for both, 200 ms (decision 0257), and starts a
passage at the presentation of its own first frame. Judged over 250 ms, an
atomos overview's run counted the blanks after its passage had ended,
where nothing of it changes, as dropped frames unless a client happened to
draw there: on the GNOME comparison night (2026-12-25, ten windows) five
of a hundred passages lost a frame or fell short by one blank, and each
fits, by the arithmetic of its first frame, a frame lost within the 50 ms
after its passage's end -- consistent, not proven: their traces were not
kept, and the night's image showed first frames sooner than a refresh
after the trigger, which the headless tests of the line built on do not.
The switcher's 100 ms lay within its 200 ms fade, so its drops are drops.

The claims now judge each desktop by its own compositor's durations, from
a table of the desktops they know, each found by its compositor's program
among the machine's processes: atomos's, `atomos_motion`'s one duration,
read from that crate and never copied. A machine that runs no compositor
the table knows, or those of several, is not judged (`unmet`, said why,
nothing pressed): no animation is held to a duration its desktop was not
said to take. The record says the desktop, the duration and where it is
from.

**GNOME's row is open.** The GNOME baseline's harness (gnomebaseline,
committed as c75d75f017 on 2026-12-24, before this table) judges GNOME by
the `OVERVIEW` and `FADE` constants this block takes away, and owes no row.
Until the row is added, a GNOME machine is judged `unmet` ("0 run"), and
the GNOME comparison has no animation figures. The row and its test are
added on the rebase of this block onto gnomebaseline's line, whichever of
the two lands second: `Desktop { name: "GNOME", compositor:
session::GNOME_SHELL, overview: 250 ms, fade: 100 ms, source:
"gnome-shell's ANIMATION_TIME and POPUP_FADE_OUT_TIME (measurement 0337)",
start: run::Start::Trigger }` -- its start rule the trigger, until a
measurement says mutter's -- and `DESKTOPS` of two.

**Where a duration starts** is each desktop's rule, a field of its row
(`atomos-frametrace`'s `run::Start`). atomos's compositor starts a
passage at the presentation of its first frame, which shows the start and
changes nothing (Clutter's rule, M22.355), so its runs are judged from
the blank before the first new frame to the first blank at or after the
duration past it: the passage's last changed frame (the coordinator's
ruling of 2026-12-25 on this block's review, option b). A window from the
trigger left the passage's last blank or two unjudged wherever its first
frame came a refresh or two after the trigger -- a wider allowance in
effect --, and a frame dropped there now fails the claim (the judge's and
the harness's breakers). A first new frame a refresh late moves the end a
refresh later with it: the blank added after the passage counts as the
one dropped at its start, which no window judges. The claims' allowances
are unchanged: no dropped frame, the first within two refreshes at the
95th percentile.

The night's atomos overview records were judged over the wrong length;
their traces were not kept, so they are not judged again, and the
prepared laptop run, which keeps its traces, replaces them.

## Amended 2026-12-26: a device is played once the compositor said it took it

A kiosk's touchpad test (block testedtools) lost the first of its five
gestures once: the scroll of two fingers, played within 50 ms of the
compositor adding the touchpad, was not heard at all, and the pinch, the
hold and the two swipes after it were. The harness attached a device
when a compositor of the session held its event node open
(`/proc/<pid>/fd`, looked at every 20 ms), and played at once. Holding
the node is not having read it: logind opens the node for the
compositor (`TakeDevice`), hands it over, and only then does libevdev,
under libinput, read the device's state through it. A touch begun
between that open and that read is in the state libevdev reads, and its
beginning, queued on the node as well, is passed over as a second one
-- libevdev's "double tracking ID" -- so that libinput never hears the
touch begin, and the whole gesture is lost.

The cause was proven by forcing the order (2026-12-26): the harness
waited for the node's open by inotify, found logind holding it and no
compositor, and sent the scroll's first frame then, the compositor still
not holding it right after; the scroll was lost whole, and the four
gestures after it were heard, as in the failure.

- **The compositor says each device it takes**: an entry of the
  catalogue's `input-device-taken` (decision 0256), with the device's
  name (`ATOMOS_INPUT_NAME`) and event node (`ATOMOS_INPUT_NODE`) as its
  fields, said as libinput adds the device -- after the read -- and each
  time it adds one: plugged in, made, or taken again as the session
  comes back to the front. It said a device's first addition alone
  before, so that a device made anew on the node of one gone went
  unsaid.
- **The harness plays a device only once that entry is written** for
  the device's name and its node, by a process of the compositor's
  program (journald's `_EXE`). It listens from just before it makes the
  device: every entry the journal's files hold then is passed unread, and
  of what journald writes after, only what it received from then on by
  the boot's clock (`__MONOTONIC_TIMESTAMP`) counts -- so that neither a
  former device's word on the same node nor an entry journald copies
  from memory to the storage later is taken for it, and no wall clock
  set backwards loses it. It reads the machine's journal in this boot as
  the `renderer` claim does, through one reader of both directories
  (`journal_reader`), woken by inotify each time journald writes, for at most
  10 s, and attaches nothing when none came, saying why: no compositor
  said so (the claim unmet), or some of the journal, named, could not be
  read meanwhile (the device not attached, as each claim judges one). No pause, no longer wait, no quarantine of the test: the wait
  ends on the event that makes the device's input heard. It holds for
  every device the harness makes: the pointer and the touchpad of the
  latency, GPU and frame claims, the keyboard of the animation claims and
  the touchpad of the gestures. The look at the compositor's descriptors
  goes for atomos's compositor; for another desktop's it stays (amendment
  of 2026-12-27, below).
- **The latency claims measure no part of the wait.** It is the
  attaching's, made before the motions' recording starts; each measured
  interval runs from a motion's mark to its answer, as before.

## Amended 2026-12-27: the two sources of a device's taking, one wait

The coordinator's ruling of 2026-12-27 on the amendment above: the
claims that compare the two desktops drive GNOME's session as atomos's
(amendment of 2026-12-24), and GNOME's shell says no `input-device-taken`.
So the wait for a device has **two sources**, each named
(`injection::Source`), and **one function** waits (`injection::Session`):

- **atomos's compositor's journal entry** (`Source::Journal`), as the
  amendment of 2026-12-26 says it, where atomos's compositor runs the
  session -- and where no compositor a claim knows runs, so that such a
  session is said to have taken nothing;
- **another desktop's compositor holding the device's node open**
  (`Source::Descriptors`), its descriptors (`/proc/<pid>/fd`) looked at
  every 20 ms, as the amendment of 2026-12-24 has the injector wait, where
  a compositor a claim knows other than atomos's -- GNOME's shell -- runs
  the session and atomos's does not.

The source is chosen by the compositor that runs the session, read from
the processes' programs as every claim reads it (`session`), never by
waiting on one source before the other; both are bounded by the same 10 s,
and a session where neither says the device taken within it is the error
that says so: no compositor said it took the node within the bound, the
claim unmet.

## Amended 2026-12-27: an NVIDIA card no driver takes sleeps

atomos 1.0 drives no NVIDIA card ([decision
0407](0407-no-nvidia-graphics-in-atomos-1-0.md), D-20261227-1051): the
kernel refuses nouveau and nova, and a udev rule of every machine sets the
card's graphics function's `power/control` to `auto`, so that the kernel's
runtime power management lets the function no driver is bound to sleep and
the port above it go to D3cold, where the firmware gives the port the ACPI
power resources `_PR0` and `_PR3`.

- **`undriven-graphics` asks it of the machine** (roadmap M22.666): every
  PCI function of every NVIDIA card, read by atomos-hardware's one reader
  of the graphics cards -- the driver bound, `power/control`,
  `power/runtime_status` -- and the card's `power_state` with its port's
  and the port's ACPI `real_power_state`. It holds when no driver is
  bound to a graphics function, every function is suspended and every card
  whose port has ACPI power resources reads D3cold -- a port without them,
  a desktop tower's slot, cannot cut its card's power, which the claim says
  and does not ask; a machine with no NVIDIA card but the one the firmware
  booted on (`boot_vga`, which keeps the console's framebuffer and which
  the rule leaves on) leaves it unmet. Measured:
  `awake-functions` (the headline), `functions` and `cards-cut`.
- **Its breaker is the rule undone:** the kernel's own default `on` in
  `power/control`, which keeps every function active; the claim fails
  naming each function and the card's state.
- **No machine of the lab has an NVIDIA card yet.** QEMU gives no device a
  vendor of 0x10de but a host's own card passed through, so the claim is
  proven on sysfs trees laid out as the kernel writes them until a laptop
  with one is at hand. What QEMU can show is claimed there: the rule's
  file on every image a test boots
  (`hardening:graphics_device/nvidia_left_to_sleep`), and udev reading it
  without a fault while leaving the machine's own card as the kernel has
  it in the desktop machine's QEMU test (`udevadm verify`, `udevadm
  test`).

## Amended 2026-12-28: `gpu` and `renderer` hold the card alone

Block drawoncard2 ([decision 0293](0293-the-graphics-device-s-five-rules.md)'s
amendment of the same day): the compositor draws on the card logind hands
it, and on no render node beside it. The `gpu` claim, whose row above
said "through a render node or the card node alike", now holds that every
DRM node the compositor holds is a card's primary node, as well as its
render engine's growth; the row says so. The `renderer` claim reads the
compositor's entry `compositor-draws-on-the-gpu` (decision 0256), which
names the card `/dev/dri/card<n>` in its field `ATOMOS_COMPOSITOR_NODE`
where it named the render node `/dev/dri/renderD<n>`, and a GPU's
renderer named on any other node fails it; the entry
`compositor-render-node-failed`, which it read before, is no longer said,
as the compositor opens no render node.

## Amended 2026-12-26: the headless compositor's render node, asked by the controller

Block headlessnode's review (roadmap
[M22.467](../planning/roadmap.md), the coordinator's ruling of
2026-12-26): the node the headless compositor tells its clients -- its
render node, and `zwp_linux_dmabuf_v1` at version 5 with its feedback on
it -- is asserted by no gate, since no build machine has a render node,
so the laptop's runs claim it now. **One claim the controller asks
itself, as it asks the reboot**: `cargo xtask hardware headless --machine
<user@host>`. No program of the harness's starts another (§3), and the
controller starts the compositor as it starts the harness -- a transient
unit of root's whose output goes to files beside the harness's -- here of
`Type=notify` with a runtime directory of its own, so that `systemd-run`
returns once the compositor told systemd it serves, every line it said
before written. It reads the compositor's lines, takes the unit and its
files away, and judges them: **held** where the headless screen's line
names a render node, `/dev/dri/renderD<n>`, without a reason for telling
its clients none, and the DMA-BUF line serves version 5 sampled on the
DRM device 226:`<n>`, that node; **failed** where it names none -- a
software rasteriser, or a device without a node -- or serves another
device or none; **invalid** where the compositor did not say what draws
it. The record, `headless-node`, traces to R20.1, M22.467, M22.33 and
this decision, measures the node's minor number and the version served,
and is kept in the trend as every claim's is. On the test laptop's Iris
Xe it is expected to hold on `renderD128`, 226:128.

## Amended 2026-12-29: a clickpad's clicks

The owner's D-20261229-1128 (block secondaryclick, roadmap M22.739): the
compositor sets a clickpad's software button areas (decision 0116,
amended 2026-12-29), and a claim plays what a hand does with them on the
harness's touchpad, which has the buttonpad property and so is a clickpad
to libinput.

| Claim | What it asks | For |
| --- | --- | --- |
| `clicks` | the touchpad and the keyboard made and taken; a press of one finger in the pad's main area, a press at its lower right (inside libinput's right button area on the 100 by 66.7 mm pad), a tap of two fingers and of three, a press in the main area beside a thumb resting at the lower left, at the lower middle and at the lower right, and a press of two fingers in the main area -- each as a clickpad's driver frames it, the surface pressed and let up 100 ms apart, a tap's fingers lifted after 40 ms -- each left 500 ms, past libinput's release of a tap's button, so that a menu it opens is shown, then followed by Escape, which closes it, and 800 ms, past GTK's double click; `recorded`, its measure `clicks-played`, each click said with the button libinput makes of it, unmet where no touchpad could be attached | M22.739, REQ-COMPOSITOR-23: the desktop machine's QEMU test reads what Files and the Text Editor heard -- left, right, right, middle, left, middle, right, left -- and that each right one, and no other, opened a context menu; on the laptop, the same claim before the owner's own hand |

Like `gestures`, the claim judges nothing of what the session did: the
client's side is the test's, which asked it.
## Amended 2026-12-24: the apps' motions, and why their frames are not judged as the shell's

The owner (voice, 2026-12-23 ~07:50): the apps' animations are still a
little slow sometimes; everywhere they should be uniform and smooth
(roadmap M12.94). The claim `app-motion` above asks it of the machine's
own panel. Two choices differ from `overview` and `window-switcher`, and
measurement 0248 shows why:

- **An app's motion is counted between its first and its last new
  frame**, not over its whole duration. GTK draws only what changed, and
  the end of an eased motion -- a revealer's ease-out, a spring settling --
  moves less than a pixel a frame, so its last refreshes draw nothing
  (a bar's 250 ms reveal drew 167 to 217 ms of frames). The
  fluidity harness's rule, a frame at every blank of the duration, holds
  the compositor's motions, which draw every frame; held to an app's it
  fails motions a person sees as whole. A stillness of six refreshes or
  more ends the motion only past its duration and two refreshes; a
  frame within them after one is the motion's own, and the stillness a
  freeze whose blanks are dropped. A change that draws less than half
  its duration was not animated, and fails.
- **The app is started anew, not raised.** The compositor focuses a window
  only for the person's input or when it is first shown, and the harness
  is a program in the background; a restart through the person's own
  service manager gives a window in front, on its first view. It is that
  manager's `RestartUnit` of the app's own unit, asked as `app-memory`
  asks the manager its starts (the harness's one client of it,
  `manager.rs`): as root on its private socket, which admits root, the
  job waited for by its `JobRemoved` signal, never by polling the unit.

## Amended 2026-12-24: the claims that act in a person's session

The claims that press keys, move the pointer or start the apps --
`gpu`, `pointer-latency`, `touchpad-latency`, `overview`,
`window-switcher`, `app-motion`, `click-after-drag`, `lid`, and `capture
frames`, which runs them -- act in the session of whoever is at the
machine. The coordinator's rulings of 2026-12-24 10:05 hold them so:

- **Test machines alone, by the machine's own mark.** `app-motion`,
  `click-after-drag` and `capture frames` start the person's apps anew,
  which loses whatever is unsaved in them. They run only on a machine
  carrying the file `/var/lib/atomos-hardware-harness/test-machine`,
  which its keeper lays and a reboot keeps: unmet elsewhere, unasked.
  `cargo xtask hardware` looks for the same file over SSH before it
  copies the program, and refuses the run (status 2) where it is not
  there. The refusal is the machine's, not a flag the caller sets: a
  flag is forgotten or copied into a script, a file on the machine is
  where the machine is.
- **A quiet seat first.** A claim that acts in the session waits until no
  person's input came from any input device for 30 minutes, the
  devices' event nodes opened read-only and watched by `poll` (an
  event, never a look at a counter); input within them makes the claim
  unmet, naming the device. The harness's own uinput devices are no
  person's: a device of its vendor on the virtual bus is passed over.
  Only input counts: a device whose node hangs up went away, and is
  watched no more. The controller adds the 30 minutes to the claim's
  time, named or sized. The claims added since that inject input too --
  `cursor-plane`, `gestures`, `clicks`, `files-resize`,
  `files-resize-reference`, `idle-lit`, `idle-blanked`, `typing`,
  `scrolling` and `capture gestures` -- are not held to the quiet seat: some are asked by the
  desktop machine's QEMU tests, which would wait its 30 minutes each
  time. Whether they are is open, the coordinator's (block appmotion's
  report of 2026-12-30).
- **Nothing left held.** Every key and button a virtual device holds is
  let go as the device is taken away, the finger lifted first -- when the
  claim ends, when it fails and drops the machine unasked, and when the
  program is stopped by `SIGTERM`, `SIGINT` or `SIGHUP`, whose one thread
  does every undo still registered and ends the program as a shell says
  a signal ended it (128 and the signal's number). The machine's devices
  and what they hold are kept behind one lock, which the signal's thread
  takes too, and one way lets them go for all three (`injection.rs`). `SIGKILL` leaves only the kernel's
  release of a removed device. A run that failed at 00:49 the same day
  left the laptop's apps taking no clicks; whatever its cause there
  (block pointergrab proved it the compositor's), a harness that leaves
  nothing held is never one.
- **The person's settings left alone; the blink told apart by time.** A
  focused text's caret blinks, and a claim counting an app's frames
  counts its frames as the motion's (five of measurement 0248's dialogs
  went on drawing for 583 to 916 ms). The harness writes none of the
  person's settings: writing their `cursor-blink` on their session bus,
  which admits them alone, needs a program run as them or an unsafe change
  of user, and each needs a grant the owner gives (CONTRIBUTING §3 and
  §15; D-20261223-0809-4), which the coordinator's ruling of 2026-12-24
  18:30 asks for none of. `app-motion` and `click-after-drag` tell the
  blink's frames from the motion's by GTK's own rule instead (GTK 4.18.6,
  `gtktext.c` and `gtktextview.c`: `blink_cb`, `blink_alpha`): a cycle of
  `gtk-cursor-blink-time`, 1,200 ms by default, in which only the two
  fades draw, each a quarter cycle long, one every half cycle. The
  kernel's trace says when frames were latched, not what they repainted,
  so the rule is told by time: a burst of new frames no longer than a
  fade, whose end lies whole half cycles from another burst's end, is a
  fade; a longer burst so placed is a motion a fade joined, its last
  quarter cycle the fade's. A frame in a fade is neither a motion's nor a
  click's answer. A run whose first new frame lies in one has no first
  frame judged, one whose motion reaches a fade within its duration has
  no length judged, and a click run whose every frame after the click
  lies in fades is not counted -- each said, and counted as
  `blinked-runs`. A step that keeps nothing judged is not judged: invalid,
  never held or failed by a blink. Each step records a whole blink cycle
  past its duration, so that a fade that joins a motion's end has its
  next fade in the trace to prove it. What it cannot tell: a person whose
  blink time is not GTK's default, whose fades the rule does not find.

## Amended 2026-12-30: the desktop's energy under a person's work

The study energywhole (2026-12-29, the owner's one energy management
across kernel, power service, compositor, toolkit and apps) measured the
laptop at rest and found what the claims did not read; its brief
energyworkloads (roadmap M22.750) adds two claims and one reader:

- **Every power counter the machine keeps, read in one place**
  (`power_counters`), at the start and the end of every claim that
  measures a span of the machine's time -- `power`, `idle-lit`,
  `idle-blanked`, `typing`, `scrolling` -- outside the package's span at
  both ends: every RAPL zone's power but the package's own, which
  `package-power` says (the package's parts, `psys`; a zone wraps once at
  most between two readings, some 262 kJ, more than an hour of a laptop's
  platform at 50 W), each processor idle state's residency and entries,
  the firmware's low-power idle, S0ix and its substates and the package
  C-states' residency as Intel's PMC counts them (debugfs `pmc_core`, in
  microseconds), each PCI and USB device's runtime suspend, the GPU's RC6
  (each GT's where the card has them, else the card's). Each is a counter
  the kernel keeps without waking anything to read it but the GPU's RC6:
  i915 reads it with the GPU awake, which then stays up for its device's
  autosuspend delay. So the counters are read before the settling that
  opens the span, and that settling outlasts the longest delay of a card
  whose RC6 is read, as its device's `power/autosuspend_delay_ms` says it
  (a second more); where that file cannot be read, the run is `invalid`
  and says which. The display engine's own files hold the GPU awake to
  answer them too, and what they say -- PSR's, FBC's, the DMC's state and
  DC counts -- is read once, after the run's last figure and the frame
  recorder's stop, and said as text. A counter read at one end only, or
  one that went back, is named and never said as a figure.
- **A person's own input told apart** (`seat`): the virtual devices raise
  no interrupt, a hand on the machine does -- the PS/2 controller's lines,
  an I2C HID device's line, the requests of a USB device with a boot
  keyboard's or mouse's interface (not a UPS's or a sensor hub's, whose
  reports come by themselves) -- so a workload run in which one moved, or
  whose sources could not be counted, is `invalid`, the source named.
- **A run that may have slept is `invalid`** -- `idle-lit` and
  `idle-blanked` as well as the workloads: where the kernel's count of
  suspends cannot be read at either end, whether the machine slept is
  not known, and a run that may have slept says nothing of the machine
  awake. Before, such a run was `recorded` with the gap said. The
  coordinator kept this on 2026-12-30, on the block's review: every
  claim that measures a span judges sleep one way.

| Claim | What it asks | For |
| --- | --- | --- |
| `typing`, `scrolling` | the desktop's energy under a person's work, measured as a lit rest is (the backlight at 500 per mille, the same readings and accounts) with the frames the display latched new between the span's two marks in the kernel's frame recorder (`frametrace span open` and `close`, the blanks as delivered), a minute's worth of them: `typing` plays prose into the text editor on an empty scratch file of the person's home, a key every 300 +- 120 ms and 1.5 to 3 s after a sentence, the rhythm drawn from a fixed seed, through the virtual keyboard, the session's standing asked before each sentence and each Return; `scrolling` plays a scroll of two fingers every 3 s on the virtual touchpad -- down, 40 frames of 1 mm at 100 Hz, lifted while moving, so that the kinetic tail runs -- in Files over a scratch folder of 5,000 files, the pointer on the window's middle, the folder in the view the person last chose (no setting of the person's changed), the session's standing asked every five scrolls; each scratch opened by the overview's search as `files-resize`'s folder is (Escape closing the overview where nothing opened), closed (the file saved first) and taken away; the frame recorder started before the readings and stopped after them, its buffer sized to the run; `--seconds` (300); the conditions recorded at both ends -- the power profile atomos-power says in force with what it says degraded and each of its settings that did not take (its `GetState`; the settings are atomos-power's alone to read, decision 0202), the kernel's release, each mains supply's `online`; `invalid` where a person's own input came or could not be counted (the PS/2 controller's and an I2C HID device's interrupts, a boot keyboard's or mouse's USB requests), the display was dark at the end or its backlight changed, the machine slept or its suspends could not be counted, a condition changed or the power profile in force was not known at either end, the session was locked or left, the workload stopped short or played nothing, or `typing`'s saved file holds another count of characters than the keys typed; `recorded`, with no bound: steps of the CI on any machine of the lab, their function tested in QEMU, an absolute figure counted only once kernel, base and toolkit have landed (the coordinator's measuring order of 2026-12-30, on the owner's words), a bound from then on the trend store's (decision 0343) (added 2026-12-30, energyworkloads) | SP-20, SP-11, M22.33, M22.750 |

The study's probe, which played typing by evdev writes into the built-in
keyboard's node and scrolling as Down-key bursts, was a throw-away and is
not shipped: these claims play through the harness's own virtual devices,
whose keys and fingers are let go on every way out, and scroll as a
touchpad does. Until labagent moves them with the rest into atomos-testd
(decision 0414), they stand here.

## Amended 2026-12-31: tier 4's topics, the series on battery, and the identifiers widened first

The decemberplan's tier 4 (#2, #3, #20, #21) and tier 3's #11, and a
topic that holds files made on the machine by other means to the check
(the coordinator's ruling of 2026-12-31 on the battery run), on the
same claim kind, the same check and the same two tiers (block
laptopcapture3, roadmap [M22.795](../planning/roadmap.md)); like every
capture of this decision, they move into atomos-testd with the rest
([decision 0414](0414-one-system-for-testing-measuring-and-debugging.md))
and are built here because the test laptop goes on 2027-01-02, before
that move:

| Topic | What it records | For |
| --- | --- | --- |
| `smbios` | the firmware's SMBIOS table whole (`/sys/firmware/dmi/tables/DMI`) and its entry point, the table scrubbed through the check -- the system's UUID and every serial and asset tag the check gathers from it, lengths kept so that it still splits into its structures (`atomos_hardware::smbios::structures`), and every field the standard says identifies the machine written over by its place whatever its length -- each serial and asset tag the check gathers, the system's UUID, a portable battery's date of make (7.23, 06h) and its serial number and date in the Smart Battery Data Specification's form (10h, 12h, a word each, too short to search for) -- a table that does not split is not kept; a vendor's own structure (type 128 and on) kept as written | QEMU's `-smbios file=` with the machine's structures; M17.3's firmware inventory fixture |
| `acpi` | every table of `/sys/firmware/acpi/tables`, its `data` and its `dynamic`, whole and held to the check -- a table's checksum covers its every byte, so one that holds an identifier is withheld alone, never written over; **MSDM left out by name**: a file named `MSDM` (or `MSDM` and a number) is never opened, and a table whose own signature is `MSDM` under another name is not kept | the machine described offline: its devices, flags and low-power states |
| `boot` | what `systemd-analyze` says of the boot -- `time`, `blame` and the `critical-chain` of the default target, of every persistent timer and of `atomos-fstrim.timer` -- computed as it computes them from the system manager's own timestamps, asked as root on its private socket (`ListUnits`, each unit's four activation timestamps and `After`, each timer's `Persistent`), every unit's raw times beside; the kernel's log from its first record to `mem_init`'s `Memory:` line and its `mem auto-init:` line, `/proc/cmdline` and `/proc/meminfo`; every member scrubbed, since a device unit's name holds a partition's UUID | the persistent timers' order after the records' dataset (decision 0094's note); `init_on_free=1`'s cost on real hardware (measurement 0208) |
| `journal` | one whole boot's journal -- every entry of this boot from both places journald keeps it, read by the journal's one reader -- in systemd's journal export format, written by the format's one writer, atomos-journal-export's, scrubbed (a journal holds host and user names, addresses, the machine's and the boot's ids), its journal's sequence id (`__SEQNUM_ID`, which journald carries from file to file across boots) written over with noughts, at most 64 MiB of whole entries | the seal's, the opener's and the keyring's lines of a real boot (roadmap B3-629, B7-25) |
| `discharge` | for `--seconds` (60 by default), ten samples a second timed from the first by the boot's monotonic clock, which no step of the wall clock bends, each RAPL counter and each battery's energy or charge, power or current, voltage, capacity and status, a line each, each RAPL counter's range said so that a wrap is undone offline; unmet on mains -- unplugging it is a person's act | the battery case's offline replay (M22.73) and SP-20's baseline |
| `kept` | the files laid as root directly in `/run/atomos-hardware-harness-kept` -- made on the machine by other means: a run's snapshots and counts, a guard's journal, a capture taken by hand --, each a member as it is, kept or withheld whole by the check and never scrubbed by hand, the record naming each one withheld and the kind found in it; unmet where none is laid | the battery run's kept files (the coordinator's ruling of 2026-12-31 on the run of 2027-01-01), each through the check before it is archived or committed |

**A host name that is a common word is not searched** (the coordinator's
ruling of 2026-12-31, after the test laptop -- named `laptop` -- refused
its first `smbios` and `acpi` runs before measuring): a host name that
occurs as a whole word -- no letter or digit beside it, as text or as
UTF-16 -- in the harness's own program or in the capture's record before
anything is measured is a word any program writes, and identifies
nobody; one found only inside a longer word, one shorter than the
check's shortest pattern, or one that is or holds a person's account
name, is not. It is left out of the search, and the record says "the host name
is a common word, not searched", with the form it was found in, never
the name. Until then such a name ended the capture, and the machine was
to be renamed. Every other identifier -- serials, UUIDs, MACs, the
people's names, the machine id, network names -- is searched as before,
even where the program holds it, and a host name that is no word
(`nick-tp14`) is searched and refuses what holds it. The tests are in
`capture::tests`: a common name is captured with the note, a name inside
a longer word and a person's are searched, a real name is withheld, and a
serial the program holds is still withheld. `capture kept` says the files
laid by their number and count, never their names, and reads regular
files alone, of 64 MiB at most.

**The check widened before any of them** (findings B4-228 and the tier-4
note of 2026-12-23): it now gathers each link's permanent hardware
address (`IFLA_PERM_ADDRESS`, which a randomised or bonded address hides)
and the neighbours of both IP families with their hardware addresses and
IPv6 addresses -- both from the kernel's route family, read by the one
reading of netlink (decision 0312), in place of `/proc/net/arp`, which
named the IPv4 neighbours alone; the interface identifier of each IPv6
link-local address, the machine's own and its neighbours', which stable
privacy addressing (RFC 7217) makes of no MAC; every serial number and
asset tag of the SMBIOS table -- the processors', the memory modules', the
batteries', the power supplies' --, which `/sys/class/dmi/id` does not
show, and the system's UUID as the table holds it; the processor's protected inventory number (`topology/ppin`, a kind
of its own); and NetworkManager's saved connections -- each one's name and
UUID (a kind of its own), its Wi-Fi network's name, the access points it
has seen and the addresses it binds or clones, read by the one reader of
key files -- but a name that is a link's own or the one NetworkManager
gives a wired connection by itself, which name nothing of the machine. A
profile not read is said by its number among its directory's, since its
file is named for its connection. And it searches one form more: every
text form with a dash as systemd escapes it in a unit's name
(`dev-disk-by\x2dpartuuid-9c1e2d3f\x2d01.device`), its scrub keeping the
escapes so that the name still reads. Each kind and the form have their
breakers in `capture::tests` and `capture::privacy::tests`, the route
family's through a network of the test's own in
`capture::identifiers::tests`.

**What these do not catch.** A vendor's SMBIOS structure or an ACPI table
holding an identifier the check does not gather from anywhere else; a
journal line holding one in a form the table does not list. A raw
pattern of four bytes or more that happened to straddle an export
field's length would be written over with it; none of the forms the
check searches is that short and that likely. A portable battery whose
serial SMBIOS holds only as Smart Battery Data's two-byte number (type
22, offset 0x10) is not searched: two bytes are found by chance in any
table. The test laptop's is such a battery -- the kernel shows its
serial as that number and the battery's date, and the first `smbios`
capture of 2026-12-31 kept the word, found by hand as item 4's fixture
was read (2027-01-02). So, by the coordinator's word of that day, every
identifier a table can carry that no search finds is written over by its
place, the whole set derived from the standards: of SMBIOS (DSP0134
3.7.0), every serial number and asset tag of the system, board, chassis,
processors, memory modules, batteries and power supplies whatever its
length, the system's UUID, a battery's date of make (7.23, 06h) and its
SBDS serial number and date (10h, 12h, a word each) -- `capture smbios`,
which keeps no table that does not split into its structures; of an
EDID (E-EDID 1.4), the serial number, each serial-number descriptor and
the week of make -- the year, a model's, kept, as is a week that says
the year is the model's -- by the one reader's scrub (`capture
display`), which keeps no EDID with a DisplayID extension, whose own
product block carries a serial and a date; of a battery in the kernel's
power class, its serial number and date of make (`serial_number`,
`manufacture_year`, `_month`, `_day`), whose `uevent` lines `capture
power` leaves out by name. And of the TPM's two logs (`capture tpm`),
every digest of an event whose data held an identifier -- the firmware's
GPT event and a boot entry's device path, systemd's machine id and file
systems, a record of systemd's judged by the string it measured alone --,
every digest of a firmware event over tables its data only points to
(`EV_EFI_HANDOFF_TABLES`, `_TABLES2`, `EV_TABLE_OF_DEVICES`: SMBIOS's
among them, with its serials), and every PCR such an event extended, in
every bank: PCR 15,
which systemd extends by the machine id and the root file system's UUID,
is the same on every boot of the one machine, and so names it. Each is
written over with noughts by its place, the events found by the logs'
one readers; the record keeps whether the PCR was nought and how many
extends the logs gave it, and a log that held an identifier and does
not read is not kept, every PCR then written over. This ends the
coordinator's acceptance of 2026-12-23, which kept those digests in the
private archive. Not written over: the digests of the kernel's
command line and initrd the stub measures by a tag alone (PCRs 9 and
11), since atomos's command line is its signed UKI's, the same on every
machine of an image. A Management Controller Host Interface
(SMBIOS type 42, 7.43), whose protocol records may carry a Redfish
service's UUID, is not written over by place: no machine the harness
has met has one, and its records are a protocol's own. ACPI's tables
carry no such field by the standard: MSDM's product key is left out by its name, and what a
vendor's AML or an OEM string (SMBIOS type 11) holds stays what the
search finds or does not. A link-local neighbour whose interface identifier's upper half is
nought (`fe80::1`, a router numbered by hand) is no identifier, and a
saved connection's name or an SMBIOS serial of fewer than four bytes --
`lan`, a firmware's `0` -- is left out, as text all of one character
(`00000000`) is: none of them names one machine.
