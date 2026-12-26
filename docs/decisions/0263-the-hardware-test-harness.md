# 0263 -- The hardware test harness: a program copied to the machine, a controller in the CI folder

**Date:** 2026-12-22 · **Status:** amended; accepted (the builder's, under the
owner's "the laptop is entirely yours; test, test, test", voice 2026-12-22,
and Q-586: the test laptop runs the hardware tests by itself) ·
**Paragraphs:** §3, §5, §5d rule 3, §7, §10, §15.15 · **Roadmap:**
[M22.33](../planning/roadmap.md), M22.102 ·
**Measurement:** [0184](../measurements/0184-the-test-laptop-s-hardware-claims.md) ·
**Amended by:** [0343](0343-the-statistics-of-every-measurement.md): the
verdict `undecided`, a latency claim's run whose samples did not decide its
budget, its runs on a machine and image combined by `cargo xtask hardware`

> **Amended 2026-12-23** by [decision
> 0256](0256-one-standard-of-logging-and-diagnosis.md) (the diagnostics
> block), as "Into the diagnostics standard" below foresaw: each record's
> entry is the catalogue's message `hardware-claim` (its identifier
> unchanged), encoded by atomos-journal's one encoder with the place in
> the source that said it, its fields as below and the record whole; the
> harness still sends it itself, so that a failed send is said to the
> controller.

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
  unwinder) and Debian's liblzma and libzstd, which journald's compressed
  fields need and dpkg itself pre-depends on: its tests hold that list, so
  the one file runs on any Debian 13 machine, and on the desktop's image,
  which has no dpkg but both libraries (amended 2026-12-23, below).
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
| `gpu` | the render engine's time of the session's compositor's DRM client grows while it draws (the driver's engine by name: i915 `render`, xe `rcs` cycles, amdgpu `gfx`, ...), through a render node or the card node alike -- the laptop's hand fix gives it `card0` alone | R22.57, M22.33 |
| `renderer` | the lines each running compositor wrote to the journal in this boot, read by its process and the boot's id with the shipper's reader of the format (decision 0095): held where each says its renderer on a render node (`draws with ... on /dev/dri/renderD...`) and Mesa says nothing of a shader cache; any line of Mesa's about one fails it, as does a render node that failed the compositor; a compositor drawn by the processor leaves it unmet, answered on a machine with a GPU, never held | M22.285, R22.57, measurement 0237 |
| `cursor-plane` | the virtual pointer moved so that it shows, then each cursor plane i915 says shown in `i915_display_info` (debugfs, read-only) held to 64x64 pixels, the smallest size its planes recommend, which holds the ordinary pointer up to scale 8/3 -- a plane of 256x256 cost the lit, idle laptop 267 to 277 mW (measurement 0391); a pointer of the accessibility sizes takes a larger plane on purpose; no plane shown is unmet | M22.419 |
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
| `power` | every file of the directories `atomos-power` reads its settings in -- the frequency policies and their driver's, each processor's power directory, the firmware's ACPI directory without its tables, a ThinkPad firmware's `thinkpad_acpi` -- copied whole, so that no source but `atomos-power` names a setting's file (decision 0202); the thermal zones and trips, the cooling devices, RAPL's zones and limits, the backlights; a supply's serial never | `atomos-power`'s laptop fixture (M12.48, M12.50) |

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
name or bytes or in the archive's own bytes; and every record the
capture says, whatever its verdict, is held to the same check before it
leaves: one that would name an identifier -- a refused member named for
a Bluetooth mouse's address, an unread userdb record named for its
person -- says only that its evidence was withheld. **It fails closed**:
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

## Amended 2026-12-24: the media claims, a second program

Block conversionlaptop, roadmap [M22.224](../planning/roadmap.md): the
conversion plan (convertdesign §10 item 6 and §11) needs
the test laptop's answer to what no build machine has -- the graphics
card's encoders against the processor's, the size estimator's error and
time with GStreamer's own elements rather than FFmpeg's, HDR phone videos
and the card's tone mapping, and the compositor's frames while a 4K
software encode runs (R22.12). Those claims build GStreamer graphs, and
the harness links the C library alone (a test holds it to that), so that
a machine is asked its plain claims with nothing loaded it does not need.

**A second program, not a second harness.** `atomos-media-harness` is
built on a build machine as the first is, copied by `cargo xtask
hardware run` beside it -- `/run/atomos-hardware-harness/
atomos-media-harness` -- and started the same way, as a transient unit of
root's. It answers with the first program's record, journal entry and
statuses, by the first program's own library (`atomos-hardware-harness`
is its dependency), so that the controller, the trend and the dashboard
read both alike; the overview of its `encode-fluidity` claim is the
first program's `overview` claim run in it. The controller tells the two
apart by the claim: `encoding`, `hdr` and `encode-fluidity` go to the
media program, which reads its clips from `--corpus <directory of the
machine's>` -- `sdr/` and `hdr/` beneath it -- and is given four hours
where `--within` says nothing. The clips are never part of the
repository: the open movies are fetched by whoever runs the claim, and a
phone's videos are a person's own.

**The graphs are built in the program,** each element by its factory
name, as the catalogue names them (convertdesign §8.2 and §8.3) --
never a launch line parsed -- and each run's processor time is the
scheduler's count, its energy RAPL's package counter; a figure that
cannot be read is left out and said, never recorded as 0. It links
`gstreamer` and `gstreamer-video`, which CONTRIBUTING §14 keeps to the
desktop's crates and the bindings: this program, which no image ships and
which runs no future of its own, is the one exception, named there and in
the owner table's reason.

**XPSNR is the quality measure** (convertdesign §11): GStreamer has no
VMAF element in Debian 13, and its `avvideocompare` says SSIM and PSNR
alone. The program computes XPSNR itself, written from the published
papers alone (the ITU Journal paper of 2020 and the JVET documents it
cites) without reading any implementation: FFmpeg's `vf_xpsnr.c` is
LGPL and this crate Apache-2.0, so no line comes from it. FFmpeg 7.1.6's
printed figures are the test oracle only -- data, not code -- matched to
four places on six geometries; where the papers leave a point open or
the figures depart from them, the module's documentation names each.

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
