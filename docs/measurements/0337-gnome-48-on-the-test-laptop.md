# 0337 -- GNOME 48 on the test laptop, measured once and frozen

**Date:** 2026-12-24
**Question:** What do Debian 13's GNOME 48 and atomos's desktop spend on the test laptop -- battery, processor, wakeups, memory, frames and latency -- in the same workloads, read by the same harness, and is atomos better, equal within noise or worse, figure by figure?
**Answer:** **Not measured yet.** This record fixes the method and the verdict rule before the first run, as the owner's order asks ("decided before the first run"); GNOME's numbers are QA's run on the laptop before 2026-12-31, and they are written here, frozen, when they are taken. Until a row of the comparison below says "better", no text of atomos claims to be better than GNOME.

---

## Why, and what is compared

The owner, on a call of 2026-12-24 at about 05:40: atomos's compositor and shell must be better than GNOME -- more stable, safer, and above all faster and more efficient: less battery, less processor, less memory, faster in use -- and Wayland's screen sharing, recording and screenshots fully stable and compatible. M22.33 asked for "battery against GNOME 48 measured once and frozen"; the test laptop is ours until 2026-12-31, so GNOME is measured on it then or never on this hardware.

What is compared is each desktop **as a person gets it**: Debian 13's GNOME 48 on Wayland as tasksel installs it (`task-gnome-desktop` with its recommends, GDM), against atomos's desktop image of the day. The kernel is the one control: the GNOME system is assembled from the same Debian snapshot as the atomos image, with the same kernel package and the same firmware packages. Everything above the kernel -- services, power management, the session -- is each desktop's own.

## The machine and how GNOME starts

The test laptop (measurement 0184: HP EliteBook 650 G10, Core i5-1345U, Intel Xe, eDP 1920x1080 at 60 Hz). The start was rehearsed on a build VM in QEMU with OVMF, systemd-boot and the laptop's layout (a USB disk with the ESP and a btrfs work partition, an NVMe disk): the guard refused a wrong disk model, a missing work partition and a work partition whose btrfs held a log tree; GNOME started once by the one-shot variable, its NVMe disk with every partition and its work partition read-only at the block device, a write to each refused, the session on Wayland, the TPM's units masked; a plain restart started the default entry; both disks' hashes unchanged. GNOME starts once through a Type #1 entry on the USB disk's own ESP and systemd-boot's one-shot variable (`systemctl reboot --boot-loader-entry=`), the same the desktop rounds use; its root is a squashfs file in `/srv/work`, read read-only; the initramfs sets nvme0n1 with every partition and sda2 read-only at the block device before anything mounts, and stops the start if it cannot, or if either is not the disk it is known by, or if sda2's file system holds a log tree. No firmware entry is written, nothing of the TPM is asked, Secure Boot stays as it is, and the next restart starts atomos by itself (the coordinator's ruling of 2026-12-24 on the lane's plan, Option A).

Departures from Debian's defaults in the GNOME system, each for safety or control alone: the TPM's units masked; `/run` remounted executable at the start (Debian's initramfs mounts it `noexec`, and the harness runs from `/run` on both desktops, as on atomos); GDM's automatic login of the person; an SSH server with a host key of its own for the controller (atomos's machine runs one too); for the lit idle alone, GNOME's dimming and blanking turned off (`idle-delay 0`, `idle-dim false`), since GNOME blanks after five minutes by default and no ten lit minutes would exist; and for every idle workload, on both desktops, the suspend at idle turned off (GNOME's `sleep-inactive-ac-type` and `sleep-inactive-battery-type` set to `nothing`; atomos's where it has one), since a run the machine slept in is invalid -- the claims compare the kernel's count of suspends at both ends and say it.

## The workloads

The same steps on both desktops, each a claim of the hardware harness ([decision 0263](../decisions/0263-the-hardware-test-harness.md)), its input through uinput and its figures from the kernel's files alone:

| Workload | Steps | Runs a desktop | Claim |
| --- | --- | --- | --- |
| idle lit | settled 5 min after login; one pointer motion through uinput, the person's last touch, and 10 s for it to settle; the backlight -- the firmware's, else the platform's, else a raw one -- at 500 per mille; then 10 min alone, the display looked at once a minute by the DRM core's atomic state and lit at every look; the backlight unchanged at the end | 5 | `idle-lit` |
| idle blanked | the same touch; the desktop's own blanking waited for, at most 10 min (twice GNOME's default); then 10 min, blanked at every look | 5 | `idle-blanked` |
| overview | Super pressed and let go, ten runs a record | 10 records | `overview` |
| window switcher | Alt+Tab, Alt held and let go, ten runs a record | 10 records | `window-switcher` |
| attack surface | a snapshot of the idle session | 1 | `attack-surface` |
| drag, resize, scroll, app start cold and warm, key to glyph, video 1080p60, two-hour mixed run | the plan's steps (roadmap M22.353) | the plan's | not built yet |

## The figures, and how each is read

| Figure | Read from | Bias, or why it is left out |
| --- | --- | --- |
| package power | RAPL `intel-rapl:0`'s counter | none: the same counter |
| battery drain and power | `power_supply/BAT0` | measured only on battery: the charger is unplugged by a person, or the figure is unmet |
| interrupts a second | `/proc/interrupts` | none |
| processor time an hour, by partition | each control group's `cpu.stat` `usage_usec` (cgroup v2), which counts a process that started and ended within the run too: the session its people's slices, the system every top-level group less them and the harness's own -- a login's slice that ended within the run stays in its parent's, so a person who logged out within the run would count to the system (no person logs out in a measured run: both images log their one person in at power-on); the kernel's threads by their `/proc/<pid>/stat` user and system time; an hour of the time between the two readings of the processes | none: the same account on both |
| wakeups an hour, by partition | each thread's voluntary context switches (`/proc/<pid>/task/<tid>/status`), a thread known by its id and start | a thread that ends during a run takes its own count with it, on both alike |
| PSS of session and system | `smaps_rollup` at the run's end | page cache apart |
| frames dropped, first frame p95 | the fluidity harness's kernel trace (decision 0225) | none: primary-plane frames on both |
| input to latch | the fluidity harness's latency judgement | pointer motion **left out**: GNOME draws its cursor on the cursor plane, which the trace does not see until M22.102's `CRTC_X/CRTC_Y` probe; key to glyph and scrolling answer on the primary plane on both |

The partitions are by control group: a person's slice, `/user.slice/user-<uid>.slice` with a user id from 1000 to 60513 (decision 0122), the session; every other group the system -- a greeter's slice and root's logins, the controller's among them, too; a thread the kernel marks as its own the kernel's; the harness's own unit is in none. A figure measured in software drawing -- in QEMU -- says so; the laptop draws on its graphics processor.

The controller does not look at a resting machine while it is measured: an idle claim's unit is looked at first once its window has passed however late it began -- the touch's settling, an idle-blanked run's longest wait for blanking, its rest and a minute more -- and then once a minute; each look is an SSH connection, and none falls in a window.

**atomos's desktop blanks no monitor at idle** (only a kiosk does, by its `blank-after`): its `idle-blanked` is unmet until it does, and the comparison says that figure not comparable. Its owner is block 01-sessionidle (roadmap M22.71, M22.72; the coordinator, 2026-12-24): the panel itself goes off at idle, and `idle-blanked` passes on atomos after it; not built here. A panel left lit costs the battery more than any figure here.

## The verdict rule, fixed before the first run

`cargo xtask hardware compare --reference <GNOME's trend> --candidate <atomos's trend> [--again <atomos's second trend of the same image>]`:

- Each figure both trends hold is compared by the bench's statistic (`atomos-ci`'s `bench::statistics`, the one measurement 0191 dimensioned): the Hodges-Lehmann estimate of atomos over GNOME in the logarithm, bounded by the exact Mann-Whitney interval at **99 %** (five runs a desktop attain 99.2 %; some hundred figures are compared, and at 95 % about five would be called by chance). Frames dropped, counts mostly nought, are compared on their own scale.
- The day is A B A: atomos, GNOME, atomos again on the same image (`--again`). Both atomos trends are compared with GNOME together, so that a drift in step with the time cancels; and with each other, for the day's own noise.
- Each figure has a least change that counts, its floor or the day's noise, the larger: power and the battery 3 %, interrupts, processor time and wakeups 5 %, memory 2 %, latencies and resume 3 %, frames dropped one frame a record. The day's noise is how far the two atomos trends are apart by their estimate. Where their interval lies wholly beyond the floor, the machine, not the desktop, changed between them -- atomos **drifted** -- and that figure is undecided, with the drift said; where the two trends are too few runs for their own interval to attain 99 % (four against five attain 98.4 %), it is undecided too. A drift excuses no worse figure: where the pooled interval lies wholly above `1 + floor`, the figure is worse whether atomos drifted or not. The run-to-run spread is in the interval already and is not counted twice.
- **better**: the whole interval below `1 / (1 + least)` (below `-least`); **worse**: above `1 + least` (above `least`); **equal within noise**: inside both; **undecided**: anything else, or runs too few for 99 %. One extension to twice the runs is allowed; undecided then, it counts as **not better**. A figure one trend holds and the other does not, with a value of nought on a ratio scale, or with more than 60 runs a side (the exact interval counts its arrangements in 128 bits), is said **not comparable** on a line of its own, never passed over; a trend holds one image's records, and a second trend of another image than the candidate's is refused. The attack surface's counts are no figure of this rule: they are counts of what is there, not draws of a noise, and are set side by side in the stability and security table.
- **A worse figure is a finding with an owner** -- the coordinator names the lane -- never a footnote. **No "better than GNOME" in the docs or on the website without a row of this table.**
- The verdict table is drawn against an atomos image that carries the shell (the top bar, the overview, the window list): a comparison without the shell would flatter atomos and is not published (the coordinator, 2026-12-24). GNOME's frozen numbers do not wait for it.

## The order of the day, and the drift

The night (the coordinator, 2026-12-24): QA runs it, not before 22:00 and only once nobody has touched seat0 for 30 minutes, and it ends by 08:00 with the laptop's own desktop image running and default (by day the laptop is the desktop rounds'). The first night builds the measuring image and runs atomos's first block and GNOME's; the second atomos block runs on a second night, and the comparison says so: the A/A distance spans a day. The ESP's default is named in `loader.conf` before the measuring image's UKI lies beside the desktop round's, and taken away after it, so that a power cut at any step starts the desktop round's image (rehearsed in QEMU, every state and a cut in each write).

**The atomos image compared** is a measuring image of its own, never the owner's session: the commit of the desktop round installed that night -- at this writing b0912dbc55, round 5's 20261224T0648Z, the first with atomos's own shell and before the shell's performance work -- with the same modules and apps, a measuring account in place of the owner's, which the desktop logs in at boot with nothing asked (no password exists), and the work disk not mounted, so that it reaches nothing of the owner's and writes nothing there; built and tried in QEMU as a round (r6), started by one-shot only, round 5's image staying the default and the way back. The results name its version and commit. The harness program is built from this block's own commit, its commit and SHA-256 recorded, the same program in all three blocks. The harness and this sequence stay ready to run again on a later image before 2026-12-31, when the laptop goes.

**GNOME as shipped** is the comparison, its background software service (`packagekitd`) and `gnome-software` included; one short block more, five lit idle runs with both stopped, says how much of GNOME's idle figures they are. That block is never the reference.

atomos (the image of the day), then GNOME, then atomos again: the two atomos blocks are the day's A/A, the noise `--again` raises each least change to, and the drift a later atomos image is compared across. A later image is compared with GNOME's frozen records without GNOME running again; the day's atomos image measured again now and then bounds the drift since (season, battery wear): a drift beyond a figure's least change voids that figure's comparison until it is explained.

## Stability and security

The owner's aim is better than GNOME in more than speed (D-20261224-0540: faster, more stable, more secure). Two comparisons more, asked by the coordinator on 2026-12-24, each with a measure both desktops run under the same harness, the source of GNOME's side, and what nobody can measure honestly. Built today: the attack surface's counts (`attack-surface`); the rest is the design the next block builds, each part a claim of the harness.

### Stability: what a fault costs, and how often one comes

The faults are put on the test laptop only by QA, on the measuring images, never in a person's session; the way back is a plain restart, which starts the default entry (the coordinator, 2026-12-24).

The parts a fault is put to, on both: the compositor (atomos's compositor; `gnome-shell`, which is GNOME's compositor and shell at once), the shell's own process where it is apart, the notification and settings services, the sound server (PipeWire and WirePlumber on both), the portals (`xdg-desktop-portal` and each desktop's backend), and a probe app of the harness's own -- a Wayland client holding typed text it has not saved.

| Fault | How it is put | What is measured | GNOME's side |
| --- | --- | --- | --- |
| a crash | `SIGSEGV` sent by the harness to the part's process, the person's session settled and the probe app open | whether the login session survives (logind's session, the same ID, still active); the time until the part runs again (its program running anew in `/proc`) and, for the compositor, until its next frame (the fluidity trace); what the person lost: the probe app still running, its unsaved text still there (asked over its own socket), the person's other app processes still alive | the same claim on GNOME's image. Expected, and to be shown rather than assumed: on Wayland a `gnome-shell` crash ends the session -- mutter is the compositor, and GNOME 48 brings no compositor restart on Wayland (X11's `Alt+F2 r` is gone) -- so every app and its unsaved work goes |
| a hang | `SIGSTOP` for 10 s, then `SIGCONT` | whether input still reaches the probe app (an injected key answered by a frame within 1 s) while the part hangs; whether the hang is noticed (a watchdog's restart in the journal, or GNOME's "not responding" dialog for a client); the time to the first answered input after `SIGCONT` | the same claim on GNOME's image |
| out of memory | a probe client of the harness's in the person's session takes memory until something gives | which process the kernel or `systemd-oomd` ends (the probe, or a part of the desktop); whether the session survives; injected input to frame during the pressure (300 samples) | the same claim on GNOME's image, each desktop as it ships: Debian's GNOME installs no `systemd-oomd`, which is part of what is compared, and said |
| how often | the two-hour mixed run, the same injected steps, repeated | crashes (systemd-coredump's journal entries, by program), the session's parts started again, hangs (an injected step answered by no frame within 1 s) a run | the same runs on GNOME's image |

The verdict for the times and latencies is the rule above. For the counts of crashes it is the exact Poisson interval of the two rates; with no crash in *n* runs on a desktop, its rate is below 3/*n* a run at 95 % (the rule of three), and **nothing is concluded from no crash on both** -- five two-hour runs a desktop cannot tell rates below one crash in some three hours apart.

### Confinement: who may read what, and who parses foreign data

| Question | Measure, the same on both | GNOME's side |
| --- | --- | --- |
| who may read input | each process of the session that holds an open input device (`/proc/<pid>/fd` to `/dev/input/event*` or a logind-granted device) or may open one (the device nodes' owner and ACL against the process's user and groups); and a probe client's attempt to read keys meant for another app | the same reading on GNOME's image: there `gnome-shell` holds the devices through logind, and Xwayland's clients see one another's input |
| who may read the screen | a probe client, unconfined as the person, tries every path to the screen's pixels without a person's consent: the portal's screencast and screenshot, each desktop's own interfaces (GNOME: `org.gnome.Shell.Screenshot`, `org.gnome.Mutter.ScreenCast`, `org.gnome.Mutter.RemoteDesktop`; atomos's shell's), PipeWire's nodes, an Xwayland client's `XGetImage` of other X clients; each path counted as refused, asked or given | the same probe on GNOME's image; GNOME's allow-list of callers for its private interfaces (since GNOME 41) is its own documented rule |
| who may read files and the network | each session process's confinement as `attack-surface` counts it (seccomp, `NoNewPrivs`, its own mount or user namespace), and which hold a network socket (`/proc/<pid>/fd` against `/proc/net/*`) | the same counts on GNOME's image |
| who parses foreign data | probe files of each kind (PNG, JPEG, SVG, a font, a PDF, a video) put in the person's Downloads and shown the way a person meets them (the file manager's thumbnails, a notification's image, opening it); `fanotify` (`FAN_OPEN_PERM` in report-only use, as root) names every process that opens a probe file, and the claim says each one's confinement -- the session's own long-lived processes (the compositor, the shell) parsing foreign data being the finding | the same probe on GNOME's image: GNOME runs its thumbnailers under bubblewrap and Tracker's extractors under seccomp; `gnome-shell` decodes notification images and icons itself |

### What nobody can measure honestly here, and is said so

- How strong a seccomp filter, a namespace or a sandbox is: the counts are facts; the judgement is a reviewer's.
- Memory safety by code: GNOME Shell's JavaScript runs in SpiderMonkey, a C++ engine with a JIT; both desktops' apps link GTK 4, which is C. A share of memory-safe code by object needs each program's ELF object read, which atomos has no reader for yet.
- Crash rates at the scale people meet them: five runs a desktop bound a rate, they do not measure it; public crash counts (distribution error trackers) count other machines, versions and extensions, and are no comparison.
- What a person loses beyond the probe app: each real app keeps its own unsaved state its own way.
- Faults below both desktops: a hang in the graphics driver or the kernel is the same kernel's on both.
- GNOME's extensions: GNOME as shipped is measured, without extensions; with them, its stability is each extension's.

## Results

None yet. GNOME's records, frozen, and the day's atomos A/A pair go here with the GNOME image's package list, when QA has run them.
