# 0269 -- The start flow: a compositor per session, joined by one handover frame

**Date:** 2026-12-22 · **Status:** amended; accepted (the owner's order of
2026-12-22, about 07:10 to 07:20, by voice: the whole flow from power-on
to the desktop and back without one glitch or black frame, every
transition animated, nothing initialised twice; the system compositor to
be examined by evidence, security first; built as roadmap M22.166;
its topology confirmed by the owner, 2026-12-22 22:16, with the
corrections of the examination he ordered, and the hand-over between two
compositors made exact in
[decision 0294](0294-the-hand-over-between-sessions-compositors.md)) ·
**Measurement:**
[0187](../measurements/0187-the-firmware-s-logo-through-debian-s-kernel.md) ·
**Amended by:** the owner's decision D-20261226-1715 (2026-12-26 17:15: no
text login on any console, so no getty after the greeter's failures
either); the coordinator's ruling C27-b (1) of 2026-12-28 06:44, a
coordinator's amendment reported to the owner (point 3: atomos Setup's
start puts the consoles on the screen, and a unit whose failure halts the
machine puts them back on it); the coordinator's ruling of 2026-12-30
14:45 on block unitwalls2 (point 3: the consoles' unit enforced under its
profile, proved in the halts before the datasets mount)

## Context

A machine's screen has several holders in turn: the firmware from
power-on, the kernel's console, the compositor of the greeter, the
compositor of each person's session, and the firmware again at the next
start. Each change of holder is a place where the screen can go black,
show text, or jump. The owner wants none of that: one smooth flow, every
transition a fade, no time wasted, nothing done twice. He also asked
whether GNOME's split (the greeter its own gnome-shell, then a second
gnome-shell for the session) is right at all, and leaned towards one
system compositor that holds the greeter and the lock itself and serves
every person's session as clients, as ChromeOS does: no handover and no
second initialisation. He asked for that to be decided by evidence,
security first, then performance.

Recorded decisions this one stands on: one compositor program for the
greeter, the desktop and the kiosk (the owner, 2026-12-18); the login
daemon and an unprivileged GTK 4 greeter (DQ-3, DQ-12, DQ-18, roadmap
M22.16, M22.17, [the login](../desktop/login.md)); the shell a process
per session (the owner, 2026-12-21); systemd and logind stay (the owner,
2026-12-22); Debian's kernel (decision 0044); VT switching kept as the
recovery path while locked (DQ-9); no getty in normal operation (DQ-18);
best by default; no compatibility before 1.0 (decision 0082).

## What the evidence says

**The architectures.** Three were weighed:

| | (A) A compositor per session | (B) One system compositor | (C) A system compositor over nested ones |
| --- | --- | --- | --- |
| Who | GDM 48, SDDM, cosmic-greeter, Windows (a DWM per session) | ChromeOS (Chrome/ash as `chronos`), macOS (WindowServer) | Canonical's unity-system-compositor (Mir, 2013 to 2017) |
| A compositor bug a client exploits | gains the rights of the person who ran the client: nothing new | gains every person's screen, keys and clipboard, and the greeter's password field | gains what the system compositor holds: every session's frames and all input |
| Device access | logind hands each session's compositor its own devices and revokes them (`EVIOCREVOKE`, DRM master dropped) when another session is in front | the one process holds every device for everyone: as its own account in a logind session of its own, as ChromeOS's Chrome runs as `chronos`, every person's session loses logind's seat semantics (`Active`, uaccess, `allow_active`, `PauseDevice`) -- or logind changes | runs as root (LightDM starts it so) and forwards input |
| A crash | ends one session | ends every session and the greeter | ends every session |
| Memory | one compositor per open session; the greeter's ends after login | one process | one process plus one per session |
| Frames | the same frame on both sides of a handover gives a seamless switch (this decision) | one scene graph: a crossfade by construction | one scene graph over the sessions' buffers |
| Time | a second compositor start per login (GNOME: 0.33 s exec to ready, JS included) | none | a nested start per session anyway |

The facts under the table, each from its source:

- **logind** (`org.freedesktop.login1`, systemd's `src/login`):
  `TakeControl` is "limited to D-Bus users with the effective UID set to
  the user of the session or root", one controller per session; on a
  session switch logind drops DRM master and revokes the evdev and
  hidraw devices it handed out (`TakeDevice`, `EVIOCREVOKE`) -- not the
  card's descriptor, which stays open and authenticated, nor a device a
  program opened itself (hidraw through uaccess, evdev through the group
  `input`). Isolation between persons' sessions is the kernel's and
  logind's work, and DRM's master is the one reach across it that is the
  compositor's own (decision 0294).
- **ChromeOS** (`platform2/login_manager`, `ash_strings.grd`): one
  browser process as `chronos` shows the login screen, every signed-in
  person's session and the lock. Its own text for multiple signed-in
  people: "allows you to quickly access any signed-in user without
  requiring a password. Only use this feature with accounts you trust."
  A crash of Chrome while locked signs every person out
  (`ShouldEndSession`). ChromeOS can afford one process because no native
  program of a person runs on the host: web content runs in sandboxed
  renderers, Android in ARCVM, Linux programs in Crostini's VM ("the VM
  is our security boundary"). And it does initialise twice: at logout
  session_manager ends Chrome and a fresh Chrome shows the login screen.
- **macOS WindowServer**, one process for every person with fast user
  switching: dozens of CVEs in Apple's security notes from 2014 to 2026, among
  them privilege escalation to root (CVE-2016-4709), an escape from
  Safari's sandbox with system privileges (CVE-2018-4193 at Pwn2Own
  2018), keyboard capture from the lock screen (CVE-2024-54539), access to
  a person's data (CVE-2024-44257) and memory corruption
  (CVE-2025-43402). (CVE-2024-44250, an XPC bug, and CVE-2025-43472, a
  zsh bug, stood here first: Apple's notes of those releases list them,
  but not as WindowServer's.)
- **Windows** isolates by session: services in session 0, each
  interactive session its own Desktop Window Manager, the logon UI on the
  Winlogon desktop. A DWM bug is still exploited (CISA's catalogue lists
  CVE-2021-33739, CVE-2023-36033, CVE-2024-30051, CVE-2025-30400), and
  each reached SYSTEM: DWM holds more than the person's rights. A
  compositor per session contains a break-in only where it holds no more
  than the person's.
- **unity-system-compositor** switched sessions with no VT switch, for
  smooth transitions; it ran as root. It ended with Unity 8 (2017), a
  business decision.
- **Wayland compositors are attacked through their clients:** mutter
  CVE-2026-108094 (a use-after-free from a malicious client, "arbitrary
  code execution within the compositor"), Hyprland CVE-2026-129782, and
  42 Xwayland CVEs in 2025 and 2026. The compositor is the most exposed
  parser of what every client sends.
- **On atomos a person's programs are native and trusted with the
  person's rights**: a program started from a terminal may do all the
  person may (the owner, 2026-12-20, Q-575). Each such program is a
  Wayland client that can speak raw protocol to the compositor.

**The verdict on (B).** The owner's hypothesis does not hold for atomos,
and security decides it. In (B) one process parses every person's client
traffic and holds the greeter's and the lock screen's password fields: a
compositor bug that one person's program exploits becomes a keylogger of
the next person's password and a view into every other session. Holding
every person's devices, as an account of its own in a logind session of
its own -- ChromeOS runs Chrome as `chronos`, not as root --, it leaves
the persons' sessions without logind's seat semantics, or logind has to
change. ChromeOS buys (B) with a platform where no person's
native code reaches the compositor except through a VM, and it still
calls its multi-person mode safe only among people who trust each other.
In (A) the same bug gains the person's own rights alone: the compositor
runs as the person whose client attacked it, and logind takes its devices
away whenever another session is in front. Its one reach beyond them is
DRM's master, which may read any framebuffer on the card
(`DRM_IOCTL_MODE_GETFB2`); the rules of decision 0294 close it. (C) keeps (A)'s isolation only by putting a
root process in every frame's path and forwarding input, and still
starts a compositor per session.

**What (B) would have bought, and how (A) gets it.** Its two real gains
are a seamless picture and no second start. The picture is had in (A) by
the handover frame below: both sides of every switch draw the same frame,
so the switch changes no pixel. The second start costs the person's
compositor's own start (this compositor serves its socket and draws its
first frame without a script engine: measurement 0187 gives the time
from its process's start to its first frame, and its memory, on the
reference VM -- its EGL display's and context's creation within that
time, not told apart), and it is hidden: it runs under the greeter's last
frame, not after. GDM's flicker is a choice of its own: it switches VT before
the session's compositor exists, and keeps the greeter alive 10 s after
"to avoid flicker" (GDM `gdm-local-display-factory.c`).

## Decision

1. **A compositor per session, joined by one handover frame** -- the
   owner's decision of 2026-12-22, 22:16, after the examination he
   ordered (decision 0294). The
   greeter's compositor runs as the greeter's account; each person's runs
   as the person, the controller of that person's logind session; the
   lock screen is the person's own compositor's (M22.11). No process ever
   serves two persons' clients.

2. **The handover frame.** Whenever the screen changes holder, it shows
   one picture: black, with the firmware's logo where the firmware drew
   it (ACPI's BGRT, read by every compositor from
   `/sys/firmware/acpi/bgrt`, which is readable by everyone; mode 0444,
   measurement 0187), placed to the pixel where the screen is the
   firmware's, centred across with its centre at 38.2 % of the height
   otherwise (Microsoft's guidance, plymouth's rule). It is nobody's
   session: every holder can draw it, and none shows another's content.
   - **Taking the screen**, a compositor's first frame is the handover
     frame, at once; the content is revealed through it once a client's
     surface is drawn -- the top bar, the greeter, a kiosk's application
     -- or 3 s after the first frame, whichever is first, so that a
     client that never draws keeps no screen covered. A compositor
     that starts no client of its own -- no shell, no greeter, nothing
     it supervises -- has nobody to wait for: it reveals from its first
     frame, and the 3 s are the guard of a supervised client alone.
   - **Giving the screen up**, a compositor conceals its content behind
     the handover frame first, bounded at the passage and two slow
     frames' 1.5 s each, then ends: the last frame it leaves is the
     handover frame, which it leaves on the screen (decision 0294).
     **Amended 2026-12-23** (a coordinator's amendment, not the
     owner's: the coordinator's ruling on block camerawithoutportal,
     roadmap M22.305, reported to the owner as a departure from "each
     passage the desktop's one fade"; line K's logout ran 5.1 to 7.2 s
     under the software rasteriser): an ending is bounded by time, not
     by a count of frames. A passage's first frame shows its start, so
     on a screen whose frames take longer than the whole passage a fade
     is a cut that costs a frame of the content unchanged. So the
     concealing is drawn at once, in the next frame alone, where the
     median of the last five frames that repainted a whole output is
     known to take the passage or longer -- said with its reason. Fewer
     than three timed is not known: the passage fades as before, and on
     a slow screen the stop's bound ends it, so that no fast screen is
     ever cut for want of a measurement. A frame of the handover frame
     alone is not timed; one slow frame among fast ones does not make a
     fast screen cut. A stop the bound ends before the content was
     concealed says so as a warning.
     **Amended 2026-12-24** (a coordinator's amendment, not the
     owner's: the coordinator's ruling on the effect stage's red of
     stack 2, roadmap M22.166; a stop whose frames took 0.6 to 1.3 s
     each on a loaded machine concealed over 2.4 s in 4 frames, past
     the bound, its pace fast or not known when it began): a passage
     judges its own frames as they come. One that comes the whole
     passage or longer after the one before ends the passage there, at
     its target -- the reveal and the conceal alike, whatever the pace
     was known to be when it began --, and says how late it came; a
     single frame a little late leaves it a fade, its lateness counted
     out of the passage. The stop says the pace it conceals by: the
     median whole frame, or that too few were timed. The bound stays.
     **Amended 2026-12-25** (a coordinator's amendment, not the
     owner's: the coordinator's ruling (a) on block shellinimage,
     roadmap M22.12; the desktop image's logout on build13 timed two
     whole frames, its shell's parts drawn in about a second each,
     faded by a pace not known, and was cut at its third frame, 4.0 s
     after the stop): one judgment answers whether a passage can be
     shown at the screen's pace, asked as it starts and at each of its
     frames. It judges by the whole frames once three were timed; with
     fewer, by the median of the last five frames that repainted a part
     of an output -- a part never takes longer to draw than the whole at
     the same pace, so parts as slow as the passage prove the whole is,
     but fast ones say nothing of it: they only ever say "too slow" --;
     and at a frame, by how long after the one before it came. A passage
     judged too slow is drawn at once in the frame being drawn; one with
     fast parts and too few whole frames has a pace not known, and fades
     as before. Each outcome is one line, the same as it starts and at a
     frame, naming the frames it judged by. The bound stays; it is read
     at the session's turns, so a frame in progress as it passes can
     show the concealing's end up to a frame later.
   - The passages are the desktop's one motion (decision 0257,
     `atomos-motion`): a fade, the reveal and the conceal alike over its
     one duration, 200 ms, on libadwaita's `ease` -- not gnome-shell's
     start-up animation, 500 ms on `EASE_OUT_QUAD`, which no other motion
     of atomos's matches; each starts at the frame after it was asked,
     at that frame's presentation time, and a passage asked while the
     other runs starts where that one got to. Black and the logo are
     each drawn at the share they cover, the logo with nothing beneath
     it, so that every pixel is the content and the frame mixed once: a
     true cross-fade.

3. **Firmware to kernel: the logo stays.** Debian's kernel has no
   deferred takeover of the framebuffer console
   (`CONFIG_FRAMEBUFFER_CONSOLE_DEFERRED_TAKEOVER` is not set) and no
   simpledrm: `efifb` registers at once, the console takes it over and
   wipes the logo about 0.46 s after the kernel starts (measurement
   0187). A machine with a desktop session boots with **`fbcon=map:9`**:
   every virtual console mapped to framebuffer 9, which no driver
   registers, so the console takes over none -- neither `efifb` nor the
   GPU driver's -- and the firmware's picture stays on the screen,
   untouched, through the kernel and the GPU driver's load, until the
   compositor takes the screen with the same picture. Nothing is printed
   on the way; the serial line and the journal keep every
   line. **No failure leaves the logo standing**: every way a start can
   fail puts the consoles back on the screen, by one call in one program
   -- `atomos-init` maps them to the first framebuffer
   (`FBIOPUT_CON2FBMAP`), and the framebuffer console draws them, with
   what was written to them while none was drawn:
   - a boot that ends in the initramfs: `atomos-init`, PID 1, before it
     says why -- the message and the rescue shell on the screen
     *(Amended 2026-12-24, D-20261224-1352: the boot image carries no
     rescue shell any more; the one sentence with the cause and the next
     step on the screen)*;
   - systemd's emergency and rescue mode: a drop-in over each starts
     `atomos-consoles.service` before ~~the shell~~ what the mode says,
     which runs `atomos-init consoles-onto-the-screen` -- the program,
     carried in the root of ~~a machine with a screen for it~~ every
     image, as root without a capability *(Amended 2026-12-28,
     emergencywords; D-20261226-1715: no shell and no login run there --
     each mode runs `atomos-init emergency` or `atomos-init rescue`, by
     the hardening module's drop-in `30-atomos-message` on every image,
     which says the version, the units that failed and the boot menu's
     step on the screen and every console the kernel writes to, and on
     Enter tries the start again)*;
   - a session that cannot start -- its compositor's restarts past
     systemd's start limit: the session's unit starts the same unit
     (`OnFailure=`), and systemd's word of the failure is on the screen;
     a crash its restart answers starts nothing, as the session restarts
     without passing the failed state (`RestartMode=direct`).
     **Amended 2026-12-31** (a coordinator's amendment, not the owner's:
     his ruling 1 on greeter2's review, decision 3; D-20261226-1715 lays no
     login on a console): a person's session that cannot start starts the
     login screen's compositor (`OnFailure=`), whose own start limit bounds
     any loop; the login screen that cannot start is the session that puts
     the consoles on the screen;
   - atomos Setup's start, which is no failure: the same drop-in over
     `atomos-setup.service` starts `atomos-consoles.service` before
     Setup's program, so that every disk it writes over, why it stops and
     the way out are read on the screen. **Amended 2026-12-28** (a
     coordinator's amendment, not the owner's: the coordinator's ruling
     C27-b (1) on clarity round 27, roadmap M8.50; Setup's line is the
     image's with its target after it (decision 0260), so a desktop
     machine started into Setup kept the EFI stub's last lines on the
     screen, not one pixel changed from 4.2 s to 900 s, and a refusal
     showed the same picture): nothing else would be seen;
   - a unit whose failure halts the machine (`FailureAction=halt`):
     decision 0065's security barrier at boot
     (`systemd-pcrphase-sysinit.service`, by atomos's drop-in), the early
     key (`atomos-early-unlock.service`) and the early datasets' key
     loading (`atomos-early-key.service`) -- every such unit the unit
     builder writes and every drop-in that lays a halt, never a list kept
     by hand: the unit starts, as it fails (`OnFailure=`), the same
     program in a unit of its own, `atomos-consoles-halted.service`, so
     that its start says why and the program asks nobody (the
     coordinator's ruling (b') of 2026-12-29), which systemd queues before
     it queues the halt, and the halt's shutdown waits for it -- ordered
     before `shutdown.target`, in no
     conflict with it, and in systemd's own `system.slice` (decision 0152
     point 2, amended the same day), where a conflict or a layer's slice
     stopped would cancel it -- so that the consoles are on the screen
     before the machine stops. **Amended 2026-12-28** (a coordinator's
     amendment, not the owner's: the coordinator's ruling C27-b on clarity
     round 27, strand K's console item 5, and the rulings on its review,
     roadmap M22.726; the owner's D-20261227-1936-2 made the barrier's halt
     at once right, and with it a state a person must be able to read):
     until then such a halt left the firmware's logo on the screen and its
     reason on a console nobody saw. What the consoles show, and for how
     long, is not settled by this: the halt turns the display off where a
     DRM driver drives it (Linux's `device_shutdown`, the driver's
     `drm_atomic_helper_shutdown` -- seen with QEMU's `bochs-drm`, the
     consoles on the screen some two seconds and then a dark one; `i915`
     does the same by its source), and at the halt they show the
     shutdown's lines, the failed unit's own scrolled off above them (the
     QEMU claim's pictures). Whether a person can read the reason is the
     owner's open question hs-1; the halt at once is decided
     (D-20261227-1936-2). A power-off that is no failure's puts nothing on
     the screen (the QEMU claim
     `a_desktop_machine_powered_off_puts_no_console_on_its_screen_past_a_session_s_stop_time`):
     the power button pressed on a desktop at its session, no consoles'
     unit runs; with a process of the session that ignores its stop, the
     session fails for its stop time (`timeout`) and asks, as it fails
     (`OnFailure=`), for `atomos-consoles.service`, which the shutdown
     ends as it ends every unit of a layer (`Conflicts=shutdown.target`)
     and so never runs; the kernel's line of the framebuffer console
     taking the screen is on the serial line in neither. A session whose
     stop fails otherwise as the machine stops (its commands' PAM session,
     which logind refuses by then) asks for the same unit, with the same
     end. *(Amended 2026-12-30, block unitwalls2, the coordinator's ruling of 2026-12-30 14:45: the
     consoles' unit runs under its own `AppArmor` profile, enforced, and is
     traced and proved in the halts the three units make, which all fail
     before the pool's datasets are mounted -- the barrier at `sysinit`,
     the early key before the local filesystems, the early datasets' key
     before their mounts. The unit and its loader need only the image's
     verity root, `/dev` and `securityfs` (the parser runs
     `--skip-cache` and writes nothing), so a disk gone read-only or a pool
     that will not export at the halt changes nothing they do; no halt with
     mounted, busy datasets is tested for it.)*
     *(Noted 2027-01-01, block unsealeddegraded laid on cut 9: of the
     three, the barrier alone still halts -- the early key and the early
     datasets' key loading fail as the vault's gate does, never halting
     (decision 0152 §7 as amended 2026-12-30, Q-499, attack-r20-1) -- so
     the halt's QEMU claims and the trace are the barrier's.)*
   - a kernel panic: its text is drawn on a mapped console, as on any
     machine, so after any of the above; while the compositor holds the
     screen, a panic is drawn on neither path -- the console is in
     graphics mode, and Debian's kernel has no `DRM_PANIC` -- and the
     machine starts again ten seconds later (Q-296). The claim
   `desktop:screen/console` asks the running kernel that the framebuffer
   console draws no virtual console. A machine with no session on a
   screen keeps its consoles.

   **Amended 2026-12-23** (by the owner's exit from Debian, 02:06, and
   his kernel rule of 04:13): the kernel this point describes is
   Debian's until atomos builds its own, the newest longterm series
   compatible with ZFS. Deferred takeover, simpledrm and `DRM_PANIC` are then
   that kernel's configuration to decide (the exit's kernel block), and
   `fbcon=map:9` stands until it does.

4. **Kernel to compositor: no modeset where none is needed.** The
   compositor takes over the mode the monitor prefers. On a laptop's
   panel the firmware set that mode already, and a commit of the same
   mode is no full modeset (i915 makes it a fastset); the screen does
   not blank. Taking the firmware's exact timings where they match the
   preferred mode's size and refresh is the KMS rows' (M22.9, kms2's
   monitor module): an atomic commit of the inherited mode, `TEST_ONLY`
   first. On QEMU's standard VGA every first commit enables the display
   anew: `bochs-drm` sets the mode by turning the VBE display off and on,
   and QEMU clears the first screen of video memory when it is turned on
   (`hw/display/vga.c`, no `VBE_DISPI_NOCLEARMEM`), the frame that set
   the mode with it where it lies there (measurement 0187). The
   compositor therefore draws the frame that set the mode again at once
   and flips to it; what remains is black until that flip, two frames of
   the software rasteriser on the reference VM (0.2 to 0.4 s). Only the kernel can end it --
   `bochs-drm` passing `VBE_DISPI_NOCLEARMEM`, since a mode set has no
   business changing a buffer's contents --, which is upstream's, not
   atomos's (decision 0044).

5. **Greeter to session, session out, switching person: one protocol.**
   The next holder opens the screen first; the current holder conceals;
   logind switches; the next holder reveals; the former ends.
   - The **next holder opens the DRM device before the current one
     closes it.** The last close of the device makes the kernel restore
     its fbdev framebuffer, which is black (measurement 0187:
     `drm_lastclose`, `drm_client_dev_restore`, with no check whether a
     console is bound). So the person's session unit starts while the
     greeter's compositor still holds the screen, its compositor taking
     its device through logind away from the front; the greeter's unit
     ends after the person's session is in front -- never the
     `Conflicts=` order that ends the greeter first, which
     [the login](../desktop/login.md) had.
   - The greeter **hands over its last frame on the login daemon's
     yes** -- a calm frame of its own, the baton --, while the person's
     session starts: the person's compositor's start runs under the
     baton, not after it, and its first frame is a copy of it, cross-faded
     into the desktop once the shell has drawn (decision 0294, which
     replaces the dip through the handover frame first decided here; the
     handover frame stays the fallback where the baton cannot be taken).
   - The login daemon **asks logind to activate** the person's session
     once the greeter handed over; the outgoing compositor leaves its
     last frame on the screen (`DRM_IOCTL_MODE_CLOSEFB`), and the
     incoming one's first commit sets every plane (decision 0294).
   - **Log out and switch person** run the same steps the other way: the
     greeter's session starts and takes its device away from the front,
     the person's compositor conceals (lock first when switching), logind
     switches, the greeter reveals; at log out the person's session then
     ends.
   - A session that comes to the front again shows its content at once
     until the login's wiring makes every holder conceal before it is
     switched away. A switch by key reaches the compositor first: under
     logind the keyboard is in `K_OFF`, so Ctrl+Alt+F*n* is the
     compositor's to read, and it conceals before it asks logind to
     switch -- which holds because atomos sets `kernel.sysrq=0`; with
     SysRq, Alt+SysRq+R takes the keyboard out of `K_OFF` and the kernel
     switches on its own. A switch nobody announced comes from root, or,
     until the rules of decision 0294 refuse it, from an inactive session
     bringing itself to the front: the next holder cannot know the
     handover frame is on the screen then, and drawing it unasked would
     put a frame of black between two pictures. Once every switch runs
     through the login daemon, the session coming to the front takes the
     screen through the handover frame as it did first.
     **Amended 2026-12-31** (block lockedsessionend; D-20261230-0127): a
     switch by key conceals the session and locks it as well before the
     compositor asks logind to switch, and a session that leaves the front
     by any other way is locked at that moment -- laid by the block
     01-frontleavelock.

6. **Shutdown and restart** conceal on systemd's SIGTERM before the
   compositor ends. The last close of the device then restores the
   kernel's black framebuffer for the last moment before the machine
   powers off; keeping the device open until then (systemd's file
   descriptor store, which ST-12 brings for the Wayland socket) is the
   KMS rows' follow-up, named in M22.166. Measured on virtio-vga
   (2026-12-22): at power-off systemd stopped logind's scope of the
   session 0.1 s before the session's unit, and the compositor said no
   word of a stop or a concealing before its unit stopped, 40 ms after it
   was asked -- so a power-off does not conceal yet. A compositor asked
   to stop while its session is in front does (`tests/handover.rs`).
   Which of the two orders takes the screen first, and the order that
   lets the compositor conceal before logind ends its session, are the
   login's wiring's to settle (M22.16), named in M22.166.

7. **Nothing initialised twice.** Fonts: fontconfig's cache is made once,
   at the image's build, by the package's own trigger, and read by every
   process of every account from the read-only image. Icons and GLib's
   schemas likewise. The GPU's driver is initialised once per boot by
   the kernel; each compositor makes its own EGL context, which is what
   (A) costs and (B) would save: within the start-to-first-frame time
   measurement 0187 gives, not told apart from the rest of the start. Mesa's shader cache is
   each account's own, by design: a cache shared between accounts would
   be one person's file another's GPU code is read from.

## Consequences

- **No text console on the screen** on a desktop machine, until a
  failure maps the consoles to the framebuffer again (decision point 3):
  a boot that ends in the initramfs, emergency and rescue mode, a session
  that cannot start, a unit whose failure halts the machine (point 3 as
  amended 2026-12-28), and with them a kernel panic's text -- and atomos
  Setup's start (point 3 as amended 2026-12-28). In normal
  operation no getty runs (DQ-18), so nothing is lost; ~~the getty after
  three greeter failures, when M22.16 builds it, starts
  `atomos-consoles.service` before it as emergency mode does -- and
  switching to a text console (DQ-9) shows it once mapped. Both are
  named in M22.16 and M22.166 as waiting.~~ **Amended 2026-12-27**
  (nologinserial; the owner's D-20261226-1715, no text login on any
  console): no getty starts after the greeter's failures either; a failed
  session starts `atomos-consoles.service`, which shows the consoles'
  messages, and the machine is administered by SSH. The old reason was the
  recovery console of DQ-18.
- **The greeter's and the session's units change order**: the login's
  wiring (M22.16, M22.17) builds decision point 5, not the
  greeter-first `Conflicts=` order.
- **Each passage is a frame-by-frame claim:** the compositor's tests read
  every frame back from the GPU and judge it (`tests/handover.rs`); the
  QEMU tests read the screen from power-on and judge every picture, on
  QEMU's standard VGA, whose mode set clears its memory
  (`a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it`,
  which then makes the session fail for good and holds the consoles to
  the screen), and on a virtio GPU, which clears nothing, with no black
  picture at all
  (`on_a_gpu_that_keeps_its_buffer_the_handover_shows_no_black_picture_at_all`);
  a real GPU's mode set, the laptop's i915, is stage 3's. The kernel's
  own trace of every flip, held to the compositor's record of each
  frame, waits for the recorder in test images (M22.101) and the
  compositor's frame records (M22.6).
- **Revisit (B)** only if persons' native programs stop being Wayland
  clients of the host's compositor -- every program in a VM, as ChromeOS
  has it -- which no decision foresees.

## Departures named

- From the owner's leaning (B): refused on security, with the evidence
  above; its gains are had in (A). The owner agreed after the
  examination he ordered (decision 0294).
- From [the login](../desktop/login.md)'s `Conflicts=` order (greeter
  ends first): it causes the black frame; the order is reversed.
- From M22.17's wording "the compositor hands over to the session without
  a second start": there is a second start, hidden under the greeter's
  last frame, because a compositor serving the greeter runs as the greeter's
  account and cannot be the controller of a person's session.
