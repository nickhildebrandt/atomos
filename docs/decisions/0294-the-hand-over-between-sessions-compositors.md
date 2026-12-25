# 0294 -- The hand-over between sessions' compositors

**Date:** 2026-12-22 · **Status:** amended; accepted (the owner, 2026-12-22,
22:16, through the coordinator: one compositor per session, decision
0269's direction, with the corrections of the examination he ordered --
the exact hand-over with `DRM_IOCTL_MODE_CLOSEFB`, the greeter's calm last
frame handed over and cross-faded into the desktop, display settings that
only change by blanking the machine's, the CVEs and the switch by key
corrected; built in part as roadmap M22.166, the rest in M22.9, M22.16,
M22.17 and M22.76; point 5 amended by the owner's D-20261224-1344 and on
2026-12-25, below) · **Amended by:** D-20261224-1344 (the owner, 2026-12-24
13:44: monitor arrangements, rotation included, kept per person), carried
by the block displayperson on 2026-12-30; the owner's answers
D-20261225-0414-6 and D-20261225-0425-2 (2026-12-25: HDR is out
altogether, on screens, in programs and in the desktop; point 5) ·
**Measurements:**
[0143](../measurements/0143-kernel-mode-setting-on-vkms.md),
[0187](../measurements/0187-the-firmware-s-logo-through-debian-s-kernel.md)

## Context

[Decision 0269](0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md)
drew the start flow and a compositor per session, joined by one handover
frame -- black, the firmware's logo where the firmware drew it. Before it
landed the owner had the topology examined once more, in full: research
on Linux, ChromeOS, Android, Fuchsia, Windows and macOS, a laboratory on
the test laptop (Intel Raptor Lake-U, i915, an eDP panel) and on vkms
with a CRC of every frame scanned out, and two independent reviews, one
of security and one of graphics. The examination confirmed the topology
and found what 0269 left open: how the screen passes from one compositor
to the next without a frame of black, what a compositor in front can
read of another's, and which display settings cost a blank screen when
two persons differ. This record holds the hand-over between two
compositors; 0269 keeps the start flow from power-on to the first session
and back.

## What the examination found

- **Without help the screen goes black between two holders.** A holder's
  framebuffers go with its open of the device, and a plane that shows one
  is turned off: black until the next holder's first commit (laptop and
  vkms alike). With `DRM_IOCTL_MODE_CLOSEFB` (Linux 6.8, Debian 13 has
  6.12) the framebuffer shown is given up but left on the plane: the
  frame stays on the screen past its holder's end (laptop: 5 of 5
  hand-overs with no plane turned off; vkms: 10 of 10 with no foreign
  frame between, 2 of them only after a retry this record adds). The
  laboratory's processes ran as root, on one virtual terminal, with no
  logind between them: a frame-exact switch through logind is still to be
  measured (below).
- **A frame left so stays readable** to the next master
  (`DRM_IOCTL_MODE_GETFB2`) and can no longer be removed by its owner:
  only a frame that shows nobody's content may be left.
- **The first commit of the next holder** is refused with `EBUSY` while
  the last holder's flip is still pending, when it is made without
  blocking (the atomic path; 2 of the 10 vkms rounds failed for want of a
  retry). A commit that sets the primary plane alone leaves the last
  holder's cursor and overlays lit.
- **DRM's master reads every framebuffer on the card.** On the laptop a
  program that opened the card as root and then gave up every right read
  the running session's screen through `GETFB2`. That is the one reach of
  a person's compositor beyond the person's rights, and so the one thing a
  compositor per session has to close for its isolation to hold.
- **A change of refresh rate can blank the screen.** The laptop's panel
  (static DRRS, no VRR, no PSR) went from 60 to 40 Hz by a full mode set,
  1.12 s dark each way. i915 in Linux 6.12 changes the rate without one
  where the panel has VRR (LRR) or seamless DRRS, and `VRR_ENABLED` is
  set without one. Resolution, enabled outputs and their routing, bits
  per colour, output format and HDR are full mode sets on i915 and amdgpu
  in any topology; scale, cursor size, wallpaper and the colour pipeline
  are none.
- **The keyboard under logind is in `K_OFF`**: the kernel does not act on
  Ctrl+Alt+F*n*, the compositor reads it and can conceal before it asks
  for the switch. That holds because atomos sets `kernel.sysrq=0`
  (`atomos-modules`, hardening): with SysRq, Alt+SysRq+R takes the
  keyboard out of `K_OFF` and the kernel switches by itself. And logind's
  `chvt` action is allowed to inactive sessions by default
  (`allow_inactive=yes`), so a background session may bring itself to
  the front unannounced.
- **The corrections of 0269**, made there: the macOS CVEs
  (CVE-2024-44250 is an XPC bug, CVE-2025-43472 a zsh bug; that
  releases' WindowServer entries are CVE-2024-44257 and CVE-2025-43402);
  DWM's exploits reached SYSTEM, not one session's rights; a system
  compositor need not run as root (ChromeOS runs Chrome as `chronos`),
  its cost is the persons' sessions losing logind's seat semantics;
  logind revokes only the devices it handed out, not the card's
  descriptor; and a switch by key reaches the compositor first.

## Decision

1. **One compositor per session**, as decision 0269 point 1 has it:
   the greeter's as its account, each person's as the person, none
   serving two persons' clients.

2. **The outgoing holder leaves the handover frame on the screen.** It
   conceals its content behind the handover frame (0269 point 2), and
   once that frame alone is shown -- the session in front, the passage
   ended, its flip done -- closes its framebuffer with
   `DRM_IOCTL_MODE_CLOSEFB` and ends: the screen shows that frame from
   its end to the next holder's first frame. Only that frame: content is
   never left on a plane, as the next master can read it. A kernel that
   refuses leaves the frame to go with the device, and that is said.
   *Built* (M22.166): `atomos_syscall::drm::close_framebuffer`, held to
   the kernel's header and run on vkms in a guest (measurement 0143: the
   frame gone with its open without it, on the screen with it), and the
   compositor's stop (`Session::give_up_screen`, `Screen::leave_shown`),
   tested by every frame read back and, asked to stop while its session
   is in front in QEMU on virtio-vga, by the compositor's word that it
   concealed and left the frame. A power-off does not conceal yet (0269
   point 6).

3. **The next holder opens the device first, and its first commit is
   whole.** It opens the device before the outgoing one ends (0269 point
   5: the last close would restore the kernel's black framebuffer); its
   first commit retries `EBUSY` while the last holder's flip is pending,
   and sets every plane explicitly -- primary, cursor and overlays, those
   it does not use turned off -- with `TEST_ONLY` first. The atomic path
   of decision 0157's amendment does so: its first commit names every
   CRTC and plane, turns off those of no head, is tested first, and is
   blocking, so it waits for a pending flip of the last holder's where a
   non-blocking one would be refused with `EBUSY`. What remains is its
   measurement on i915 (M22.9).

4. **The login passage: the greeter's last frame, the baton.** On the
   login daemon's yes the greeter draws a calm frame of its own --
   background and the person's picture, no entry field, no list -- into a
   fresh buffer it never touches again, and hands it to the login daemon,
   which binds it once to the authenticated person's session. The
   person's compositor checks its size and format against the mode, waits
   on its fence with a deadline, and copies it into a buffer of its own
   once the greeter's compositor has ended; it never scans out a buffer
   of another account's. Its first frame is that copy: the same picture,
   though not the same light where the person's colour pipeline or
   brightness differ, which are ramped during the fade. Until the shell
   has drawn it moves a calm progress mark over it, so that nothing looks
   frozen, then cross-fades into the desktop by the desktop's one fade
   (decision 0257), within 0269's 3 s. Where the baton cannot be taken --
   no buffer, a size or format that does not fit, a fence past its
   deadline -- the handover frame of 0269 is the first frame, as at
   start. The baton is the greeter's trusted surface, left out of every
   capture (M22.83). It replaces the dip through the handover frame at
   login that 0269 first decided; log out and a switch of person dip
   through the handover frame, as the departing person's content must not
   reach the greeter's scene. *To build* with the greeter (M22.16,
   M22.17), and tested there with Xe's CCS modifiers, two outputs, a
   renderer that differs between the two compositors, and the fallback.

5. **Display settings the hardware changes only by blanking belong to
   the machine**: resolution, enabled outputs and their arrangement and
   routing, bits per colour, output format, HDR on or off, and the
   refresh rate of a panel without VRR, LRR or seamless DRRS. They hold
   for every person alike, so that a switch of person never sets a mode.
   Each person's own are those that cost no mode set: scale, cursor size,
   wallpaper, the colour pipeline (night light, calibration), brightness,
   and the refresh rate where the panel changes it seamlessly. The
   Displays page (M22.76) shows the machine's settings as the machine's.
   **Amended 2026-12-25** (the owner, voice, 04:14 and 04:25;
   D-20261225-0414-6, D-20261225-0425-2): HDR is out altogether, with no
   HDR support and no code for it kept (D-20261225-0414-6); on screens,
   in programs and in the desktop it stays out, converting HDR videos
   aside (D-20261225-0425-2). So "HDR on or off" is no setting at all,
   the machine's or a person's. The words above stand as the list of
   2026-12-22, which put HDR with the machine's settings because
   switching it is a full mode set (Context); that measured fact stays.

6. **A switch by key is announced.** The compositor reads Ctrl+Alt+F*n*
   and conceals before it asks for the switch (with the login's wiring,
   M22.16), which relies on `kernel.sysrq=0` and keeps it guarded by the
   isolation's test. A switch nobody announced -- root's, or a background
   session's until the rules below refuse it -- shows the incoming
   session's content at once, as 0269 point 5 says.

7. **The isolation is graphicsdevice's** (roadmap M22.185): the card
   only through logind and only for the compositor, only the session in
   front and the login daemon may switch, every buffer with content
   destroyed before a compositor leaves the front and at the lock, no
   buffer exported by a global name, and one test that scans every
   framebuffer from the front and finds none with content. This record
   builds on those rules and states none of them a second time.

## Before a claim of a frame-exact hand-over

The graphics review's preconditions, each named in the row that builds
it: a real switch between two atomos compositors through logind, with
its time from the drop of master to the first commit, on an image with a
GPU driver rather than the software rasteriser (M22.16); the
compositor's real first commit, every property and plane, `TEST_ONLY`
first, with no pipe turned off on i915 (M22.9); the cursor plane lit
through a hand-over (M22.9); and the baton built and tested (M22.16,
M22.17). After a resume i915 restores the state saved before it, which
may name a frame an ended holder left; by point 2 that frame shows
nobody's content.

## Consequences

- 0269's points 1 and 5 point here; its evidence holds the corrections.
- A compositor that crashes leaves no frame: black until the next holder
  commits. Closing each frame after its commit would keep the crashed
  session's last content on the screen, which point 2 refuses.
- The rows that build it: M22.9 (the first commit), M22.16 and M22.17
  (the baton, the announced switch, the order of the units), M22.76 (the
  machine's display settings), M22.166 (point 2, built), M22.185 (the
  isolation).

## Departures named

- From 0269's login passage, the dip through the handover frame: the
  baton and a cross-fade, as the owner decided.
- From per-person refresh rates on panels that can only blank to change
  them: the machine's, as the owner decided.

## Amendment (2026-12-30, block displayperson): point 5's arrangement each person's

The owner's D-20261224-1344 (2026-12-24 13:44; decision 0341's
amendment of the same day, which holds it): monitor arrangements,
rotation included, are kept per person; who is new at a device, and the
greeter, start with the one last used there. Point 5 holds so: of what
it gave the machine, the resolution, the enabled outputs and their
arrangement -- with each output's rotation and scale, and the primary --
are each person's now, for every set of monitors they met; bits per
colour, output format, HDR and a refresh rate the panel changes only by
blanking that no person chose stay as point 5 says. The cost point 5
avoided, a mode set at a switch of person, is paid only where it must
be: a mode is set for an output whose mode really differs between the
two persons, or that one of them alone shows; an output whose mode is
the same stays lit, its next frame drawn at the other person's scale,
rotation and place (`atomos_monitor::handover`, REQ-DISPLAY-15). The
machine keeps only the layout last shown at it per set, naming no
person, for the greeter and for a set a person never arranged
(REQ-DISPLAY-16); the Displays page (M22.76) shows each person's
arrangement as their own, not as the machine's.
