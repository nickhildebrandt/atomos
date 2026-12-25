# 0293 -- The graphics device's five rules: the card the compositor's alone, switches by the front, pictures gone when away or locked, no global names

**Date:** 2026-12-22 · **Status:** accepted (the owner, by voice,
2026-12-22 22:16: one compositor per session, "the five rules, each with a
test"; block graphicsdevice) · **Paragraphs:** §3, §5, §7, §12 · roadmap
M22.185, M22.16, M22.17 · **Builds on:**
[0113](0113-the-graphics-exception-crate.md),
[0116](0116-the-compositor-s-input-through-logind-and-libinput.md),
[0157](0157-kernel-mode-setting-through-atomos-syscall.md),
[0219](0219-the-compositor-s-privileged-interfaces.md) · **Amends:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (SC-12 gains a load
of the low half of a call's second argument, rule 2),
[0203](0203-udf-mounted-read-only.md) (`/etc/udev/rules.d` is a place the
hardening lives now, rule 1)

## Context

The study compositortopology (2026-12-22) compared one compositor for every
session with one per session, and the owner chose one per session, as GNOME,
KDE and COSMIC have it. Its security review found what that choice has to
hold against, verified on the test laptop and on Linux 6.12's sources:

- **DRM's master reads every framebuffer.** `DRM_IOCTL_MODE_GETFB2` hands
  the current master (or `CAP_SYS_ADMIN`) a handle to any framebuffer of the
  card, whoever made it (`drm_framebuffer.c`). On the laptop a program that
  became master read the running desktop session's picture. A handle holds
  its buffer, which a GBM surface draws into again and again: one handle
  taken is a live picture of every later frame.
- **Door 1, the card's node.** Debian's `70-uaccess.rules` tags every
  `/dev/dri/card*` for `uaccess`, and the person in front of the seat gets
  an ACL entry on it. Any process of that person that opens a card while
  no session holds DRM's master becomes master, may set it again later
  (`was_master`), and can keep the real compositor from it.
- **Door 2, the switch.** logind's `Session.Activate`, `Seat.SwitchTo` and
  `ActivateSession` ask polkit's `org.freedesktop.login1.chvt`, which polkit
  allows to inactive subjects by default, and logind hands DRM's master to
  the next session before it tells the session that leaves (a forced pause
  on a seat with virtual terminals). And the kernel lets the process whose
  controlling terminal a virtual console is switch the consoles
  (`VT_ACTIVATE`, `vt_ioctl.c`), in front or behind -- the way desktopkiosk
  chose for the compositor's own switches (its amendment of 0116, not yet on
  develop).
- **What a background session keeps.** Its logind descriptor of the card
  stays authenticated, so it can open any buffer given a global name
  (`DRM_IOCTL_GEM_OPEN` of a `GEM_FLINK` name).

## Decision

Five rules, each held by construction where it can be and each with a test
that fails where the rule is broken.

1. **The card through logind, for the compositor alone.** No person is
   granted a graphics card's primary node: an atomos udev rule,
   `/etc/udev/rules.d/72-atomos-graphics-device.rules` on every machine,
   takes the `uaccess` tag off every `card[0-9]*` between Debian's rule that
   sets it and the builtin that grants it (`73-seat-late.rules`). The render
   nodes keep theirs: they draw and set no mode, and every app draws on one.
   The compositor's own `/dev` holds no card (`Screen::NodesFromLogind`,
   M12.1): the card it holds is the one logind's `TakeDevice` hands over.
   *(Amended 2026-12-25, below: its `/dev` holds the cards' nodes, which
   it cannot open, and the card it holds is still logind's.)* A
   copy into a directory udev reads rules from is refused (`files`, Q-099).
   *Tests:* the hardening module's (the rule laid, and read by
   `udevadm verify`), the claim `hardening:graphics_device/cards_for_no_person`
   on every machine, and the desktop machine's QEMU test: every card refused
   to the person in front, from a login of hers.
2. **Only the session in front and the login daemon switch.**
   - The compositor keeps its console as its controlling terminal
     (`StandardInput=tty-fail`, as every session on a console does). The
     kernel gives a console to one session as its terminal, so no other
     process of the person's can take it -- and it would otherwise: logind
     makes the console the person's own file as the session takes control
     (`session_prepare_vt`), and a console no session holds is any of the
     person's processes' to open and take as its terminal.
   - The compositor, as the first thing it does -- before a thread, a
     client or a library that could be steered -- puts itself under a
     seccomp filter that ends it at any `ioctl` of the console's own kind
     (`linux/vt.h`, `_IO('V', n)`, requests 0x5600 to 0x56ff): `VT_ACTIVATE`,
     `VT_SETACTIVATE`, `VT_RELDISP` and `VT_SETMODE` among them. A filter
     is kept through every `fork` and `execve` and nothing lifts it, so
     neither the compositor nor anything it starts switches the consoles,
     in front or behind, even taken over; it needs none of it, since its
     switches are logind's. SC-12 (0139) gains one kind of instruction for
     it: a load of the low half of the call's second argument, which is all
     of `ioctl`'s request as the kernel reads it (an `unsigned int`).
   - A switch is logind's `SwitchTo`, the one path that asks whether the
     caller is in front at the moment of the switch (polkit's `allow_active`
     against `allow_inactive`), for every profile -- the desktop's
     Control+Alt+F*n* and the kiosk's administrator chord alike (the
     coordinator, 2026-12-23, replacing the choice of 2026-12-22 that
     `VT_ACTIVATE` on the controlling terminal be the one way). logind asks
     polkit's name on the system bus, `org.freedesktop.PolicyKit1`; no image
     has an owner of that name (0244; polkit 128, block polkit128, was
     withdrawn by the owner on 2026-12-22 22:33 for atomos's own authority
     in Rust), so logind refuses the switch to every caller but root. The
     carrier is atomos's authority (`atomos-authority`, roadmap M4.125,
     after the access model M4.124), whose rights table holds this rule:
     `org.freedesktop.login1.chvt` granted to a process of the active
     session (the session's own scope, where the compositor runs; an app,
     which the person's service manager runs, belongs to no session) and to
     the login daemon's account, refused to everyone else.
   - *Tests:* the compositor's: its filter run by the kernel, a request of
     the console's kind answered by the filter and a block device's run, and
     the compositor's own filter ending a process of its own at
     `VT_OPENQRY`. The QEMU test: the compositor's process holds tty1 as
     its terminal, has no capability, has `no_new_privs` and a filter, and
     said it put itself under it; the person's login -- a session leader
     with no terminal -- opens tty1, which logind made hers, and does not
     get it as its terminal; logind refuses her a switch; her own chord,
     pressed on the machine's keyboard, is refused by logind
     (`org.freedesktop.DBus.Error.AccessDenied`, no owner of polkit's name
     on the bus) and leaves the screen as it was; on the kiosk's machine
     the administrator's chord, refused the same way, leaves every picture
     the program's and the same compositor and program in front, and the
     kiosk session's own test (`tests/kiosk.rs`) holds that the chord asks
     logind and is said refused. Once the authority answers, that refusal
     is what breaks if the rule is missing.
3. **Who goes to the back first lets go of every buffer with content.** As
   the session leaves the front -- logind's word, a frame refused for want
   of master, or a pause logind asks -- the compositor removes every
   framebuffer it made (the one on the screen too, which turns the screen
   dark until the next session sets its mode) and lets go of its GBM
   surface with every buffer in it; the next frame is drawn whole into a new
   surface, so a handle taken by whoever was master meanwhile is never drawn
   into again. A switch of its own (Control+Alt+F*n*) asks logind first and
   lets go once logind said yes: logind answers before it pauses the
   session and gives the master on, so the picture goes before the next
   master can ask for it (the coordinator, 2026-12-23: a refused chord must
   not flash dark). Where logind refuses, nothing on the screen changes;
   where it accepted but has not said the session left within two seconds
   (`SWITCH_WAIT_US`), the screen is drawn again. The event of a flip whose
   framebuffer went with the session's picture completes no frame: it never
   removes the framebuffer on the screen. A switch the session did not ask
   for -- root's, the login daemon's, a text session's from behind -- is
   forced: logind gives the master on and then tells the session, which
   lets go as it is told; that window is named under "What waits". *Tests:*
   the session's (a refused switch tells the screen nothing; an accepted
   one lets go after logind was asked; drawn again after the wait), and the
   QEMU test: the person's refused chord leaves the screen lit, and once
   root switched away the device holds none of the session's framebuffers,
   as DRM's debugfs lists them with the process that made each -- that
   they are gone, not that they went first.
4. **The same at the lock.** As the screen locks, the next frame -- the one
   the lock is told `locked` by -- is drawn into a GBM surface whose buffers
   never held the session's picture; the old buffers go as the lock's
   frames replace them. *Test:* the session's (renewed once, before the
   first frame drawn locked).
5. **No buffer by a global name.** The compositor never calls `GEM_FLINK`:
   `atomos-syscall`'s DRM interface has no such request, the compositor
   binds no `wl_drm`, and it shares buffers by DMA-BUF descriptors alone.
   *Test:* the QEMU test reads the card's table of global names (debugfs
   `gem_names`), empty in front and away.

## What waits, and why

- **The chord itself.** Until atomos's authority (M4.125) owns polkit's
  name, logind refuses every switch but root's: the person's
  Control+Alt+F*n* and the kiosk's administrator chord do nothing but say
  the refusal in the journal. No other carrier is taken: polkit 128 was
  withdrawn, and the kernel's `VT_ACTIVATE` is this decision's door 2.
- **The forced switch's window, and the login daemon's acknowledgement**
  (the greeter's hand-over, M22.17): a switch the outgoing session did not
  ask for -- root's, the login daemon's, a text session's `VT_ACTIVATE` from
  behind -- gives DRM's master to the next session before logind tells the
  outgoing one, so the next master can ask for the last frame
  (`GETFB2`) until the outgoing compositor has removed it. The hand-over's
  block closes it for the login daemon: it switches only once the outgoing
  compositor said "concealed", and past a timeout counts the switch as
  forced. Root's and a text session's switches keep the window.
- **The neutral frame at a switch.** Rule 3 leaves the screen dark between
  two running sessions. At a compositor's end decision 0294 has built the
  frame between (point 2: the handover frame alone, left with
  `DRM_IOCTL_MODE_CLOSEFB`, never one with content, since a closed
  framebuffer stays readable by the next master and its owner can no
  longer remove it); a switch away from a session that goes on running
  takes the same frame when the greeter's hand-over (M22.17) leaves one
  there.
- **The console's own framebuffer.** The kernel's text console (fbcon, on
  DRM's fbdev emulation) keeps its last text in a framebuffer of its own,
  which the compositor in front, as master, can read. What it shows is the
  console's session's -- a recovery or administrator's login on another
  terminal -- and nothing clears it when that terminal goes to the back.
  Named here as the open residual of "the console too"; it needs a decision
  of its own (clearing the console as it leaves the front, or the console
  drawn by a process that obeys these rules).
- **The other sessions on a console.** A text login (`Screen::Text`) and a
  compositor that is not atomos's (`Screen::NodesBound`) hold their console
  as their terminal without this filter: their processes can switch the
  consoles from behind. A text login is an administrator's at the machine;
  the second has no profile of atomos's that runs it beside a person's
  session. Each gets the same rule when it does.
- **The render node and the attacker's program wait for stage 3.** The
  QEMU machine's card is bochs-drm, which has no render node, so rule 1's
  second half -- the render nodes stay the person's -- is tested nowhere
  yet; and no attacker's program tries `GETFB2` and `VT_ACTIVATE` there:
  root reads DRM's debugfs instead, and no session behind tries to switch.
  Both are the stage-3 run's, on the test laptop (Xe) and on AMD.

## Alternatives not taken

- **The login daemon as the one switcher** (with `CAP_SYS_TTY_CONFIG` and
  the caller checked by its pidfd): the daemon is a service account with no
  capability by design (M22.16), and it would hold a kernel right beside
  reading the shadow file.
- **`VT_ACTIVATE` on the session's controlling terminal** (desktopkiosk's
  amendment, and the coordination's choice of 2026-12-22 that it be the one
  way for every profile): no polkit needed, but the kernel cannot tell a
  session in front from one behind; door 2 stays open. This decision
  replaces that choice; the kiosk's switches go through logind as well, and
  no `VT_ACTIVATE` is left in the compositor (the coordinator, 2026-12-23:
  desktopkiosk's `atomos_compositor::console::VirtualTerminal` and
  `atomos_syscall::console` removed).
- **An interim way out for the kiosk's administrator** until the authority
  answers (an exception to the filter, or another carrier): nothing is
  released before 1.0, so no kiosk stands anywhere without its
  administrator's chord, and an interim way would be a makeshift (the
  coordinator, 2026-12-23). The kiosk waits for M4.125 instead.
- **No terminal for the compositor** (`StandardInput=null`, this block's
  first build): with the console nobody's terminal, any process of the
  person's could take it, since logind made it hers, and switch from it --
  door 2 wider than before. Its own review found it.
- **`GEM_FLINK` in the same filter:** a request nothing in the process
  makes, and one a compositor taken over needs no more than the picture it
  already has; rule 5 is a test of the kernel's table, as the study found.
- **A keeper that never gives up master** (the study's variant c'): it
  closes doors 1 and 2 by construction, but is a new privileged service
  that sees every picture; the owner chose one compositor per session.

## Consequences

- A person's process opens a card nowhere -- at a desktop, a kiosk or a text
  console. Programs that set modes themselves without logind (a DRM test
  tool run by the person, `kmscube` on a card) need root.
- Leaving the front costs a new GBM surface on coming back, and the screen
  is dark between two sessions until the hand-over's neutral frame exists.
- Until the authority ships, every Control+Alt+F*n* the person presses is
  refused, and nothing on the screen changes: the compositor asks first.
- A compositor that makes a request of the console's kind ends: a library
  that ever did would end the session, loudly, rather than switch.
- The kiosk's administrator chord switches only once the authority is on
  the kiosk image too, and **the kiosk is not releasable before M4.125**
  (the coordinator, 2026-12-23): until then its chord is refused as the
  desktop's is, the screen left as it is and the refusal said in the
  journal. That the chord reaches the administrator's console, with its
  breaker, is 07-authority's claim.

## Amendment of 2026-12-25: the cards' nodes in the compositor's `/dev`, and one way to draw

Block drawoncard (the detours review's finding SE-1, 2026-12-23). Rule 1's
sentence "The compositor's own `/dev` holds no card" is replaced: with no
person granted a card's node (rule 1 itself), the compositor's `/dev`
holds the cards' nodes too, `card0` to `card63` beside the render nodes,
each bound where it is (`Screen::NodesFromLogind`, M12.1). It opens none --
it cannot: a card's node is root's and the video group's, no account
atomos makes is in that group (`users.groups` refuses it to every
account, a service's as well, since a process of it becomes DRM's master
whenever no session holds the card: the coordinator, 2026-12-25), and the
compositor runs as the person (or the kiosk's account) with no
capability --, and the card it holds is still the one
logind's `TakeDevice` hands over. The nodes are there because Mesa names a
GPU's driver by the node of the descriptor it is given, which libdrm looks
for in `/dev/dri` (the inputlag block's measurement on the test laptop):
with the card's node there, Mesa draws on the descriptor logind hands
over, as Mutter's native backend does, and its buffers are scanned out by
the handles GBM holds for them on that open.

Drawing on the render node and sharing each frame and each cursor buffer
with the card by PRIME (`DRM_IOCTL_PRIME_FD_TO_HANDLE`, `GEM_CLOSE`) is
withdrawn: it existed only because the card's node was kept out of the
compositor's `/dev`. With it go the second, software path it needed where
Mesa could draw on a render node only in software (a virtual GPU without
3D), and `atomos-syscall`'s two requests, which nothing else made. One way
remains for every GPU: GBM and EGL on logind's card descriptor, with the
GPU's driver where Mesa has one for the card. Where it has none
(`bochs-drm`, a virtio GPU without 3D), Mesa's software rasteriser draws
on the same descriptor until the owner's D-20261224-1343 and -1346 (no
software drawing shipped, then none at all; carried by 01-gpurequired and
17-virgltests) take it away; no branch of the compositor's is that
rasteriser's. The render nodes stay the person's and the apps', and the
compositor tells its clients the GPU's render node as the device to draw
on (`zwp_linux_dmabuf_v1`'s main device), as Mutter does.

*Tests:* the session unit's test holds that the compositor's unit binds
exactly the cards' and the render nodes' of `/dev/dri`; the desktop
machine's QEMU test tries every card from inside the compositor's mount
namespace with its own user, group and groups and finds each refused, and
reads Mesa's renderer named on `/dev/dri/card0`, on `bochs-drm` and on a
virtio GPU, whose clients are told its render node; the kiosk's `kiosk:devices` claim tries every card there as
the kiosk's account; and on the test laptop (stage 3, through QA) the
renderer line names the GPU's own driver on `card0`.

A monitor on a second GPU -- a hybrid laptop's -- is not shown, and the
compositor says so as it opens the screen, until roadmap M22.9 draws for
a second GPU's outputs as Mutter does, a copy of each frame for them alone.
