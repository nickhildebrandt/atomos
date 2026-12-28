# 0293 -- The graphics device's five rules: the card the compositor's alone, switches by the front, pictures gone when away or locked, no global names

**Date:** 2026-12-22 · **Status:** accepted (the owner, by voice,
2026-12-22 22:16: one compositor per session, "the five rules, each with a
test"; block graphicsdevice); amended 2026-12-24 (block consolekept,
roadmap M22.185, the way decided by the coordinator on 2026-12-24: the
console held for the session's life by a process of root's, the compositor
holding no terminal; rule 2) · **Paragraphs:** §3, §5, §7, §12 · roadmap
M22.185, M22.16, M22.17 · **Builds on:**
[0113](0113-the-graphics-exception-crate.md),
[0116](0116-the-compositor-s-input-through-logind-and-libinput.md),
[0157](0157-kernel-mode-setting-through-atomos-syscall.md),
[0219](0219-the-compositor-s-privileged-interfaces.md) · **Amends:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (SC-12 gains a load
of the low half of a call's second argument, rule 2),
[0203](0203-udf-mounted-read-only.md) (`/etc/udev/rules.d` is a place the
hardening lives now, rule 1) · **Amended 2026-12-24** (displaybushooks,
roadmap M4.179: rule 3's wait ends in logind's answer, not the session's
belief) · **Amended 2026-12-28** (block drawoncard2: the cards' nodes in the
compositor's `/dev`, one way to draw, and the drawing step's hold,
[below](#amendment-of-2026-12-28-the-cards-nodes-in-the-compositors-dev-one-way-to-draw-and-the-drawing-steps-hold))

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
   *(Amended 2026-12-28, below: its `/dev` holds the cards' nodes, which
   it cannot open, and the card it holds is still logind's.)* A
   copy into a directory udev reads rules from is refused (`files`, Q-099).
   *Tests:* the hardening module's (the rule laid, and read by
   `udevadm verify`), the claim `hardening:graphics_device/cards_for_no_person`
   on every machine, and the desktop machine's QEMU test: every card refused
   to the person in front, from a login of hers.
2. **Only the session in front and the login daemon switch.**
   - The console is held for the session's life by a process of root's,
     never by the compositor (amended 2026-12-24, block consolekept; the
     coordinator's decision). The kernel gives a console to one session as
     its terminal, so no other process of the person's can take it -- and
     it would otherwise: logind makes the console the person's own file as
     the session takes control (`session_prepare_vt`), and a console no
     session holds is any of the person's processes' to open and take as
     its terminal. A session leads its console only while its leader lives
     and holds it: the compositor, in the person's name, could be ended by
     any process of the person's, give the console up (`TIOCNOTTY`), or
     have its last descriptor closed -- its PAM process, `(sd-pam)`, ended,
     logind's control released and taken again -- and a process of the
     person's took the console each time and switched from it (the block's
     measurements on the
     desktop machine, below). So the session's unit gives the compositor no
     terminal and no console in its `/dev`; `<unit>-console.service`, which
     the `systemd-unit` module writes beside every compositor's session's
     unit, runs `atomos-init hold-the-console` as root with no capability
     and no socket, the console its standard input and the controlling
     terminal of a session it leads (`StandardInput=tty-fail`), reset and
     hung up around it. The holder makes sure it leads the session whose
     terminal the console is, says so, and holds the descriptor and nothing
     else -- no device of the seat, no input, no answer to anyone -- until
     the session's stop. The session's unit is bound to it (`BindsTo=`):
     the holder gone, the session ends. A text session's program still
     holds its console itself. *(2026-12-28, the coordinator on
     servicehangs' review:)* the holder is watched for no sign of life
     (D-20261224-1434-20 item 1): its program is one blocking wait with no
     loop of its own, and one stuck in the kernel still holds the console;
     its unit's kind says so by this rule (`Kind::Waiting`, "decision 0293,
     rule 2"), and a second such unit is refused until it states a decision
     of its own.
   - The compositor on a device's screen, the console's, as the first
     thing it does -- its command line read, and before a thread, a client
     or a library that could be steered -- puts itself under a
     seccomp filter that ends it at any `ioctl` of the console's own kind
     (`linux/vt.h`, `_IO('V', n)`, requests 0x5600 to 0x56ff): `VT_ACTIVATE`,
     `VT_SETACTIVATE`, `VT_RELDISP` and `VT_SETMODE` among them. A filter
     is kept through every `fork` and `execve` and nothing lifts it, so
     neither the compositor nor anything it starts switches the consoles,
     in front or behind, even taken over; it needs none of it, since its
     switches are logind's. SC-12 (0139) gains one kind of instruction for
     it: a load of the low half of the call's second argument, which is all
     of `ioctl`'s request as the kernel reads it (an `unsigned int`).
     Where the kernel refuses the filter, the compositor does not serve. A
     headless screen has no console to guard, and the filter is not asked
     there: the tests' compositor, among them one run under Valgrind's
     memcheck, which answers `seccomp(2)` with `ENOSYS` ("unhandled
     amd64-linux syscall: 317", 3.24.0). No option or variable turns the
     filter off on a device's screen.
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
     `VT_OPENQRY`, and the compositor asked for a device's screen under
     memcheck, whose `ENOSYS` refuses the filter, ending before it serves
     -- its refusal its first line, and nothing open at its end but the
     three descriptors it was given. The holder's: its process's state read past a name with
     brackets, a device's number written as the kernel writes a terminal's,
     a terminal that is not its session's refused, and the program held on
     a pseudo-terminal until its stop (`0`) or until the terminal is hung
     up under it (`1`). The `systemd-unit` module's: the holder's unit and
     the session's bound to it, and a console held by anything but its
     holder refused. The QEMU test: the holder, root's with no capability,
     out of the out-of-memory killer's reach (`OOMScoreAdjust=-1000`, read
     from the running unit and from its `oom_score_adj`), leads the session
     whose terminal tty1 is and said so; the compositor's
     process holds no terminal, has no capability, has `no_new_privs` and
     a filter, and said it put itself under it; the person's login -- a
     session leader with no terminal -- opens tty1, which logind made hers,
     and does not
     get it as its terminal; logind refuses her a switch; her own chord,
     pressed on the machine's keyboard, is refused by logind
     (`org.freedesktop.DBus.Error.AccessDenied`, no owner of polkit's name
     on the bus) and leaves the screen as it was; on the kiosk's machine
     the administrator's chord, refused the same way, leaves every picture
     the program's and the same compositor and program in front, and the
     kiosk session's own test (`tests/kiosk.rs`) holds that the chord asks
     logind and is said refused. Once the authority answers, that refusal
     is what breaks if the rule is missing. Last, the console against every
     way the person's processes took it while the compositor held it, each
     accepted then (the block consolekept's runs on the desktop machine,
     below, and again without the holder, the unit as it was) and refused
     now, while a process of the person's -- the leader of a session of its
     own with no terminal -- opens tty1 and asks a switch over and over,
     and opens it every time: the compositor ended by that process; a
     compositor taken over, a stand-in in its place in the session's own
     unit, that has logind take control, finds no console in its `/dev`,
     gives up a terminal it has not (`TIOCNOTTY`, refused) and asks a
     switch (refused); and one that ends its session's `(sd-pam)` and has
     logind release control and take it again. Last, the holder ended by
     root: the session ends with it and the consoles are put back on the
     screen, and the window between is said (below, "What waits").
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
   (`SWITCH_WAIT_US`), logind is asked whether it still has the session in
   front (its `Active`), and the session follows the answer, said with it:
   still in front, the screen is drawn again; away, the session leaves the
   front as at logind's word; no answer within logind's bound (`ANSWER`,
   5 s), the screen stays let go, nothing is drawn on a guess, logind is
   asked again after another wait, and the session says the fault once
   and its answer when it comes; a refusal, an answer of another shape, or
   a logind gone from the bus ends the session, as where logind left the
   bus (amended 2026-12-24,
   displaybushooks, roadmap M4.179: the screen was drawn again on the
   session's own belief, and a leaving still on its way left two sessions
   each drawing as shown, the kernel refusing the one that was no longer
   master). The event of a flip whose
   framebuffer went with the session's picture completes no frame: it never
   removes the framebuffer on the screen. A switch the session did not ask
   for -- root's, the login daemon's, a text session's from behind -- is
   forced: logind gives the master on and then tells the session, which
   lets go as it is told; that window is named under "What waits". *Tests:*
   the session's (a refused switch tells the screen nothing; an accepted
   one lets go after logind was asked; after the wait logind asked, and
   drawn again where it says in front, left where it says away, asked
   again where it does not answer in time, ended where it is gone), and
   the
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
- **The console between its holder's end and the session's.** The holder
  is root's, and no process of the person's can end it: root alone can.
  The kernel's out-of-memory killer cannot, for the holder's unit takes it
  out of the killer's choice (`OOMScoreAdjust=-1000`): it holds one
  descriptor and no data, so its end would free nothing. Nor can a kill
  of the workload's whole slice (decision 0152), which the session's unit
  stands in: the holder stands in the agent's layer (`base-agent.slice`),
  beside the logins it keeps a way in for (amended 2026-12-25: laid in
  the workload's slice first, it was killed with the kiosk's browser and
  the session's unit, and its failure put the consoles back on the screen
  for good). The QEMU
  test reads the value from the running unit and from the holder's
  `oom_score_adj` (the coordinator, 2026-12-25). Whoever is root needs no
  race for a console, so the window is accepted and named here (the
  coordinator, 2026-12-25). The kernel frees a console
  as its session's leader ends, and the session's unit stops only once
  systemd has seen the holder's end; until logind gives the console back
  to root as the session ends, the console is the person's file and no
  session's. Measured on the desktop machine (2026-12-24): root's
  `SIGKILL` to the holder at 681.396 s of uptime, a process of the
  person's that raced for the console took it at 681.40 s and its
  `VT_ACTIVATE` was accepted; the consoles were on the screen at 681.63 s
  and the session stopped at 682.54 s, the console root's again. Closing
  it needs the console no file of the person's while a session holds it,
  which logind's `TakeControl` makes it (`session_prepare_vt`), or the
  person's processes kept from virtual consoles by their control groups'
  device policy -- each a decision of its own, and neither taken while
  root alone can open the window. The QEMU test holds that the session
  ends and the console is root's after, and says what the racer did.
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
  door 2 wider than before. Its own review found it. The compositor holds
  no terminal now (amended 2026-12-24) because the console is the
  terminal of its holder's session, which no process of the person's can
  end.
- **The compositor holding its console, its filter ending it at
  `TIOCNOTTY`** (block consolekept's first round, 2026-12-24): a leader of
  tty1 in the person's name that gave it up handed it to a process of
  the person's in the same hundredth of a second, which switched the
  consoles (`VT_ACTIVATE` accepted) and again three seconds later; the
  filter closed that way, but not the two past any filter on `ioctl`: the
  compositor's end -- the person's `SIGKILL` to it, the switch accepted 10
  to 40 ms after, and the same at a clean stop of the session -- and the
  console's last descriptor closed through logind -- `(sd-pam)` ended,
  control released and taken again, the switch accepted, which
  `(sd-pam)`'s descriptor had refused through 2.9 million tries while it
  lived.
  `setsid` was no way (the leader's refused with `EPERM`, a child's
  session took nothing: 617,448 tries refused). The coordinator chose the
  holder; with it, the filter's branch for `TIOCNOTTY` went, since the
  compositor has no terminal to give up.
- **No virtual console the person's apps can open**
  (`InaccessiblePaths=` on the units of the person's user slice): it
  leaves the person's remote and text logins able to open it, and takes a
  device from every app; the holder closes the console to all of them
  alike.
- **`GEM_FLINK` in the same filter:** a request nothing in the process
  makes, and one a compositor taken over needs no more than the picture it
  already has; rule 5 is a test of the kernel's table, as the study found.
- **A keeper that never gives up master** (the study's variant c'): it
  closes doors 1 and 2 by construction, but is a new privileged service
  that sees every picture; the owner chose one compositor per session.
  The console's holder (amended 2026-12-24) is no such keeper: it holds
  the console's descriptor alone -- no card, no master, no input device,
  no picture, no socket and no answer to anyone -- in root's name with no
  capability, and does nothing while it holds it. What it closes is the
  console's terminal, which the kernel ties to a session's leader; every
  device of the seat is still the compositor's from logind.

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

## Amendment of 2026-12-28: the cards' nodes in the compositor's `/dev`, one way to draw, and the drawing step's hold

Block drawoncard2 (the detours review's finding SE-1, 2026-12-23; the
coordinator's one text of 2026-12-28, after archreview-r94 R94-2 and r101
R101-3). Rule 1's sentence "The compositor's own `/dev` holds no card" is
replaced: with no person granted a card's node (rule 1 itself), the
compositor's `/dev` holds the cards' nodes too, `card0` to `card63` beside
the render nodes, each bound where it is (`Screen::NodesFromLogind`,
M12.1), the list made by one function. It opens none -- it cannot: a
card's node is root's and the video group's, no account atomos makes is
in that group (`users.groups` refuses it to every account, a service's as
well, since a process of it becomes DRM's master whenever no session holds
the card: the coordinator, 2026-12-25), and the compositor runs as the
person (or the kiosk's account) with no capability --, and the card it
holds is still the one logind's `TakeDevice` hands over. The nodes are
there because Mesa names a GPU's driver by the node of the descriptor it
is given, which libdrm looks for in `/dev/dri` (the inputlag block's
measurement on the test laptop): with the card's node there, Mesa draws on
the descriptor logind hands over, as Mutter's native backend does, and its
buffers are scanned out by the handles GBM holds for them on that open.
Its console stays out of its `/dev` (rule 2).

Drawing on the render node and sharing each frame and each cursor buffer
with the card by PRIME (`DRM_IOCTL_PRIME_FD_TO_HANDLE`, `GEM_CLOSE`) is
withdrawn: it existed only because the card's node was kept out of the
compositor's `/dev`. With it go `atomos-syscall`'s two requests and their
two unsafe sites, which nothing else made, and the compositor's second
branch beside it. One way remains for every GPU: GBM and EGL on logind's
card descriptor, and no branch of the compositor's depends on which
renderer Mesa makes there. The compositor opens no node of the GPU before
the card: it waits for the card as the drawing step does, makes its
renderer on the card, and says the drawing step's warning where that
renderer is not what the session's units were started for. How the
drawing step chooses is unchanged here; taking software drawing out of
everything atomos ships is 01-gpurequired's, after 02-virgltests
(D-20261226-1715-2, D-20261224-1343). The render nodes stay the person's
and the apps', and the compositor tells its clients the GPU's render node
as the device to draw on (`zwp_linux_dmabuf_v1`'s main device), as Mutter
does.

The drawing step (`atomos-drawing.service`) opens the card's render node
to decide, and holds that open from its first open until the compositor
has the card, for one reason alone: the kernel counts a DRM device's opens
over all its nodes and, at the last close, puts its console's own picture
on the screen. The hold is a type of its own (`drawing::Hold`) that draws
nothing: the renderer the step made to decide is let go as soon as it
answered, and nothing is made on or read through the held open.

*Tests:* the session unit's test holds that the compositor's unit binds
exactly the cards' and the render nodes' of `/dev/dri`; the desktop
machine's QEMU test tries every card from inside the compositor's mount
namespace with its own user, group and groups and finds each refused, and
reads Mesa's renderer named on `/dev/dri/card0`, on `bochs-drm` and on a
virtio GPU, whose clients are told its render node; the kiosk's
`kiosk:cards` claim tries every card there with the compositor's
credentials as the kernel holds them -- its user, group and supplementary
groups from `/proc/<pid>/status`, so that a group a drop-in adds counts --
and its breaker adds `video`; the
virtio GPU's hand-over test holds that no picture between the firmware's
logo and the session is black, with the drawing step letting go at the
card's open; and on the test laptop (stage 3, through QA) the renderer
line names the GPU's own driver on `card0`. On both QEMU machines the
compositor drew on the card before this amendment too -- `bochs-drm` has
no render node, and Mesa has no driver for a virtio GPU without virgl --
so there the renderer line shows the path kept, not changed; the change
is held by the unit's binds, the cards refused in the namespace, the
virtio GPU's clients told `226:128`, and no warning of the drawing step's
in the desktop's journal; the GPU's own driver on the card the laptop
alone shows.

A monitor on a second GPU -- a hybrid laptop's -- is not shown, and the
compositor says so as it opens the screen, until roadmap M22.9 draws for
a second GPU's outputs as Mutter does, a copy of each frame for them alone.
