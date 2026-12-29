# 0116 -- The compositor's input: devices through logind, read by libinput, keymaps by xkbcommon

**Date:** 2026-12-20 · **Status:** amended; accepted (block D-3 of the desktop's
compositor; the dependencies are the owner's to confirm at review) ·
**Paragraphs:** §3, §5, §7, §14 ·
**Amended by:** D-20261229-1128 (the owner, 2026-12-29: a press on the
right side of a touchpad is a right click; section 2's amendment of
2026-12-29)

## Context

Until this block the compositor drew windows and read no input
(`docs/desktop/ports/compositor.md`, D-3). A session needs the keyboards,
mice and touchpads of its seat, a keymap the clients and the compositor
read keys by, a pointer image, and the window management that input
drives: focus, stacking, the switcher, moving, popups and their grabs.

Three questions had to be answered by atomos's rules, not by habit:

1. **Who opens the devices?** `/dev/input/event*` and the DRM card belong
   to root. A compositor that opens them itself must run as root or be
   given the devices' group, which is every session's keyboard at once.
2. **Who reads them?** The kernel's evdev events are simple for a key and
   hard for a touchpad: tapping, palm and thumb detection, quiet while
   typing, two-finger scrolling, click areas, acceleration, and a quirks
   database for the hardware that lies about itself.
3. **Who compiles a keymap?** Clients are handed a keymap in XKB's text
   format and read keys by it; the compositor reads its own bindings by
   the same keymap.

## Decision

1. **Devices are opened by logind, asked over D-Bus.** The compositor
   runs as the person whose session it is and has no right to any device.
   It finds its session (`XDG_SESSION_ID`, else `GetSessionByPID`), takes
   control of it (`TakeControl(false)`), and asks for each device by its
   numbers (`TakeDevice`); logind hands over an open descriptor and takes
   it back when the session leaves the front (`PauseDevice`), revoking
   input devices itself. This is Mutter's `meta-launcher.c`. D-Bus is
   spoken through `atomos-dbus`, synchronously (decision 0150; through the
   `dbus` crate over Debian's libdbus until its amendment of 2026-12-21,
   whose duplicate of the socket's descriptor, by `pidfd_getfd(2)`, the
   baseline's `@system-service` refuses). Each device's numbers are read
   from `/sys`, never from its node, so that the compositor's `/dev` holds
   none of the seat's; a signal is taken only from the
   unique name that holds `org.freedesktop.login1`, so no other client on
   the bus can forge one. A pause asked for is acknowledged
   (`PauseDeviceComplete`) once nothing is drawn, so that logind can hand
   the seat on at once; Mutter ignores it and lets logind time out.
   **Amended 2026-12-28** ([decision 0365](0365-the-lock-s-record-is-reached-by-its-compositor-alone.md),
   "The seat at a restart"): the session is the one the compositor runs
   in, asked as `GetSession("self")`, and its control is taken on the
   session's object `self`, the one the system bus lets `TakeControl`
   reach; `XDG_SESSION_ID` is not read.

   **Leaving the front never ends the session.** logind takes DRM's
   master before it says the session left; a frame the device refuses in
   between for want of it (`EACCES`, or `EPERM`) is dropped, its frame
   callbacks answered when the session is back, as Smithay's
   `DeviceInactive` and KWin drop it; any other refusal is still an error.
   A session started on a virtual terminal not in front, or switched away
   while it started, is away from its first turn: it draws nothing and
   lets its devices go until logind says it is in front. Away, the clients
   with the keyboard and the pointer are told they left, and the buttons
   held, the implicit grab and a move end; back, the focus is given again
   where it belongs. logind leaving the bus, which the bus itself says
   (`NameOwnerChanged`, taken only from the bus), ends the session with
   an error: every signal of a new logind would be refused, and the
   session could not follow its seat.

   **libseat was not chosen.** Its backends are logind (the same D-Bus
   calls, through sd-bus), seatd (a second root daemon the images do not
   run, beside logind, which already owns seats and virtual terminals) and
   a built-in one that needs root. It would add a C library and an
   indirection, and remove nothing: clean separation already holds, as
   logind is the one program with the job and the right, and the
   compositor needs neither.

2. **Devices are read by libinput.** Debian's libinput 1.28 is linked
   through the `input` crate (0.10, its `udev` and `libinput_1_28`
   features, no `bindgen`, no `log`), its udev backend assigned the
   session's seat and every device opened through logind in
   `open_restricted`. A reader of evdev in safe Rust was the other way;
   what libinput does for a touchpad is the decades of work CONTRIBUTING §3
   names as not worth matching, it is what Mutter reads devices with, and
   the HP laptops the desktop is tried on are in its quirks database. The
   `unsafe` stays in `input-sys`, a dependency like every other `-sys`
   crate; the compositor keeps `#![forbid(unsafe_code)]`. Each device is
   set as GNOME sets it by default (`org.gnome.desktop.peripherals`): a
   touchpad taps to click and drags with a tap, scrolls with two fingers
   and naturally, clicks by the number of fingers, and is quiet while keys
   are typed; a mouse scrolls the traditional way. Scrolling is told to
   clients as Mutter tells it: ten pixels and 120 parts to a wheel's click.
   A keyboard is lit as the locks are (`libinput_device_led_update`), and
   Caps Lock and Num Lock stay on across a switch of the virtual terminal.
   A device logind does not open is said, with logind's reason.
   **Amended 2026-12-29** (the owner, D-20261229-1128, narrowed by the
   coordinator's D-20261229-1131; block secondaryclick, roadmap M22.739,
   REQ-COMPOSITOR-23): a clickpad no longer clicks by the number of
   fingers, GNOME's `click-method` `fingers`, under which a press at the
   pad's lower right was a left click -- the owner's right click did
   nothing on the test laptop. It clicks by libinput's software button
   areas, GNOME's `areas` and libinput's own default for most clickpads: a
   press at the lower edge's right part is a right click, at its middle a
   middle click, anywhere else a left click, with libinput's own areas (the
   lower 10 mm, or 15 % of a pad under 67 mm high; the right button from
   five eighths of the width, the middle one from three eighths). It is set
   on every clickpad that offers it, also on the models whose libinput
   default is `fingers` (Apple's touchpads, Chromebooks, some System76 and
   Clevo laptops). Tapping is libinput's separate path: a tap of two
   fingers stays a right click and of three a middle click. Both at once,
   the corner and a press of two fingers, is not what libinput offers: it
   sets one click method a device
   (`libinput_device_config_click_set_method`, libinput 1.28.1 and 1.33.1),
   and under the button areas a press with no finger in a button area is a
   left click whatever the fingers, while a thumb resting in a button area
   gives that area's button to a press beside it
   (`tp_post_clickpadbutton_buttons`, which asks no touch whether it is a
   thumb). So a press of two fingers is a left click until an official
   libinput offers both; the owner was told so. Nothing outside libinput
   can add it cleanly -- a touchpad's events give the compositor neither
   the touches' number nor their places at a click, the hold gesture's
   finger count comes only after libinput's hold timeout and counts a
   resting thumb, and logind gives a device to one reader -- and the
   owner's rule is libinput's official releases, unpatched
   (D-20261227-2012-3). A pad of real buttons is offered no click method
   and keeps its buttons; no setting is added, as GNOME offers none beside
   the method. The choice is one constant,
   `atomos_compositor::input::libinput::CLICKPAD`, with its reason.

   libinput keeps what a call of its own queues -- the devices found when
   the seat is assigned, the release of every key and button held when it
   is suspended, the devices found again when it resumes -- in a queue its
   descriptor does not signal. The session reads it after each of these
   calls, as Mutter dispatches libinput after it suspends and resumes it:
   so a touchpad is set before its first tap is read, and a client hears
   the releases of Control and Alt before it hears the keyboard leave. The
   session reads its devices through a trait (`input::Devices`), which
   libinput's context and the tests' own devices implement.

3. **Keymaps are compiled by xkbcommon.** Debian's libxkbcommon through the
   `xkbcommon` crate (0.9, its default features off: neither X11 nor its
   Wayland helpers), with the `evdev` rules. The layout is the machine's,
   as the `keyboard` module wrote it into `/etc/default/keyboard` (one
   layout, Q-088); a file that cannot be read, or a layout XKB cannot
   compile, falls back to `us`, and the session says why. The keymap is
   handed to clients in a sealed memfd. Clients repeat keys themselves:
   `wl_seat` is served at version 9, with GNOME's repeat (a delay of
   500 ms, 33 a second). Version 10, where the compositor repeats, is
   later work. **Amended 2026-12-29** (block compositorinputs, roadmap
   M22.228; decision 0297, point 2): every keymap is compiled from the
   system's XKB data in `/usr/share/X11/xkb` alone -- a context without
   libxkbcommon's default places (`~/.config/xkb`, `~/.xkb`, `/etc/xkb`,
   `XKB_CONFIG_ROOT`, `XKB_CONFIG_EXTRA_PATH`) and without the
   environment's names (`XKB_DEFAULT_*`) --, since the compositor sees
   every key typed into the protected dialog (REQ-COMPOSITOR-20).
   **Amended 2026-12-29** (block inputdevices, roadmap
   M22.155): `wl_seat` is served at version 10. A keyboard of version 10
   is told a rate of 0 and the compositor repeats for it: the key held
   last, where the keymap says it repeats, is told `repeated` after
   GNOME's delay of 500 ms and then every 30 ms (its `repeat-interval`),
   to the client with the keyboard's focus, until it is let go, another
   key is pressed -- a modifier too, which would change midway what the
   held key types (Shift while A repeats ends the repeat) --, or the
   keyboard's focus moves, to another window, the lock screen or nobody:
   a key repeats only for the client it was pressed for, as a client that
   repeats itself stops at its keyboard's `leave` and repeats no key of an
   `enter`, so that Ctrl+W held closes one window, not one after another.
   A key the compositor takes never repeats. A keyboard of an older
   version is told GNOME's rate and repeats itself, as before.
   Version 11's pointer warp is not served.

4. **The pointer's image is the Adwaita theme's `default` cursor at 24
   pixels**, found as libXcursor finds it and read by the `xcursor` crate
   (0.3.12, pure Rust), a file of at most 4 MiB. Until a pointer is first
   used none is drawn, as Mutter draws none on a seat without a pointer.
   **Amended 2026-12-29** (block compositorinputs, roadmap M22.228;
   decision 0297, point 2): the file is the system's,
   `/usr/share/icons/Adwaita/cursors/default`, read there alone, no longer
   found as libXcursor finds it (`XCURSOR_PATH`, `~/.local/share/icons`,
   `~/.icons` first); the `xcursor` crate parses it (REQ-COMPOSITOR-21).

5. **Window management as Mutter's defaults have it.** A window that maps
   is focused and raised, and told it is activated only then. A press on a
   window focuses and raises it and reaches its client. A window that goes
   hands the focus to its parent, or to the window used before it. The
   keys the compositor keeps are GNOME's: Alt+Tab and Super+Tab switch
   between applications with gnome-shell's semantics (the second most
   recent first, the choice made when the modifier is let go, Escape
   cancels), Alt+`Above_Tab` between one application's windows, Alt+Escape
   raises the next at once, and Control+Alt+F1 to F12 switch virtual
   terminals through logind. **Amended 2026-12-22** (block desktopkiosk,
   roadmap M22.15; the coordinator, 2026-12-22, refined by the
   architecture review's round 10, R10-4): a key chord switches virtual
   terminals by the kernel's `VT_ACTIVATE` on the console of the session
   that holds it, its controlling terminal, and not through logind -- for
   every profile of the compositor: the desktop's Control+Alt+F1 to F12,
   the kiosk's administrator's chord and the greeter's alike. logind's
   `SwitchTo` asks polkit (`org.freedesktop.login1.chvt`) of every caller
   but root, and no image ships a polkit until atomos's own, in Rust,
   ships (D-20261222-2233; decision 0244), so it was refused
   (`AccessDenied`, found by the kiosk's QEMU test; the desktop had the
   same defect); the kernel lets the process
   whose controlling terminal the console is switch it, which a session on
   a console is, with no polkit dependency and no daemon between. The
   greeter's hand-over to the person's session (roadmap M22.17) is no such
   chord: the login daemon has logind activate the person's session, and
   each session's compositor switches only from the console it holds.
   **Amended again 2026-12-23** (decision 0293; the coordinator, 2026-12-23,
   replacing the amendment of 2026-12-22 above): a key chord asks logind's
   `SwitchTo` again, for every profile -- the desktop's Control+Alt+F1 to
   F12, the kiosk's administrator's chord and the greeter's alike -- and
   never the kernel's `VT_ACTIVATE`: the kernel lets every holder of a
   console switch it, in front or behind, so the compositor puts itself
   under a filter that ends it at any request of the console's kind
   (decision 0293, rule 2). The compositor asks logind first and lets go of
   its picture only after the yes; refused, it leaves the screen as it is
   and says why. logind refuses until atomos's authority answers its
   question for the switch (roadmap M4.125; polkit 128 was withdrawn on
   2026-12-22 22:33), and the kiosk is not releasable before it.
   Control+Alt+Delete is no binding (the owner, 2026-12-20): GNOME's
   `logout` asks first, with a 60-second countdown, and ending the session
   at once would lose every unsaved document to a habitual chord; it stays
   unbound, and reaches the client as any key, until the session has a
   dialog that asks. A popup is
   placed by its positioner and kept on the output, stacked directly above
   its own window (a child above its parent, as Mutter keeps a popup in its
   window's layer), drawn and picked only inside the geometry it was
   configured with, and dismissed once its parent is no longer shown. A
   menu's grab is granted, as Mutter's `meta_wayland_seat_get_grab_info`
   grants it, for its client's last press while that client still has the
   focus of the device pressed, and once: granted, the focus gone to
   another client, or the keyboard taken by the switcher, the press grants
   nothing more; a popup of the topmost grabbing popup nests in it with
   the same serial. The grab is ended by a press elsewhere or another
   client's window focused. **Amended 2026-12-24** (block pointergrab,
   roadmap M22.5; ESC-4 in the escape ledger): the release of a key its
   client was told of since that press names the press too, for a menu's
   grab and for an activation token, judged by the keyboard's focus; and
   the press grants until the next press, no longer once -- a press
   outside that dismisses a grab counts, and spends every serial before
   it, so that a grab the person dismissed is not taken again with an
   older serial (the coordinator, 2026-12-24). GTK asks with
   the newest serial it was told -- a key's release where the key was let
   go before GTK shows the menu it opened, or after its menu was granted
   for a submenu -- and asks again with the same serial where a menu bar
   moves from one menu to the next. Refused, the menu was dismissed before
   its first configure, GTK kept its popover open but never shown, and the
   window took no press and could not be moved until the app was started
   again. Mutter takes those serials for a popup at its first commit
   (`meta_wayland_seat_can_popup`, through
   `meta_wayland_keyboard_can_popup`'s last key-up serial) and for a token
   (`meta_wayland_keyboard_can_grab_surface`); the rule named above,
   `meta_wayland_seat_get_grab_info`, is Mutter's for a move, a resize and
   a drag, not for a popup. Mutter asks no focus for a popup; atomos keeps
   the focus, the stricter, and the focus gone to another client, the
   switcher, the session away or locked still end the press. A refused
   grab is said in the journal with the serials that decided it, and a
   menu or submenu granted its grab before it is first shown goes with its
   window or its menu as a shown one does. **Amended 2026-12-29** (block
   keysarrive, roadmap M0.622; the coordinator's ruling on the block's
   review, finding 1): every serial from the press up to the last key's
   release its client was told of names the press, not the release's alone
   -- for a menu's grab and for an activation token alike, asked by that
   client while it still has the focus of the device pressed. GTK names the
   newest serial it was told, and the compositor tells a key and then the
   modifiers it changed: a menu opened by Shift and F10, both let go before
   GTK asked, named the modifiers' serial told between the two releases --
   measured in a QEMU guest, Files' menu named 92, the press being 90 and
   the releases 91 and 93 -- and was refused. A serial in that range gives
   a client nothing its own press's serial does not: each was told to that
   client alone, between the press it was told of and the release of a key
   it held, and another client naming one is refused. Mutter grants the
   key's press or its release alone (`meta_wayland_keyboard_can_popup`,
   `meta_wayland_keyboard_can_grab_surface`), which here is the departure
   D-48 of the compositor's port (`docs/desktop/ports/compositor.md`).
   **Amended 2026-12-30** (block overviewkeys, attack-r33-1): the
   overview's opening ends a grab too. As it opens, every popup holding a
   grab but the overview's component's own is dismissed, the topmost
   first, and the last press is spent, as at the lock and a question of
   the protected dialog, so that no serial of before the opening --
   Super's press and release among them, which reach the focused client --
   grants a grab again; while the overview shows, the keyboard goes to its
   component or a menu of its own or the top bar's, never another client's
   popup (the rulebook's "Every letter typed after Super is the
   search's"). The close dialog shown over a window whose client does not
   answer ends that client's grab the same way, so that its keys are the
   dialog's. A popup holding no grab stays. Unlike the lock, the opening
   leaves the pointer's implicit grab of a button held across it: a button
   pressed before Super is let go where it was pressed (M22.751); the
   menu's own hold of the pointer ends with its grab. Mutter (51.0) keeps
   a client's popup grab under the shell's modal grab and only takes the
   focus from it; atomos ends it, the stricter.

## Consequences

- `atomos-compositor` links `libinput`, `libudev` and
  `libxkbcommon` beside decision 0113's Mesa libraries, which its
  `tests/linked.rs` holds; the build hosts install `libinput-dev`,
  `libudev-dev`, `libxkbcommon-dev` and `xkb-data` (`ci/host-setup.sh`).
- The devices' events are the one part no test outside a machine reaches:
  `input/libinput.rs` is excepted from coverage below the release tier,
  which measures it in the desktop machine of M12.1
  (`ci/coverage-machines.tsv`, roadmap M0.101). Everything they become is handed to the session as an `Event`,
  which the tests hand it themselves (`tests/input.rs`, the GTK test), and
  the session's reading of the queue after each call is tested with
  devices of the tests' own, whose descriptor never signals.
- New parsers, each fuzzed: the layout file (`read_keyboard_layout`) and
  the cursor file (`read_cursor`).
- A compositor switches virtual terminals only through logind's
  `SwitchTo`, where it has a seat and a terminal of its own: elsewhere it
  says that it cannot, and asks none (amendment of 2026-12-23). It holds
  its console as its controlling terminal (`TTYPath=` with
  `StandardInput=tty-fail`, as the desktop's and the kiosk's units have
  it), so that no other process takes it, under a filter against the
  console's requests (`atomos_compositor::console`, decision 0293). Since
  decision 0293's amendment of 2026-12-24 it holds no terminal: the
  console is held by a process of root's, the session's unit bound to it.
- Touch screens and drawing tablets (amendment of 2026-12-29, roadmap
  M22.155). A touch screen spans the whole logical space, as an absolute
  pointer does -- no screen of its own is mapped yet, as Mutter's
  `MetaInputMapper` maps one; each point goes to the surface it went down
  on until it is up, the first point focusing and raising the window
  under it as a click does, and never moving the pointer; three fingers
  or more that move past 8 pixels on the desktop, unlocked, are the
  desktop's swipe, gnome-shell's `TouchSwipeGesture`, and the clients
  touched are told their points were cancelled. A tablet's tool goes to
  the surface under it, held while its tip is down: a client that took
  the tool through tablet-v2 hears it there, one that did not hears the
  pointer, its tip the left button and the stylus's buttons the middle
  and right ones. The pointer's cursor follows the tool and shows where
  it is -- a cursor a client sets for the tool is taken and not drawn,
  where Mutter draws each tool's own --; while a client hears the tool
  through tablet-v2, the pointer is nobody's: that client is told no
  `wl_pointer` event, the cursor moves alone, and the pointer's focus is
  the surface under it again once the tool leaves the client; the tool's
  press counts as the pointer's for the grab of a popup it opens. A pad
  goes to the keyboard's focus. A tablet seat a client binds late is told
  at once what has the focus on its surfaces already: each pad's `enter`,
  then its groups' modes, and each tool's `proximity_in`, its tip's
  `down` where it is down. A pad's dials are counted from its groups, as
  the `input` crate reads no count of them; the feedback a client gives a
  pad's control is not shown, as atomos has no on-screen display for it
  (decision 0340's Wacom page is "none").

  Two figures of this amendment are atomos's own choices, not facts read
  from Mutter, which has neither in its tablet tool's code: the swipe's 8
  pixels, few enough that a swipe meant starts at once and enough that
  fingers landing a little apart or resting start none -- the distance at
  which GTK 4 makes a press a drag (`gtk-dnd-drag-threshold`'s default);
  and the stylus's lower and upper buttons heard as the middle and right
  buttons by a client that takes no tablet, because a person presses a
  pen's side button for what a mouse's other buttons do there -- paste,
  a context menu --, and the X server's drivers have mapped them so by
  default (`xf86-input-wacom`'s and `xf86-input-libinput`'s buttons 2 and
  3; known from their use, their sources not read for this amendment).
  Read from Mutter's mirror on 2026-12-29 (github.com/GNOME/mutter,
  branch main; gitlab.gnome.org refuses the lane): a pad's groups are
  told their mode after its `enter` (`meta-wayland-tablet-pad.c`,
  `set_focus`: the entry broadcast, then `update_groups_focus`, whose
  `sync_focus` sends the mode, then the buttons) -- confirmed, as built;
  and the tool's handler ends an event where a client of the tool has
  the focus (`meta-wayland-tablet-tool.c`, `CLUTTER_EVENT_STOP`), which
  the pointer being nobody's above follows. Mutter's merge requests
  !4538, !3724, !5026 and !5043 stay unread, the web refused in the
  block's sessions: the roadmap's M22.155 is "Built in part" with them
  named. Not done yet, named there too: a touch cannot move or resize a
  window, nor a stylus a client hears through tablet-v2 -- a move asks
  for a pointer's button held --; each touch screen and display tablet
  spans the whole space, mapped onto no head of its own.
- Not yet: text-input-v3, which needs an input method in the image
  (served since decision 0222, fcitx5 the input method; *amended
  2026-12-28*: no input method, text-input-v3 kept for a field's
  sensitivity, decision 0222 as amended);
  switching layouts with Super+Space, as there is one; touch screens and
  tablets (served since the amendment of 2026-12-29, roadmap M22.155:
  `wl_touch` with GNOME's swipe of three fingers, tablet-v2 at version
  2); the cursor on a hardware plane; resizing and maximising; the
  clipboard (D-10).
