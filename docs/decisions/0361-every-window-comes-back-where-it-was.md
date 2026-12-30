# 0361 -- Every window comes back where and as it was: the compositor keeps each app's windows' places

**Date:** 2026-12-25 · **Status:** amended; accepted: the owner's decisions of
2026-12-24 (14:34, D-20261224-1434-9, "V3: windows keep their places when
the desktop restarts"; 14:39, D-20261224-1439-2, "every app's window comes
back where and as it was -- place, size, full screen -- at every start and
after a crash"), approved in the chat at 14:38 (the other improvements as
recommended); the rules for several windows, displays,
dialogs and apps that size themselves, the record's form and place, and
the protocols' policy the lane's (windowplaces, roadmap M22.409) ·
**Amends:** the rulebook's R23.13 and R8.3 (the kit's `window_state`
removed) · **Amended by:** the coordinator's ruling on block
focusbyinput's review (2026-12-29: a window coming back takes no focus
by its showing; item 7) · **Paragraphs:** §3, §7, §12 · [the compositor's porting
record](../desktop/ports/compositor.md) ·
[decision 0269](0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) ·
[the protocols' code](../desktop/wayland-protocols.md)

## Context

A Wayland application cannot know where its window is: the protocol gives
it no position, and asks none of it. GNOME's apps remember their size and
whether they were maximised in their own settings (`window-width`,
`window-height`, `window-maximized`), and so did the atomos Desktop's,
through the kit's `window_state` (R23.13); where a window stood, on which
display and workspace, tiled or full screen, nobody remembered, and after
the compositor's crash every window came back at the cascade's next place.

The owner decided on 2026-12-24 that every app's window comes back where
and as it was -- in his words, if the window was in the middle the last
time, it is there again with exactly the same size, for all
applications, and if it was full screen, it is made so at the next start
--, after a crash "everything is where it was", for atomos's apps and
foreign ones alike, without a setting. A study of the same day
(sessionsurvival, 2026-12-24) found that the protocol made for it,
xdg-session-management (wayland-protocols' staging, 1.48 and later), has
no client in GTK 4.24.2 -- its public API is expected in 4.26 --, one in
Qt 6.10, Chromium's behind a flag, and none in Electron: a compositor that
waited for the protocol would give back no window of today's apps.

## Decision

1. **The compositor keeps every window's layout**, by what the window is
   known by, so that a foreign app needs nothing new: its place relative to
   its display's corner, its size floating, whether it is floating,
   maximised or tiled to the left or right half, whether it is full
   screen, its display and its workspace (`atomos_compositor::restoration`,
   `desktop::restore`).
2. **What a window is known by.** Its application's id and the tag its
   client gave it (xdg-toplevel-tag-v1, the Wayland form of X11's window
   role), which tells an app's main window from its preferences window; or,
   where its client named it in a session of xdg-session-management-v1,
   that session's id and the window's name in it. An empty tag tags
   nothing, and a tag longer than 255 bytes is not kept: the window is
   known by its application id alone. What a window is known by is
   followed while it is shown: tagged, or named in a session, after it
   first showed, it is kept as that from then on.
3. **Several windows of one app.** Each identity holds up to eight slots,
   in the order its windows closed, the window closed last first, behind
   the slots of those still open, which move up: so that one window opened
   again opens where the window the person worked in last was -- if it
   was in the middle the last time, it is there again --, and after a
   crash, which closes none, the windows open come back where each was.
   Two untagged windows of one app that come back in the other order take
   each other's places, which a tag or a session's name tells apart. A
   window opening takes the first slot no window of its identity shown
   now holds: two windows of Files come back as both were, and a third
   opens where the next stood. An identity unused longest goes first past
   256 identities, and past eight of one application -- tagged apart --
   that application's unused longest, so that an app that tags its
   windows anew without end pushes out only its own.
4. **Displays.** A layout is matched to its display by the connector's
   name, make and model together, else to a display of the same make and
   model on another connector, else to the display a new window opens on;
   a window given back there in place of its own, which is not shown, is
   kept as it was -- on its own display, at its place there -- until the
   person moves, resizes or lays it out anew, so that one start without
   the docked monitor does not lose the window's place on it.
   Wherever it lands it is wholly
   on that display's work area: its size no larger than the area, its
   place moved onto it -- also on a display that is smaller now or has
   another scale. A layout's size is never below what the window says it
   can be, nor above it; a window whose least and greatest sizes are one
   keeps that size, also where it is larger than the work area, its corner
   on it.
5. **Dialogs, never.** A window with a parent is placed over its parent
   as before and kept nowhere, as are the shell's own parts and a kiosk's
   program.
6. **Apps that size themselves.** A window given its kept size in its
   first configure and drawn at another size keeps its own size, held
   wholly on the work area at its kept place; a window whose least and
   greatest sizes are one keeps that size and gets its place back. A
   window that cannot be maximised or tiled now floats where it floated.
   A window its client asks to be maximised or full screen before it first
   shows is so -- the client's own word, as a player started full screen,
   comes before what was kept -- and its place and size floating are given
   back.
7. **Its workspace, and what the person saw.** A window comes back on its
   workspace -- the last there is where fewer are. What the person sees --
   the workspace shown, the window focused, the windows open -- is kept
   with the layouts as it changes, but not from a window's closing until
   the person's next key or button press, so that the windows a logout or
   a crash closes one by one leave it as the person last saw it. As the
   compositor starts from it, the windows open at the end are awaited: one
   coming back on the workspace shown takes the focus there, as every new
   window does; one coming back on another workspace does not, so that no
   window coming back switches the workspace. Once the last is back, the
   window focused at the end is focused again, which shows its workspace,
   or, where none was, the workspace shown at the end is shown. A window
   that never comes back -- its program closed it, or is not started
   again -- ends the wait at the person's first key or button press, which
   gives back nothing: the person has begun; no timer ends it, as no time
   tells a slow start from a window that never comes. The workspace kept is the one
   the window was put on -- the one shown as it first showed, the one it
   was given back, the one the person moved it to --, not the number the
   dynamic workspaces give it as others empty: a window given back to the
   third workspace while only two are there keeps the third for the next
   start, and a window whose workspace moves down as one below it empties
   moves with it only where it stood where it was put.
   **Amended 2026-12-29** (a coordinator's amendment, not the owner's:
   the coordinator's ruling (a) on the review of block focusbyinput,
   roadmap M22.7, the rulebook's R22.88, after attack-r1's finding
   attack-r1-1): a window coming back while the others are awaited takes
   no focus by its showing, on the workspace shown no more than on
   another; it comes back without the focus, the least recent of the
   windows and wanting no attention, until the last is back and the window
   focused at the end is given the focus back. "As every new window does"
   no longer holds: no window is focused for showing (R22.88). A window is
   known by the application id and tag its client names, which any client
   may name, so a window that only looks like the one the person left
   took the person's first keys -- a password typed into what seemed the
   terminal of the last session. The person's first act that ends the
   wait is a key or a button pressed, or a touchpad's gesture begun: the
   one mark of the person's act that also voids the activation tokens
   made before it.
8. **When it is kept.** At every change that settles -- a move, a resize,
   a mode -- never while the person drags the window or its edge, so that a
   drag is kept once, where it ends; the record written on the
   compositor's thread of its own, the newest alone, at most once a second
   -- the first after a quiet while at once, the last at the compositor's
   end at once --, so that a client that changes its window at every frame
   costs a write a second and a crash loses at most the last second's
   changes, by the one way a file's content is replaced
   (`atomos_syscall_process::replacement`, CONTRIBUTING §5d rule 52): the
   new record written beside the old, unnamed where the file system
   allows, synced before it is named and its directory after, so that a
   crash or a power cut leaves the old record or the new one, never half.
   A record that cannot be read is moved aside by the same module's move.
   The record is read as no
   link and without waiting, so that a named pipe in its place cannot hold
   up the start, and anything but a file there is not read.
9. **Where.** `windows.json` in the person's
   `$XDG_STATE_HOME/atomos-compositor` (`~/.local/state`, the XDG base
   directories' place for what a program keeps between its runs and
   nothing a person carries elsewhere as settings), bound into the
   session's confinement alone of the home (`BindPaths=`, `--state`) as
   a place the person owns, the way every program of the person's session
   sees the person's own (`PersonsOwn`, from
   `atomos_programs::COMPOSITOR_HOME_PLACES`; the coordinator's ruling of
   2026-12-25: one way): it and each directory it is in made at every
   start before the session, the person's and closed, by the storage
   module's rule of session places, from the same list the bind is
   written from, and judged by the object as the compositor starts. JSON,
   every field named and none unknown, bounded: 4 MiB, 256 identities,
   eight of one application, eight slots each, names of 255 bytes, places
   within 2^20 pixels, and what the person saw naming kept windows alone. A
   record that does not read is set aside as `windows.json.unreadable` and
   said, and the compositor starts with none.
10. **The protocols.** xdg-toplevel-tag-v1 and xdg-session-management-v1,
    both public; every reason a client gives is answered alike; a
    session's id is 128 bits of the kernel's randomness in hexadecimal --
    no secret, as a client that guessed another's would only take over
    where its windows go --; an id that names no session, of any length,
    is a new session, as the protocol says; a window named by
    `restore_toplevel` is told
    `restored` before the configure that gives it back, one named by
    `add_toplevel` opens anew and is kept from then on; a window whose
    session ends -- destroyed, removed, taken over -- is kept as its
    application's window from then on, as any other.
11. **One place.** The apps' own stores of their size are gone: the kit's
    `window_state`, every app's `window-width`, `window-height` and
    `window-maximized`, and the sizes the Text Editor's and the
    Calculator's sessions kept. No setting.

## Consequences

- An app gives no tag and names no session today: GTK 4.24.2 has neither.
  Its windows are known by their application id alone, which is every
  window of the atomos Desktop's apps but their dialogs. **Owed:** once
  GTK ships its session API (4.26), the kit names each main window in a
  session and tags each other window, so that an app's preferences window
  is told from its main window.
- An application's id is what its client says. A client can say another
  app's id and so open where that app's windows were: where windows go,
  nothing more. **Owed** (M22.409, M22.13): keying by the app's systemd
  unit instead, with the dock, which knows it.
- The bound of the writes, measured on a build VM (2026-12-25, the
  compositor's test
  `a_window_that_changes_at_every_frame_is_written_at_most_once_an_interval`):
  a client that tags its window anew at each of 200 exchanges, 39 ms in
  all, cost 149 writes of the record without the bound -- each with two
  flushes to the disk -- and one with it, the newest of the rest written
  once the interval is over or at the compositor's end.
- The compositor gains one directory of the person's home, writable, and
  nothing else of it; the session's unit waits for the home's mount
  (`RequiresMountsFor=`). Root's `systemd-tmpfiles` makes it and the
  directories it is in the person's at every start, through the rule of
  the places a session's programs see, refusing a link as it does every
  unsafe path.
- The Text Editor refuses a session file written before this decision,
  which kept the window's size, as it refuses any file of another shape:
  no compatibility before 1.0.
- A person's window places stay with the person's home, also when the
  machine is another.
