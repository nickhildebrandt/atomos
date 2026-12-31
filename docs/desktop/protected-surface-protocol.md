# atomos_protected_surface_v1: surfaces left out of every capture

`atomos_protected_surface_v1` is a private Wayland protocol of atomos,
**version 1**. Its XML is
`crates/atomos-wayland-protocols/protocols/atomos-protected-surface-v1.xml`.
Its code is generated and checked in with the other protocols
([the protocols' code](wayland-protocols.md)). The compositor serves it in
`atomos-wayland`'s `protected_surface` module, answers who has a password
field in `atomos-compositor`'s `desktop::protected`, and leaves a marked
surface out by the one predicate every capture draws by,
`capture::leaves_out`. It is the user interface library's interface for a
secret on the screen
([decision 0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md);
roadmap M22.491; REQ-COMPOSITOR-25 and REQ-COMPOSITOR-26 in
[the compositor's specification](../specification/compositor.md)).

## Why

A password field whose text the person reveals shows a secret. So does
the protected dialog's question. A screenshot, a screen cast or a picture
the capture portal hands on must not hold it, and only the compositor,
which draws every capture, can promise that -- per surface, as Android's
`FLAG_SECURE` does per window. The library marks the field's surface
while it is revealed; the person sees it as ever.

## The requests

`atomos_protected_surface_manager_v1`, a global seen by every connection,
makes one `atomos_protected_surface_v1` for a surface
(`get_protected_surface`; a second is `already_constructed`). That object
has two requests besides its destructor, and one event:

| Message | What it does |
| --- | --- |
| `mark` | marks the surface protected from its next commit, where its client may (below); otherwise `refused` is sent at once and nothing changes |
| `clear` | clears the mark from the surface's next commit; always granted |
| `destroy` | the mark cleared from the next commit, as `clear` would |
| `refused` (event) | the last `mark` was refused; the surface is captured as before |

A request after the surface was destroyed is `no_surface`. The compositor
reads nothing of a request but the surface it names: a flag, nothing
parsed (decision 0113's line).

The mark is double-buffered state of the surface, applied with its commit,
a synchronised subsurface's with its parent's, and kept until a commit
clears it. A client that must not show its secret unmarked sends `mark`
and a `wl_display.sync`, and shows the secret only where no `refused` came
before the sync's `done`.

## Who may mark

The review of the library's design (section 12 A10) bounds the protocol,
so that no program can hide itself from captures:

- a client of a security role -- the protected dialog, the lock screen and
  the login screen (`ShellRole::is_trusted`) -- any surface of its own;
- any other client a surface of a tree whose root has the keyboard's
  focus, with a text input of the client enabled on it whose content
  purpose, as its last commit said, is a password or a PIN
  (`TextState::is_secret`).

The reason is asked for when the mark is, and not again while the
surface stays in its tree: a field revealed keeps its mark after the focus
moves on, until its client clears it. A mark is the tree's it was granted
in: where a marked surface leaves that tree -- its `wl_subsurface`
destroyed, or it or a surface above it made a subsurface of another -- its
mark is cleared at once, applied or waiting for a commit, and the marks
of the surfaces under it with it; a mark is asked for anew in the tree it
joins. A mark granted is said in the compositor's journal at notice, with
its reason, once of each client's connection
(`compositor-protection-granted`), so that a program that hides from
captures is on the record. Any other mark is refused, told to the client
and said in the journal at warning, once of each client's connection
(`compositor-protection-refused`).

The coordinator ruled on the review's question (2026-12-31, the design's
section 12 A10): a mark stays while its surface stays in its tree, a PIN's
field grants it as a password's does -- both are secrets the person
types -- and a grant is said at notice. "A declared security role" is
read as the roles the compositor already trusts (`ShellRole::is_trusted`),
as the trusted path's roles are declared in their programs' manifests.

A popup is a tree of its own: its surfaces may be marked only where the
popup itself has the keyboard. A window has the keyboard only once it is
shown, so an app cannot mark it before its first frame -- a secret is
revealed by the person's act, after the window shows.

## What a capture leaves out

A marked surface is left out of every capture as a surface of a trusted
role is (the module documentation of `atomos-compositor`'s `capture`; the
coordinator's ruling of 2026-12-27): not drawn,
and what lies beneath drawn in its place -- for a protected subsurface its
parent's pixels, for a window's own surface what lies beneath the window,
where nothing lies beneath the background --, never a fill, so that no
capture shows that something was left out. Every subsurface of a marked
surface goes with it, and where the marked surface is a window's own,
what the compositor draws for that window too: its dimming, its close
button and its caption -- icon and title -- in the overview. A popup is
not a subsurface: it is left out where it is marked itself.

Every capture of the compositor draws by one function,
`capture::elements`, which asks the one predicate,
`capture::leaves_out`, of every surface it draws: a screenshot of the
screen or of an area, with or without the pointer, the overview's
thumbnails in it, and every frame of an animation. The screen cast's
frames (roadmap M22.81) are planned to draw by the same function, and the
capture portal's chooser (47-capturepicker) to read the same predicate;
neither has landed yet.
