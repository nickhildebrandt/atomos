# atomos_motion_v1: the desktop's motions run on an app's layers

`atomos_motion_v1` is a private Wayland protocol of atomos, **version 1**.
Its XML is `crates/atomos-wayland-protocols/protocols/atomos-motion-v1.xml`.
Its code is generated and checked in with the other protocols
([the protocols' code](wayland-protocols.md)). The compositor serves it in
`atomos-wayland`'s `motion` module and runs its motions in
`atomos-compositor`'s `desktop::motion`. It is the user interface library's
interface for animations the compositor runs
([decision 0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md);
roadmap M22.489).

## Why

GTK draws the caret's blink itself. For 10 s after every keystroke its
frame clock ticks at 60 Hz. That wakes the app's main thread 93 to 197
times a second, at 13.7 to 16.9 ms of processor time a second, and the
compositor 167 times a second (the drawing study's measurement on a build
VM). The same holds for an overlay scroll bar that fades and a popover that
fades in.

With this protocol the app draws such a layer once, as a subsurface. Then
it names one of the desktop's motions and sleeps. The compositor draws the
layer at each frame at the motion's value, a pure function of the frame's
predicted presentation time (roadmap M22.6's rule), and repaints only the
layer's damage.

The idea is the one of Core Animation's render server, WinUI's independent
animations and Qt's animators. An app declares a motion; the compositor
runs it.

## The requests

`atomos_motion_manager_v1`, a global seen by every connection, has one
request besides its destructor:

```text
run(id: new atomos_motion_v1, surface: wl_surface, motion: uint,
    tv_sec_hi: uint, tv_sec_lo: uint, tv_nsec: uint, x: int, y: int)
```

It runs `motion` on `surface` from the surface's next commit. That is
double-buffered state, applied with the commit as `wl_surface.commit`
applies the rest; for a synchronised subsurface it is applied with its
parent's commit. The motion starts at the presentation time named. A time
of three noughts names the presentation of the first frame that shows the
layer after that commit.

`atomos_motion_v1` has a destructor, which stops the motion at once, and one
event:

```text
done(tv_sec_hi: uint, tv_sec_lo: uint, tv_nsec: uint)
```

`done` says the motion's end has come. Its time is the motion's start
and its duration: the presentation time its end value is shown from. It is
sent once, whether or not a person sees the layer then. A pulse never ends.

## The motions

Each motion is one of decision 0257's kinds. Its duration and curve are
its own, from `atomos-motion`, the one source of the desktop's motion. No
app can ask for another duration or curve.

| Number | Motion | What it does | Reduced motion |
|---:|---|---|---|
| 0 | `fade_in` | From nothing to the layer's own opacity, 200 ms on the desktop's fade (CSS's `ease`) | whole at its start |
| 1 | `fade_out` | From its own opacity to nothing, 200 ms on the fade, and left so | gone at its start |
| 2 | `move` | From the offset `x`, `y` to its place, 200 ms on the desktop's move (ease-out cubic) | at its place at its start |
| 3 | `pulse` | Dimmed to 55 % and back by turns, a second each way on the fade, until it is stopped | not played |
| 4 | `caret` | The caret's blink: shown 600 ms, then shown, fading out, hidden and fading in for 300 ms each, until 10 s after its start, then shown | the fades at once: shown 600 ms, hidden 600 ms |

Reduced motion is the person's setting (decision 0257, R20.10), read at
each frame, so that a pulse stops as the person asks. Nothing in production
sets it yet: the compositor's reduced motion is not read from the person's
settings (porting record D-39 of the compositor's port), and the reading of
the person's settings that will set it is M22.153's. Until then every
motion runs as its "What it does" says; only the tests give the
"Reduced motion" forms.

The caret's cycle is GTK 4.18's (`gtktext.c`): four equal quarters of
`gtk-cursor-blink-time` (1,200 ms), begun half a cycle after the last input,
stopped `gtk-cursor-blink-timeout` (10 s) after it. GTK fades linearly; here
the fade is the desktop's fade, as decision 0257 asks of the caret since
decision 0393.

The owner's question F3 (b) of decision 0393 is the caret: the fade
(recommended) or the hard blink -- shown 800 ms, hidden 400 ms, as GTK 3
blinked. Both are values of one table entry, `atomos_motion::CARET`. The
answer sets that value; no setting chooses between them.

A motion applies to the layer and to every surface of its subtree. An
opacity motion multiplies the opacity each surface is drawn at, together
with `wp_alpha_modifier_v1`'s factor where one is set. An offset motion
draws them displaced by the share of the offset still to go.

Input is picked by the places the layers were committed at, never by where
a motion draws them, as Core Animation hit-tests its model layer.

## What is checked

The compositor reads only numbers. Each is held to its table or bound, and
anything else is a protocol error:

| Error | When |
|---|---|
| `not_subsurface` | the surface is no subsurface |
| `motion_exists` | the surface has a motion object already |
| `invalid_motion` | the number is none of the table's |
| `invalid_offset` | an offset of a motion that moves nothing, no offset of a move, or one past 8192 logical pixels |
| `invalid_time` | nanoseconds of a second or more, or a time past 64 bits of microseconds |
| `too_many_repeating` | more than eight objects of repeating motions held by one client at once |

These numbers carry no path, glyph, program or scene, which is the line
decision 0113 drew for what the compositor reads from an app.

## What it costs the compositor

A motion asks for frames only while its value changes: during a fade, a
move or a pulse. While the value stays -- the caret's shown and hidden
quarters, a fade that is over -- it asks for none. It wakes the compositor
once, at the time the value changes next. A motion's end is told once at
its time; after that the motion wakes nothing.

The caret's fade therefore costs about 30 small frames a second for the
10 s after an input. A hard blink would cost about two a second.

A motion runs only while a person can see its window: the window placed, a
surface of its tree exposed, and the monitors lit. A window nobody sees
costs nothing; seen again, its motion is where it would have been, since
its value depends on time alone.

This is a departure from the library design's review, A10, which named the
motion's own surface: the window decides what is seen, not the layer. A
layer drawn at opacity 0 -- a caret in its hidden quarter, a fade at its
start -- never counts as exposed, since the scene counts a surface exposed
only where it draws something; a rule by the layer's own exposure would
never wake such a layer again. The cost of the window's rule is bounded: a
layer covered by another window, or by its app's own opaque subsurface,
still asks for frames while some part of its window shows, at most eight
repeating ones a client, which A10 allows already for eight pulses in
sight. A10's text says the same since (the coordinator's ruling,
2026-12-27). The objects of repeating motions one
client may hold are bounded (`atomos_wayland::quota::REPEATING_MOTIONS`,
eight). Destroying a motion's object stops it at once, so what runs is
never more than what a client holds (the library design's review, A10).

The session counts the drawn frames that drew a layer in motion, and the
times the loop was woken for a motion. It says both with its frame
statistics when it stops.

## The protocols beside it

- `wp_single_pixel_buffer_manager_v1` (wayland-protocols, staging): a
  buffer of one colour, scaled to any size by `wp_viewporter`. A caret or a
  scroll bar's thumb needs no memory of its app's. The compositor holds
  each such buffer as one pixel of four bytes. Mutter and wlroots do the
  same.
- `wp_alpha_modifier_v1` (wayland-protocols, staging): the factor a
  surface is drawn at, double-buffered. It applies to the surface alone,
  not to its subsurfaces.
