# 0232 -- The compositor draws the overview; the shell is told, never shown, the windows

**Date:** 2026-12-21 · **Status:** amended; accepted 2026-12-21 by the
owner's voice (03:52, D-20261221-0352 in the owner's register: the shell and the compositor stay separate
processes, and the overview's window layout is drawn by the compositor),
recorded by the window-management block (M22.7); amended 2026-12-23 by the
owner's voice (02:51, D-20261223-0251-2: no layer shell), recorded by the
block layershellout · **Paragraphs:** §5, §15.16 · **Amended by:** the
owner's answer D-20261223-0251-2 (2026-12-23 02:51: the compositor offers
no layer shell)

## Context

The activities overview shows every window of a workspace scaled into a
slot, and a strip of the workspaces with their windows in miniature. In
GNOME, the shell and the compositor are one process, so the overview simply
draws the windows' textures. atomos keeps them as two processes (the owner,
2026-12-21: "more robust than GNOME's single process"; Q-641: the compositor
starts and supervises the shell's components). The block's brief asked for
window thumbnails to be handed from the compositor to the shell.

## Decision

> **Amended 2026-12-27** (roadmap M22.262, block desktopshell): the
> component this record calls "the shell" is the desktop shell, its word
> in every current text, its name `de.ts13.atomos.DesktopShell` and its
> protocol with the compositor `atomos_desktop_shell_v1`, so that "the
> atomos Shell" names the adopted fish alone (D-20261223-0426).

1. **The compositor draws the overview's windows and the workspaces' strip
   itself** (`atomos-compositor::desktop::{overview, expose}`): no window's
   pixels leave the compositor, and there is no readback or copy.
2. **The shell is told the overview's state, not shown it.** One private
   protocol, `atomos_shell_v1` (`atomos-wayland::shell`), carries the
   windows by number with their application id, title and workspace, the
   focus, the workspaces, the overview's state and each window's slot, and
   the switcher's entries. It also carries the components' requests:
   activate, close, switch, move, and the overview's areas, which are held
   to the output. Only clients the security-context gate admits as shell
   components may bind it (`atomos_wayland::access`).
3. **The shell's parts are ordinary `xdg_toplevel`s placed by their role**
   (`ShellSurface`: the top bar, the overview's component, the switcher,
   a notification's banner). They are never focused, managed or listed as
   applications. The overview's component is a transparent, output-sized
   toplevel that takes input only on its widgets.

## Alternatives

- **Thumbnails handed to the shell** (the brief): every window's pixels
  would become readable by another process. That widens what a compromised
  shell sees, and costs a copy or readback per window per frame while the
  overview animates.
- **Sharing the windows' buffers (dmabuf) with the shell**: no copy, but
  still every window's content is visible to the shell, and the shell
  would need its own scene graph. The same privilege, for nothing the
  compositor cannot draw.
- **layer-shell for the shell's parts**: GTK needs gtk4-layer-shell for it,
  and roles fit the shell's fixed parts better than layers chosen per
  surface. *Struck 2026-12-23 (the amendment below):* the protocol lane
  kept the protocol served for programs other than the shell's.

## Consequences

- The shell cannot draw the windows in its own style. Rounded corners,
  shadows and the animation curve are the compositor's (port document
  D-21).
- The protocol is small, numeric and bounded. Changes are recorded only
  while a component is bound, and replace one another per thing.
- Reversing this means a buffer-sharing path and a privilege grant for the
  shell; the protocol's window numbers would stay.

## Amendment of 2026-12-23: no layer shell (the owner, by voice, 02:51)

**What changed.** Asked whether a program may fix itself to the screen's
edge through wlroots' `zwlr_layer_shell_v1`, the owner answered that atomos
need not support it, since GNOME does not support it either
(D-20261223-0251-2). The compositor therefore offers the protocol to no
client: the alternative above no longer keeps it for any program, and
the block layershellout removed it whole -- its pinned XML and generated
code (`atomos-wayland-protocols`), the module and its privilege
(`Privilege::LayerShell` of `atomos_wayland::access`, gone with it),
the compositor's arrangement of layers, the two fuzz targets and the
tests. Point 3 is now the only way a surface of the shell is placed.

**What stays, named for what it is.** The shell's own parts are stacked by
their role above the applications' windows -- the overview's component,
the top bar, a notification's banner, the switcher, in that order, the
top bar beneath a window shown full screen -- and the work area is the
primary output less the top bar's height (`atomos-compositor`'s
`desktop` and `desktop::window`). A popup is made with its parent, as
Mutter asks: xdg-shell lets another protocol name a popup's parent, and
none that atomos serves does (`xdg_wm_base.invalid_popup_parent`).

**The person's own tools.** An on-screen keyboard and the accessibility
tools are atomos's own parts, never a program the person installs that
places itself. The input method's role places its popup at the field's
cursor (`zwp_input_popup_surface_v2`, decision 0222). The on-screen
keyboard gets a role of its own (decision 0222), placed by the compositor
as the shell's parts are; that role, and its height taken from the work
area at the bottom edge -- the room the layer shell's exclusive zone would
have reserved --, are not built yet and are roadmap M22.13's open item.
*(Amended 2026-12-28, decision 0222 as amended: the input method and its
popups left with D-20261227-2016, and the on-screen keyboard is not in
1.0, D-20261227-2253-8; neither role is kept.)* A magnifier is drawing, so
the compositor's own, as Mutter's zoom is; a screen reader shows no
surface of its own (it speaks over AT-SPI on the session bus). A program
the person brings draws in windows like every other.

**The list offered.** The porting record's table "The globals offered"
(`docs/desktop/ports/compositor.md`) lists every global, its version and
who sees it; the compositor's tests hold each connection's offer to it.
