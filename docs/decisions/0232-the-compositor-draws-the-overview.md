# 0232 -- The compositor draws the overview; the shell is told, never shown, the windows

**Date:** 2026-12-21 · **Status:** accepted 2026-12-21 by the owner's voice
(03:52, D-20261221-0352 in the owner's register: the shell and the compositor stay separate processes, and the
overview's window layout is drawn by the compositor), recorded by the
window-management block (M22.7) · **Paragraphs:** §5, §15.16

## Context

The activities overview shows every window of a workspace scaled into a
slot, and a strip of the workspaces with their windows in miniature. In
GNOME, the shell and the compositor are one process, so the overview simply
draws the windows' textures. atomos keeps them as two processes (the owner,
2026-12-21: "more robust than GNOME's single process"; Q-641: the compositor
starts and supervises the shell's components). The block's brief asked for
window thumbnails to be handed from the compositor to the shell.

## Decision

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
  surface. The protocol lane keeps layer-shell for other clients.

## Consequences

- The shell cannot draw the windows in its own style. Rounded corners,
  shadows and the animation curve are the compositor's (port document
  D-21).
- The protocol is small, numeric and bounded. Changes are recorded only
  while a component is bound, and replace one another per thing.
- Reversing this means a buffer-sharing path and a privilege grant for the
  shell; the protocol's window numbers would stay.
