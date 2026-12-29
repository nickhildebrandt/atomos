# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| smithay | git+https://github.com/Smithay/smithay | c132890145517efe8a114767357afa392b7862dc | c132890145517efe8a114767357afa392b7862dc | MIT |

This crate, the Wayland protocol as the atomos compositor serves it, is
adopted from **Smithay** at commit
`c132890145517efe8a114767357afa392b7862dc` (repository
<https://github.com/Smithay/smithay>): Smithay's protocol frontend, cut
down to what the atomos Desktop uses and restructured, as decisions 0112
and 0149 and `docs/desktop/ports/compositor.md` record, beside modules
that are atomos's own. Smithay is named here as the origin only; the
adopted code is atomos's own, is not upstream's and is not offered back.
The crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the Smithay files it follows are
hashed in `ci/adopted/smithay.sha256`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal.

## Licence

Smithay is licensed MIT. Its notice, which must travel with every copy and
substantial portion, is this, word for word from `LICENSE.txt` at that
commit:

    MIT License

    Copyright (c) 2017 Victor Berger and Victoria Brekenfeld

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

atomos's changes are licensed Apache-2.0, atomos's own licence (the text
is in `LICENSES/Apache-2.0.txt`); MIT permits that, and the notice above
stays with the code. Each file taken from Smithay says so in its header
and points to this notice; a file of atomos's own carries no notice of
Smithay.

## What was taken

The protocol core Smithay serves -- surfaces and their subsurface trees,
shared-memory buffers, outputs, xdg-shell, the seat, the clipboard's
protocol objects, the listening socket, geometry and serials. Every file
was rewritten rather than copied: Smithay's type-erased state
(`UserDataMap`, `TypeId`-keyed hooks, `Any` downcasts) became concrete
typed state, its `tracing` went, no lock is unwrapped (`locking`), and
each bound of `quota` was added. What changed in each file is said beside
it under [Files](#files) and in the file's own documentation.

`data_device` was rewritten a second time when copy, paste and drag and
drop came: the manager, the source and the device's requests are still
Smithay's, rewritten; the offers, the clipboard served as one of the
seat's two selections, and drag and drop are atomos's own.

## What is atomos's own

Every module added after the first adoption is written for atomos from
the protocol's specification, with no line of Smithay's, and carries no
notice of it -- also where Smithay has a module for the same protocol
(session lock, activation, security context, viewporter,
presentation time, fractional scale, linux-dmabuf, text input, the input
method, the virtual keyboard, pointer gestures, fifo, commit timing, the
toplevel tag, single-pixel buffers and the alpha modifier). Some keep the
names Smithay's modules give the same things (`SessionLockHandler`, `DmabufHandler`,
`VirtualKeyboardManagerState`), and each shares the shape
`wayland-server`'s dispatch gives every implementation; no code was
translated. The linux-dmabuf module was held against Smithay's
`src/wayland/dmabuf/` at the commit: its checks, their order and
arithmetic, the format table, the versions served and the import when a
buffer is made differ throughout, after Mutter's and Weston's practice
rather than Smithay's.

So is what has no counterpart in Smithay: which client sees which
privileged global, each client dispatched on its own within a processor
budget, the bounds themselves, how the journal names a client, atomos's
private protocols with its shell and of the motions apps' layers run, the
one implementation of a selection that the clipboard and the primary
selection share, and the reference compositor the fuzz targets drive the
protocols with. The protocols' code is generated from their pinned XML and
checked in, in `atomos-wayland-protocols` (decision 0112).

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `smithay:src/backend/` -- its backends of rendering and input; which of them come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/desktop/` -- its helpers of desktop shells; which of them come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/input/` -- its input abstractions apart from the protocol; which of them come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/lib.rs` -- Smithay's root; the crate's root is atomos's own
- `smithay:src/output.rs` -- its output apart from the protocol; the output here follows the protocol's module, `src/wayland/output/`
- `smithay:src/reexports.rs` -- re-exports of the crates of its public interface; no code of its own
- `smithay:src/utils/alive_tracker.rs` -- its tracker of an object's life, beneath Smithay's type-erased state, which became concrete typed state (What was taken)
- `smithay:src/utils/clock.rs` -- its typed clocks; the code taken was rewritten without it
- `smithay:src/utils/fd.rs` -- its reference-counted descriptor of a device, for its backends; not taken with them
- `smithay:src/utils/hook.rs` -- its `TypeId`-keyed hooks, Smithay's type-erased state, which became concrete typed state (What was taken)
- `smithay:src/utils/ids.rs` -- its helper of unique ids; the code taken was rewritten without it
- `smithay:src/utils/iter.rs` -- its iterator over a mutex of client objects; the code taken was rewritten without it
- `smithay:src/utils/mod.rs` -- the root of its utilities and its errors of unmanaged or destroyed resources; the code taken was rewritten without it
- `smithay:src/utils/sealed_file.rs` -- its sealed memory file of data given to clients; the code taken was rewritten without it
- `smithay:src/utils/signaling.rs` -- its signalling between modules; the code taken was rewritten without it
- `smithay:src/utils/user_data.rs` -- its `UserDataMap`, Smithay's type-erased state, which became concrete typed state (What was taken)
- `smithay:src/utils/x11rb.rs` -- X11 as an event source, for XWayland; atomos serves no XWayland
- `smithay:src/wayland/alpha_modifier/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/background_effect/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/buffer/` -- its traits of buffer management; the code taken was rewritten without it
- `smithay:src/wayland/commit_timing/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/content_type/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/cursor_shape.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/dispatch2.rs` -- its simplified dispatch over `wayland-server`'s; the code taken was rewritten without it
- `smithay:src/wayland/dmabuf/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/drm_lease/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/drm_syncobj/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/fifo/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/fixes.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/foreign_toplevel_list/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/fractional_scale/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/idle_inhibit/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/idle_notify/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/image_capture_source/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/image_copy_capture/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/input_method/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/keyboard_shortcuts_inhibit/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/pointer_constraints.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/pointer_gestures.rs` -- atomos's own module of the protocol, from its specification and Mutter's, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/pointer_warp.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/presentation/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/relative_pointer.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/security_context/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/session_lock/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/single_pixel_buffer/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/tablet_manager/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/text_input/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/viewporter/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/virtual_keyboard/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/virtual_pointer/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/xdg_activation/` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/xdg_foreign/` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/xdg_system_bell.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/xdg_toplevel_icon.rs` -- the protocol is not served; which protocols come, and as what, is in `docs/desktop/ports/compositor.md`
- `smithay:src/wayland/xdg_toplevel_tag.rs` -- atomos's own module of the protocol, from its specification, with no line of Smithay's (What is atomos's own)
- `smithay:src/wayland/xwayland_keyboard_grab.rs` -- XWayland's keyboard grab protocol; atomos serves no XWayland
- `smithay:src/wayland/xwayland_shell.rs` -- XWayland's shell protocol; atomos serves no XWayland
- `smithay:src/xwayland/` -- XWayland and the X11 window manager; which of them come, and as what, is in `docs/desktop/ports/compositor.md`

## Files

- `smithay:src/utils/geometry.rs` -> `src/geometry.rs` -- whole pixels (`i32`) and three spaces only, instead of seven kinds of number; saturating arithmetic
- `smithay:src/utils/serial.rs` -> `src/serial.rs`
- `smithay:src/wayland/compositor/cache.rs` -> `src/compositor/mod.rs` -- pending, cached and current state as one typed record, `SurfaceState`, instead of caches found by `TypeId`
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/mod.rs` -- how a commit's state merges into the cached and the current state; the offsets of synchronised commits add up, where Smithay kept the last
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/region.rs` -- the `wl_region` requests
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/subsurface.rs` -- the tree bounded in depth, breadth and size
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/surface.rs` -- frame callbacks bounded
- `smithay:src/wayland/compositor/mod.rs` -> `src/compositor/mod.rs` -- a role is a type, `Role`; no hook registered at run time: xdg-shell's check before a commit is called by name
- `smithay:src/wayland/compositor/mod.rs` -> `src/compositor/region.rs` -- a region's rectangles, bounded where Smithay grew the list without end
- `smithay:src/wayland/compositor/transaction.rs` -> `src/compositor/mod.rs` -- a synchronised subtree's state applied with its parent's, with no transaction blockers
- `smithay:src/wayland/compositor/tree.rs` -> `src/compositor/mod.rs` -- the subsurface tree, walked without recursion
- `smithay:src/wayland/mod.rs` -> `src/lib.rs` -- the modules' layout and the `delegate_*` macros' pattern
- `smithay:src/wayland/output/handlers.rs` -> `src/output.rs`
- `smithay:src/wayland/output/mod.rs` -> `src/output.rs` -- `wl_output` only; `xdg-output` is not served
- `smithay:src/wayland/seat/keyboard.rs` -> `src/seat/keyboard.rs` -- no xkbcommon: the compositor reads keys; the keymap in one sealed memfd handed to every client
- `smithay:src/wayland/seat/mod.rs` -> `src/seat/mod.rs` -- the protocol and the foci only: grabs, key repeat and focus policy are the compositor's; seats, keyboards and pointers bounded per client; the selections are offered by the seat's one move of the keyboard's focus
- `smithay:src/wayland/seat/pointer.rs` -> `src/seat/pointer.rs` -- no grabs: they are the compositor's
- `smithay:src/wayland/seat/touch.rs` -> `src/seat/touch.rs` -- no touch capability: a `wl_touch` asked for is `missing_capability`
- `smithay:src/wayland/selection/data_device/device.rs` -> `src/data_device.rs` -- `wl_data_device`'s requests; a drag granted by the compositor for a press on the client's own surface
- `smithay:src/wayland/selection/data_device/mod.rs` -> `src/data_device.rs` -- the manager; the offers, the clipboard served through the module `selection`, and drag and drop with version 3's negotiation of actions are atomos's own
- `smithay:src/wayland/selection/data_device/source.rs` -> `src/data_device.rs` -- a source's mime types bounded, through the module `selection`; every refusal the protocol names is made where Smithay logged it
- `smithay:src/wayland/shell/xdg/handlers.rs` -> `src/xdg/mod.rs` -- the module's layout only
- `smithay:src/wayland/shell/xdg/handlers/positioner.rs` -> `src/xdg/positioner.rs` -- an anchor rectangle of no width or height is allowed, as the protocol has it
- `smithay:src/wayland/shell/xdg/handlers/surface.rs` -> `src/xdg/surface.rs`
- `smithay:src/wayland/shell/xdg/handlers/surface/popup.rs` -> `src/xdg/popup.rs` -- a popup's grab is the compositor's to grant or refuse
- `smithay:src/wayland/shell/xdg/handlers/surface/toplevel.rs` -> `src/xdg/toplevel.rs` -- titles and application ids bounded
- `smithay:src/wayland/shell/xdg/handlers/wm_base.rs` -> `src/xdg/wm_base.rs`
- `smithay:src/wayland/shell/xdg/mod.rs` -> `src/xdg/mod.rs` -- the role's state one typed record held by the surface; configures awaiting an answer bounded; no decorations, dialogs or foreign toplevels
- `smithay:src/wayland/shell/xdg/mod.rs` -> `src/xdg/positioner.rs` -- `PositionerState` and where it places a popup
- `smithay:src/wayland/shm/handlers.rs` -> `src/shm.rs` -- the protocol's handling; how a pool is read is atomos's own
- `smithay:src/wayland/shm/mod.rs` -> `src/shm.rs` -- pools read with `pread` instead of mapped, so no `SIGBUS` handler and no `unsafe`; a pool only of a file in memory (tmpfs, hugetlbfs)
- `smithay:src/wayland/socket.rs` -> `src/socket.rs` -- a refused `accept` pauses the listener and backs off instead of ending the event loop; the directory it binds in is its caller's to name, never `XDG_RUNTIME_DIR` read from the environment
- own -> `src/access.rs` -- the privileged-role gate
- own -> `src/activation.rs`
- own -> `src/alpha_modifier.rs`
- own -> `src/clients/account.rs` -- what a dispatch's processor time went to, counted by the one delegation
- own -> `src/clients/clock.rs` -- the clock the clients' windows are counted on
- own -> `src/clients/connections.rs` -- the connections served, bounded per holder and over all
- own -> `src/clients/deadline.rs`
- own -> `src/clients/machine/group.rs`
- own -> `src/clients/machine/mod.rs`
- own -> `src/clients/machine/processors.rs`
- own -> `src/clients/machine/stall.rs`
- own -> `src/clients/machine/task.rs`
- own -> `src/clients/mod.rs`
- own -> `src/clients/room.rs` -- room on a client's connection: whether what is sent it now is taken without waiting
- own -> `src/clients/spent.rs`
- own -> `src/clipboard_history.rs` -- the clipboard history's stand-in for a copy whose program has closed, its role alone
- own -> `src/commit_timing.rs`
- own -> `src/compositor/queue.rs` -- a surface's queue of content updates, held by fifo-v1's barrier and commit-timing-v1's target time
- own -> `src/data_control.rs` -- the clipboard history's view of the seat's two selections, its role alone
- own -> `src/descriptors.rs` -- the descriptors a client has the compositor keep, counted against one bound
- own -> `src/fifo.rs`
- own -> `src/fractional_scale.rs`
- own -> `src/harness/lock.rs`
- own -> `src/harness/mod.rs`
- own -> `src/harness/wire.rs`
- own -> `src/input_method.rs`
- own -> `src/linux_dmabuf/mod.rs` -- held against Smithay's `src/wayland/dmabuf/` at the commit: no line taken
- own -> `src/linux_dmabuf/params.rs`
- own -> `src/linux_dmabuf/table.rs`
- own -> `src/locking.rs`
- own -> `src/motion.rs` -- atomos's private protocol, `atomos_motion_v1`
- own -> `src/naming.rs` -- how the compositor's journal names a client, by who gave the name, a name another gave quoted whole
- own -> `src/presentation.rs` -- the feedback a field of the surface's typed state, bounded per surface
- own -> `src/primary_selection.rs`
- own -> `src/quota.rs`
- own -> `src/retained.rs` -- the bytes a client has the compositor keep, counted against one bound
- own -> `src/seat/gestures.rs` -- pointer-gestures, from its specification; Mutter's `meta-wayland-pointer-gesture-*.c` read for what a client is told, no line translated
- own -> `src/seat/resolved.rs` -- atomos's private protocol, `atomos_keys_v1`: each key as the compositor resolved and composed it
- own -> `src/security_context.rs`
- own -> `src/selection.rs` -- the one implementation of the clipboard and the primary selection
- own -> `src/session_lock.rs`
- own -> `src/session_management.rs`
- own -> `src/shell/mod.rs` -- atomos's private protocol, `atomos_desktop_shell_v1`
- own -> `src/shell/outbox.rs` -- what one component of the shell has been told, what it has still to be told, and the pieces it is told in
- own -> `src/single_pixel_buffer.rs`
- own -> `src/tearing_control.rs`
- own -> `src/text_input.rs`
- own -> `src/toplevel_tag.rs`
- own -> `src/viewporter.rs`
- own -> `src/virtual_keyboard.rs`
