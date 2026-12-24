# Attribution

This crate, the Wayland protocol as the atomos compositor serves it, is
part of **Smithay** adopted at commit
`c132890145517efe8a114767357afa392b7862dc` (repository
<https://github.com/Smithay/smithay>), cut down to what the atomos Desktop
uses and restructured, as decisions 0112 and 0149 and
`docs/desktop/ports/compositor.md` record. Smithay is named here as the
origin only; the adopted code is atomos's own, is not upstream's and is
not offered back.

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
stays with the code. Each source file names its origin in its header.

## What was taken, file by file

One line per upstream file or directory and the module it became. Every
module was rewritten rather than copied: Smithay's type-erased state
(`UserDataMap`, `TypeId`-keyed hooks, `Any` downcasts) became concrete
typed state, its `tracing` went, and each limit below was added.

- `src/utils/geometry.rs` -> `geometry` (whole pixels and three spaces
  only, instead of seven number kinds; saturating arithmetic).
- `src/utils/serial.rs` -> `serial`.
- `src/wayland/compositor/mod.rs`, `handlers.rs`, `transaction.rs`,
  `tree.rs`, `cache.rs` -> `compositor`, `compositor::surface`,
  `compositor::subsurface`, `compositor::region` (a typed role, a bounded
  and iterative surface tree, no transaction blockers).
- `src/wayland/shm/mod.rs`, `handlers.rs`, `pool.rs` -> `shm` (pools read
  with `pread` instead of mapped, so no `SIGBUS` handler and no `unsafe`).
- `src/wayland/output/mod.rs`, `handlers.rs` -> `output` (`wl_output`
  only; `xdg-output` is not served yet).
- `src/wayland/shell/xdg/mod.rs`, `handlers.rs`, `handlers/wm_base.rs`,
  `handlers/positioner.rs`, `handlers/surface.rs`,
  `handlers/surface/toplevel.rs`, `handlers/surface/popup.rs` -> `xdg`,
  `xdg::wm_base`, `xdg::positioner`, `xdg::surface`, `xdg::toplevel`,
  `xdg::popup`.
- `src/wayland/socket.rs` -> `socket` (a refused `accept` pauses the
  listener and backs off instead of ending the event loop; the directory
  it binds in is its caller's to name, never `XDG_RUNTIME_DIR` read from
  the environment).
- `src/wayland/seat/mod.rs`, `keyboard.rs`, `pointer.rs` -> `seat`,
  `seat::keyboard`, `seat::pointer` (the protocol and the foci only: grabs,
  key repeat and focus policy are the compositor's; every instance bounded
  per client; the keymap in a sealed memfd; no touch capability, so
  upstream's `touch.rs` has no counterpart: `get_touch` is refused before a
  `wl_touch` is made).
- `src/wayland/selection/data_device/mod.rs`, `source.rs`, `device.rs` ->
  `data_device` (the protocol's bookkeeping only: sources, their bounded
  mime types and their actions; no offer, selection or drag, which need
  the seat).

## What is atomos's own

The modules M22.5 added are written for atomos from the protocols'
specifications, with no code of Smithay's, and carry no notice of it:
`access` (the privileged-role gate), `layer_shell`, `session_lock`,
`activation`, `presentation`, `viewporter`, `fractional_scale`,
`security_context`, and the `harness` the fuzz targets drive them with. The protocols' code is generated from
their pinned XML and checked in, in `atomos-wayland-protocols` (decision
0112).

## What was left out

Everything else of Smithay: its backends (`backend/`), its renderer, its
desktop helpers (`desktop/`), its input backends (`input/`), XWayland
and the X11 window manager (`xwayland/`), and every other protocol module
of `wayland/`. Which of them come later, and as what, is in
`docs/desktop/ports/compositor.md`.
