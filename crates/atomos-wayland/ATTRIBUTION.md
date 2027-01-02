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
adopted code is atomos's own, is not upstream's and is not offered back
(decision 0112). The crate's origin is declared in its manifest's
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
stays with the code. Each file that follows one of Smithay's names it in
its header; a file of atomos's own says so in its header and names no file
of Smithay's.

## What atomos changed

The crate serves the protocol core Smithay serves -- surfaces and their
subsurface trees, shared-memory buffers, outputs, xdg-shell, the seat, the
clipboard's protocol objects, the listening socket, geometry and serials.
Of Smithay's design it keeps a module a protocol, each with a `delegate_*`
macro that hands the server's dispatch to it, and the handler traits by
which a module tells the compositor's state. Every file is rewritten
rather than copied: Smithay's type-erased state (`UserDataMap`,
`TypeId`-keyed hooks, `Any` downcasts) is concrete typed state, its
`tracing` is gone, no lock is unwrapped, so that a panic in one client's
request ends no other (`locking`), and each bound of `quota` holds, where
Smithay bounds none of the damage, regions, frame callbacks and subsurface
trees a client makes it keep. What differs in each file that follows one
of Smithay's, and why, is that file's line under `## Files`; what differs
beyond those lines is said below, by module.

In `data_device` the manager, the source and the device's requests follow
Smithay's, rewritten; the offers, the clipboard served as one of the
seat's two selections, and drag and drop are atomos's own. A
`wl_data_offer.receive` is passed on to the source only while its offer
is still live.

In `seat`, Smithay's `KeyboardHandle` and `PointerHandle` -- the keymap's
state and the grabs, each generic over the compositor's types -- have no
counterpart: the seat keeps a few typed fields and sends what the
compositor tells it.

In `shm`, a pool shrunk under a read reads short and ends its client with
`wl_shm.invalid_fd`, where Smithay, libwayland and wlroots map a client's
pool and a read past a shrink faults (`docs/desktop/ports/compositor.md`,
F-4).

Every module of a protocol beyond that core is written for atomos from the
protocol's specification, with no line of Smithay's, and names no file of
Smithay's -- also where Smithay has a module for the same protocol
(session lock, activation, security context, viewporter, presentation
time, fractional scale, linux-dmabuf, text input, pointer gestures,
pointer constraints, the relative pointer, fifo, commit timing, the
toplevel tag, single-pixel buffers, the alpha modifier and tablet-v2).
Some keep the names Smithay's modules give the same things
(`SessionLockHandler`, `DmabufHandler`), and each shares the shape
`wayland-server`'s dispatch gives every implementation; no code is
translated. The linux-dmabuf module is held against Smithay's
`src/wayland/dmabuf/` at the commit followed: its checks, their order and
arithmetic, the format table, the versions served and the import when a
buffer is made differ throughout, after Mutter's and Weston's practice
rather than Smithay's.

atomos's own too is what has no counterpart in Smithay: which client sees
which privileged global, each client dispatched on its own -- a handler's
panic ending that client alone, and the dispatches of one holder, a
process, a sandboxed app's instance or a role of the shell, held together
to a processor budget over a window, judged on the holder's own processor
time --, the bounds themselves, how the journal names a client, atomos's
private protocols with its shell, of the motions apps' layers run, of
each key as the compositor resolved it and of the surfaces left out of
captures, the one implementation of a selection that the clipboard and
the primary selection share, and the reference compositor the fuzz
targets drive the protocols with. The protocols' code is generated from
their pinned XML and checked in, in `atomos-wayland-protocols` (decision
0112).

Smithay's commits after the one followed are read to `907cdaa7`, each
listed in `docs/desktop/ports/compositor.md`; three change a file this
crate follows, and none is taken. `0316804` (`src/wayland/socket.rs`): an
`accept(2)` that fails no longer ends the event loop, but stops accepting
until the socket is readable again; this crate pauses the socket and backs
off instead (`src/socket.rs`). `652cc91` (`src/wayland/socket.rs`):
`ListeningSocketSource::with_name` takes any `AsRef<OsStr>`; this crate's
socket is bound by the name and in the directory its caller gives
(`ListeningSocketSource::bind`). `ffdc374`
(`src/wayland/shell/xdg/mod.rs`): a popup's pre-commit check is skipped
once its `xdg_popup` is destroyed; this crate's check before a commit
(`src/xdg/mod.rs`, `pre_commit`) holds no popup to its parent, and a
destroyed popup leaves the shell's list and unmaps its surface.

## Changes taken

None.

## Upstream tests

Smithay's tests of the files this crate follows are the unit tests of
`src/utils/geometry.rs` (25), `src/utils/serial.rs` (4) and
`src/wayland/compositor/mod.rs` (4); no other followed file holds a test.
Beside them its repository keeps manual test clients and benchmarks that
reach the code followed, and the integration of a conformance suite.

- `smithay:src/utils/geometry.rs` `transform_rect_ident` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`), held by `a_surface_measures_its_buffer_turned_and_divided_by_its_scale`
- `smithay:src/utils/geometry.rs` `transform_rect_90` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `transform_rect_180` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `transform_rect_270` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `transform_rect_f` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `transform_rect_f90` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `transform_rect_f180` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `transform_rect_f270` -- not ported: tests `Transform::transform_rect_in`, which the crate does not keep: it turns sizes alone (`Transform::size`)
- `smithay:src/utils/geometry.rs` `rectangle_contains_rect_itself` -- not ported: tests `Rectangle::contains_rect`, which the crate does not keep: it asks whether a point is inside (`Rectangle::contains`), held by `a_rectangle_contains_its_top_left_edges_and_not_its_bottom_right_ones`
- `smithay:src/utils/geometry.rs` `rectangle_contains_rect_outside` -- not ported: tests `Rectangle::contains_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_contains_rect_extends` -- not ported: tests `Rectangle::contains_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_subtract_full` -- not ported: tests `Rectangle::subtract_rect`, which the crate does not keep: damage is kept as the rectangles a client gave, bounded and made the whole surface past its bound (`Damage::Whole`), never subtracted
- `smithay:src/utils/geometry.rs` `rectangle_subtract_center_hole` -- not ported: tests `Rectangle::subtract_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_subtract_full_top` -- not ported: tests `Rectangle::subtract_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_subtract_full_bottom` -- not ported: tests `Rectangle::subtract_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_subtract_full_left` -- not ported: tests `Rectangle::subtract_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_subtract_full_right` -- not ported: tests `Rectangle::subtract_rect`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_subtract_rects_many_checks_all_rects` -- not ported: tests `Rectangle::subtract_rects_many_in_place`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_overlaps_or_touches_top` -- not ported: tests `Rectangle::overlaps_or_touches`, which the crate does not keep: nothing of the compositor asks whether two rectangles touch
- `smithay:src/utils/geometry.rs` `rectangle_overlaps_or_touches_left` -- not ported: tests `Rectangle::overlaps_or_touches`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_overlaps_or_touches_right` -- not ported: tests `Rectangle::overlaps_or_touches`, which the crate does not keep
- `smithay:src/utils/geometry.rs` `rectangle_no_overlap_top` -> `src/geometry.rs` `two_rectangles_overlap_where_both_are_and_join_into_their_hull` -- replaced: `Rectangle::overlaps` is not kept; rectangles that only touch have no `intersection`, asserted for an edge to the right and one below, and for any rectangles by `a_point_is_in_an_overlap_exactly_when_it_is_in_both`
- `smithay:src/utils/geometry.rs` `rectangle_no_overlap_left` -> `src/geometry.rs` `two_rectangles_overlap_where_both_are_and_join_into_their_hull` -- replaced: rectangles that only touch have no `intersection`
- `smithay:src/utils/geometry.rs` `rectangle_no_overlap_right` -> `src/geometry.rs` `two_rectangles_overlap_where_both_are_and_join_into_their_hull` -- replaced: rectangles that only touch have no `intersection`
- `smithay:src/utils/geometry.rs` `size_sub_saturate_zero` -- not ported: tests the subtraction of sizes, which the crate does not keep: no size is subtracted from another in the compositor's protocol
- `smithay:src/utils/serial.rs` `serial_equals_self` -> `src/serial.rs` `consecutive_serials_grow` -- a serial is no older than itself
- `smithay:src/utils/serial.rs` `consecutive_serials` -> `src/serial.rs` `consecutive_serials_grow` -- the next serial newer than the one before
- `smithay:src/utils/serial.rs` `non_consecutive_serials` -> `src/serial.rs` `consecutive_serials_grow` -- the 147 serials skipped kept
- `smithay:src/utils/serial.rs` `serial_wrap_around` -> `src/serial.rs` `a_serial_after_the_wrap_is_newer_and_nought_is_skipped` -- the serial after the wrap is 1 and newer
- `smithay:src/wayland/compositor/mod.rs` `region_attributes_empty` -> `src/compositor/region.rs` `an_empty_region_holds_no_point` -- a region of no rectangle holds no point
- `smithay:src/wayland/compositor/mod.rs` `region_attributes_add` -> `src/compositor/region.rs` `the_last_rectangle_that_holds_a_point_decides` -- a point of a rectangle added is in the region
- `smithay:src/wayland/compositor/mod.rs` `region_attributes_add_subtract` -> `src/compositor/region.rs` `the_last_rectangle_that_holds_a_point_decides` -- a point of a rectangle subtracted after is not
- `smithay:src/wayland/compositor/mod.rs` `region_attributes_add_subtract_add` -> `src/compositor/region.rs` `the_last_rectangle_that_holds_a_point_decides` -- the same three rectangles, and two points more
- `smithay` documentation examples: 10 -- not ported: each shows how a compositor built on Smithay sets a module's state up with its `delegate_*` macro (`src/wayland/compositor/mod.rs` 1, `src/wayland/output/mod.rs` 1, `src/wayland/seat/mod.rs` 1, `src/wayland/selection/data_device/mod.rs` 1, `src/wayland/shell/xdg/mod.rs` 3, `src/wayland/shm/mod.rs` 2, `src/wayland/socket.rs` 1), written against Smithay's interface, which the crate does not keep; the same set-up of every module is the test server of `tests/common/server.rs`, which the crate's integration tests run
- `smithay:benches/geometry.rs` -- not ported: a benchmark of the visible size of an element under opaque regions, Smithay's renderer's question; the compositor's drawing is `atomos-compositor`'s
- `smithay:benches/benchmark.rs` -- not ported: a benchmark of `UserDataMap`, which the crate does not keep (`## Not taken`: `smithay:src/utils/user_data.rs`)
- `smithay:test_clients/src/lib.rs` -- not ported: the shared part of Smithay's test clients, programs run by hand against its example compositor; the crate's tests drive clients over a socket pair (`tests/common/client.rs`)
- `smithay:test_clients/src/bin/test_subsurface.rs` -- not ported: a client run by hand to reproduce a subsurface defect of Smithay's; the subsurface tree is held by `tests/subsurface.rs`
- `smithay:test_clients/src/bin/test_xdg_map_unmap.rs` -- not ported: a client run by hand that maps and unmaps a window every second; mapping, unmapping and the configure handshake again are held by `tests/toplevel.rs`
- `smithay:test_clients/src/bin/test_xdg_decoration.rs` -- not ported: tests xdg-decoration, which the crate does not serve
- `smithay:test_clients/src/bin/test_pointer_constraints.rs` -- not ported: a client run by hand that tests pointer constraints against Smithay's example compositor; locking and confining the pointer are held by `tests/pointer_constraints.rs`
- `smithay:test_clients/src/bin/test_x11_unmap_notify_repro.rs` -- not ported: an X11 client; atomos serves no X11 session
- `smithay:wlcs_anvil/` -- not ported: the integration of Mir's wlcs with anvil, Smithay's example compositor; a conformance suite is read, never run as a standing gate (CONTRIBUTING §5d rule 47; the roadmap's table of what was not taken, A-3)
- `smithay:compile_wlcs.sh` -- not ported: builds wlcs at the commit Smithay's CI pins, `2b385328366de5db19521b9b3eef81861430d984`

The conformance suite of the crate's kind is Mir's wlcs
(<https://github.com/MirServer/wlcs>), which Smithay's CI runs against
anvil at the commit `compile_wlcs.sh` pins, with the filters of its
workflow (`SelfTest*`, `FrameSubmission*`, `XdgOutputV1Test*`,
`*/SurfacePointerMotionTest*`, `RelativePointer*`, `BadBufferTest*`).
The crate carries no checklist of wlcs's cases yet, and no roadmap row
carries one: the roadmap's table of what was not taken records wlcs as no
standing gate (A-3), and CONTRIBUTING §5d rule 47 asks for the checklist,
generated from the suite's case names at a pinned commit, each case an
atomos test or its reason.

## Names

- `smithay:src/utils/geometry.rs` `Size::w` -> `src/geometry.rs` `Size::width`
- `smithay:src/utils/geometry.rs` `Size::h` -> `src/geometry.rs` `Size::height`
- `smithay:src/utils/geometry.rs` `Rectangle::loc` -> `src/geometry.rs` `Rectangle::location`
- `smithay:src/utils/geometry.rs` `Rectangle::merge` -> `src/geometry.rs` `Rectangle::union`
- `smithay:src/utils/geometry.rs` `Transform::_90` -> `src/geometry.rs` `Transform::Rotated90`
- `smithay:src/utils/geometry.rs` `Transform::_180` -> `src/geometry.rs` `Transform::Rotated180`
- `smithay:src/utils/geometry.rs` `Transform::_270` -> `src/geometry.rs` `Transform::Rotated270`
- `smithay:src/utils/geometry.rs` `Transform::transform_size` -> `src/geometry.rs` `Transform::size`
- `smithay:src/utils/serial.rs` `create_serial_counter` -> `src/serial.rs` `SerialCounter::starting_at` -- the tests' helper made a constructor
- `smithay:src/wayland/compositor/cache.rs` `MultiCache` -> `src/compositor/mod.rs` `Committed` -- a synchronised commit's state as one typed record, where a cache of each type waited
- `smithay:src/wayland/compositor/handlers.rs` `is_effectively_sync` -> `src/compositor/mod.rs` `is_synchronised`
- `smithay:src/wayland/compositor/handlers.rs` `RegionUserData` -> `src/compositor/region.rs` `RegionData`
- `smithay:src/wayland/compositor/handlers.rs` `SubsurfaceUserData` -> `src/compositor/subsurface.rs` `SubsurfaceData`
- `smithay:src/wayland/compositor/handlers.rs` `SurfaceUserData` -> `src/compositor/surface.rs` `SurfaceData`
- `smithay:src/wayland/compositor/mod.rs` `SurfaceAttributes` -> `src/compositor/mod.rs` `SurfaceState`
- `smithay:src/wayland/compositor/mod.rs` `SurfaceData` -> `src/compositor/mod.rs` `Inner` -- the state of a surface its functions hand out; this crate's `SurfaceData` is Smithay's `SurfaceUserData`
- `smithay:src/wayland/compositor/mod.rs` `BufferAssignment::NewBuffer` -> `src/compositor/mod.rs` `BufferAssignment::New`
- `smithay:src/wayland/compositor/mod.rs` `SUBSURFACE_ROLE` -> `src/compositor/mod.rs` `Role::Subsurface` -- a role is a type, not a string
- `smithay:src/wayland/compositor/mod.rs` `with_states` -> `src/compositor/mod.rs` `with_state` -- the current state alone
- `smithay:src/wayland/compositor/mod.rs` `get_role` -> `src/compositor/mod.rs` `role`
- `smithay:src/wayland/compositor/mod.rs` `get_parent` -> `src/compositor/mod.rs` `parent`
- `smithay:src/wayland/compositor/mod.rs` `is_sync_subsurface` -> `src/compositor/mod.rs` `is_synchronised`
- `smithay:src/wayland/compositor/mod.rs` `with_surface_tree_downward` -> `src/compositor/mod.rs` `surface_tree` -- the tree as a list, walked without recursion
- `smithay:src/wayland/compositor/mod.rs` `add_pre_commit_hook` -> `src/compositor/mod.rs` `pre_commit` -- the checks before a commit, each called by name
- `smithay:src/wayland/compositor/mod.rs` `RegionAttributes` -> `src/compositor/region.rs` `Region`
- `smithay:src/wayland/compositor/mod.rs` `RegionAttributes::rects` -> `src/compositor/region.rs` `Region::rectangles`
- `smithay:src/wayland/compositor/mod.rs` `RectangleKind` -> `src/compositor/region.rs` `Operation`
- `smithay:src/wayland/compositor/mod.rs` `get_region_attributes` -> `src/compositor/region.rs` `RegionData::snapshot`
- `smithay:src/wayland/compositor/tree.rs` `AlreadyHasRole` -> `src/compositor/mod.rs` `RoleTaken`
- `smithay:src/wayland/compositor/tree.rs` `PrivateSurfaceData` -> `src/compositor/mod.rs` `Inner` -- one record with the state of `SurfaceData`
- `smithay:src/wayland/output/mod.rs` `OutputUserData` -> `src/output.rs` `Output` -- the output itself is each instance's data
- `smithay:src/wayland/output/mod.rs` `Output::client_outputs` -> `src/output.rs` `Output::instances_of`
- `smithay:src/wayland/output/mod.rs` `Output::wl_change_current_state` -> `src/output.rs` `Output::change`
- `smithay:src/wayland/seat/keyboard.rs` `KeyboardUserData` -> `src/seat/keyboard.rs` `KeyboardData`
- `smithay:src/wayland/seat/mod.rs` `SeatGlobalData` -> `src/seat/mod.rs` `SeatData` -- one data of the global and its instances
- `smithay:src/wayland/seat/mod.rs` `SeatUserData` -> `src/seat/mod.rs` `SeatData` -- one data of the global and its instances
- `smithay:src/wayland/seat/pointer.rs` `PointerUserData` -> `src/seat/pointer.rs` `PointerData`
- `smithay:src/wayland/selection/data_device/device.rs` `DataDeviceUserData` -> `src/data_device.rs` `DataDeviceData`
- `smithay:src/wayland/selection/data_device/mod.rs` `WlOfferData` -> `src/data_device.rs` `DataOfferData`
- `smithay:src/wayland/selection/data_device/mod.rs` `default_action_chooser` -> `src/data_device.rs` `choose_action`
- `smithay:src/wayland/selection/data_device/source.rs` `DataSourceUserData` -> `src/data_device.rs` `DataSourceData`
- `smithay:src/wayland/shell/xdg/handlers/positioner.rs` `XdgPositionerUserData` -> `src/xdg/positioner.rs` `PositionerData`
- `smithay:src/wayland/shell/xdg/handlers/surface.rs` `XdgSurfaceUserData` -> `src/xdg/surface.rs` `XdgSurfaceData`
- `smithay:src/wayland/shell/xdg/handlers/surface/popup.rs` `make_popup_handle` -> `src/xdg/popup.rs` `PopupData::handle` -- of a popup's data of its own, `PopupData`, where Smithay's `XdgShellSurfaceUserData` serves windows and popups alike
- `smithay:src/wayland/shell/xdg/handlers/surface/toplevel.rs` `make_toplevel_handle` -> `src/xdg/toplevel.rs` `ToplevelData::handle` -- of a window's data of its own, `ToplevelData`, where Smithay's `XdgShellSurfaceUserData` serves windows and popups alike
- `smithay:src/wayland/shell/xdg/handlers/wm_base.rs` `XdgWmBaseUserData` -> `src/xdg/wm_base.rs` `WmBaseData`
- `smithay:src/wayland/shell/xdg/mod.rs` `ToplevelSurface::alive` -> `src/xdg/mod.rs` `ToplevelSurface::is_alive`
- `smithay:src/wayland/shell/xdg/mod.rs` `ToplevelSurface::is_initial_configure_sent` -> `src/xdg/mod.rs` `ToplevelSurface::is_configure_sent`
- `smithay:src/wayland/shell/xdg/mod.rs` `ToplevelSurface::with_pending_state` -> `src/xdg/mod.rs` `ToplevelSurface::with_pending`
- `smithay:src/wayland/shell/xdg/mod.rs` `ToplevelSurface::pre_commit_hook` -> `src/xdg/mod.rs` `pre_commit` -- one check for windows and popups, called by name
- `smithay:src/wayland/shell/xdg/mod.rs` `PopupSurface::alive` -> `src/xdg/mod.rs` `PopupSurface::is_alive`
- `smithay:src/wayland/shell/xdg/mod.rs` `PopupSurface::get_parent_surface` -> `src/xdg/mod.rs` `PopupSurface::parent`
- `smithay:src/wayland/shell/xdg/mod.rs` `PopupSurface::is_initial_configure_sent` -> `src/xdg/mod.rs` `PopupSurface::is_configure_sent`
- `smithay:src/wayland/shell/xdg/mod.rs` `PopupSurface::with_pending_state` -> `src/xdg/mod.rs` `PopupSurface::with_pending`
- `smithay:src/wayland/shell/xdg/mod.rs` `PopupSurface::pre_commit_hook` -> `src/xdg/mod.rs` `pre_commit` -- one check for windows and popups, called by name
- `smithay:src/wayland/shell/xdg/mod.rs` `PositionerState` -> `src/xdg/positioner.rs` `Positioner`
- `smithay:src/wayland/shell/xdg/mod.rs` `PositionerState::get_geometry` -> `src/xdg/positioner.rs` `Positioner::geometry`
- `smithay:src/wayland/shm/mod.rs` `BufferData` -> `src/shm.rs` `Layout` -- a buffer's place and layout; this crate's `BufferData` is Smithay's `ShmBufferUserData`
- `smithay:src/wayland/shm/mod.rs` `ShmBufferUserData` -> `src/shm.rs` `BufferData`
- `smithay:src/wayland/shm/mod.rs` `ShmPoolUserData` -> `src/shm.rs` `PoolData`
- `smithay:src/wayland/shm/mod.rs` `BufferAccessError` -> `src/shm.rs` `Unreadable`
- `smithay:src/wayland/shm/mod.rs` `with_buffer_contents` -> `src/shm.rs` `read_rows` -- the rows asked for read with `pread(2)`, where Smithay hands the mapped pool to a closure
- `smithay:src/wayland/socket.rs` `ListeningSocketSource::new_auto` -> `src/socket.rs` `ListeningSocketSource::bind_free`
- `smithay:src/wayland/socket.rs` `ListeningSocketSource::with_name` -> `src/socket.rs` `ListeningSocketSource::bind`
- `smithay:src/wayland/socket.rs` `ListeningSocketSource::socket_name` -> `src/socket.rs` `ListeningSocketSource::name`

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47); the units are those of
`ci/adopted/smithay.units`. A protocol of Smithay's `src/wayland/` that
the crate does not serve and that the atomos Desktop comes to need is
written for atomos from its specification, as every protocol beyond the
core here is, under roadmap M22.5 (`docs/desktop/ports/compositor.md`
lists which come and when), never followed from Smithay's module.

- `smithay:src/backend/` -- its backends of rendering and input: replaced by `atomos-graphics` (EGL and GLES written from the Khronos specifications, decision 0113), `atomos-compositor::kms` with atomos-syscall's KMS calls (decision 0157), and `atomos-compositor::input` and `::logind` (libinput, and logind over atomos-dbus; decisions 0116 and 0150); its X11 and winit backends are cut, as atomos has no X11 session and a nested session runs on the headless screen
- `smithay:src/desktop/` -- its helpers of desktop shells: Mutter's window management is ported into `atomos-compositor` instead (`docs/desktop/ports/compositor.md`)
- `smithay:src/input/` -- its input abstractions apart from the protocol: the compositor reads keys and decides grabs and foci (`atomos-compositor::input`, decision 0116), as Mutter does, and tells this crate's seat (`src/seat/mod.rs`)
- `smithay:src/lib.rs` -- Smithay's root: the crate's root is atomos's own (`src/lib.rs`)
- `smithay:src/output.rs` -- its output apart from the protocol: an output here is one type with its global, `src/output.rs`, following the protocol's module `src/wayland/output/`
- `smithay:src/reexports.rs` -- re-exports of the crates of its public interface: each atomos crate names its dependencies itself (`Cargo.toml`)
- `smithay:src/utils/alive_tracker.rs` -- its tracker of an object's life, beneath Smithay's type-erased state: a surface's life is its `SurfaceData::is_alive` (`src/compositor/surface.rs`), every other object's the backend's own
- `smithay:src/utils/clock.rs` -- its typed clocks: the compositor hands each event's time in as the protocol's milliseconds (`SeatState::key`, `SeatState::pointer_motion`), and presentation-time names `CLOCK_MONOTONIC` itself (`src/presentation.rs`)
- `smithay:src/utils/fd.rs` -- its reference-counted descriptor of a device, for its backends: `atomos-compositor` opens devices through logind and holds them itself (decision 0116)
- `smithay:src/utils/hook.rs` -- its `TypeId`-keyed hooks: no hook is registered at run time; the checks before a commit, xdg-shell's, the lock surface's and the viewport's, are called by name (`src/compositor/mod.rs`, `pre_commit`)
- `smithay:src/utils/ids.rs` -- its process-global set of unique ids, with a panic: an object is told apart by its Wayland object id, a serial comes from `SerialCounter` (`src/serial.rs`)
- `smithay:src/utils/iter.rs` -- its iterator over a mutex of client objects: the crate collects what it needs under its lock into a `Vec` (`locking`)
- `smithay:src/utils/mod.rs` -- the root of its utilities and its errors of unmanaged or destroyed resources: a resource this crate did not make is found by its data's absence (`compositor::with_state` and the like return `None`) and refused as the protocol's error
- `smithay:src/utils/sealed_file.rs` -- its sealed memory file of data handed to clients: the keymap is a memfd sealed through atomos-syscall (`KeymapFile`, `src/seat/keyboard.rs`), and a selection's data passes from client to client by the receiver's descriptor
- `smithay:src/utils/signaling.rs` -- its signalling between modules: modules call each other by name (the seat offers the selections in its one move of the keyboard's focus, `src/selection.rs`)
- `smithay:src/utils/user_data.rs` -- its `UserDataMap`, Smithay's type-erased state: each surface's state is one typed record (`SurfaceState`), each role's its own
- `smithay:src/utils/x11rb.rs` -- X11 as an event source, for XWayland: atomos has no X11 session, and XWayland waits for the desktop's question DQ-10 (`docs/desktop/ports/compositor.md`)
- `smithay:src/wayland/alpha_modifier/` -- atomos's own module of the protocol, `src/alpha_modifier.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/background_effect/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/buffer/` -- its traits of buffer management: a buffer's holds and its release are `compositor::Held`, after wlroots' `wlr_buffer_lock` (`src/compositor/mod.rs`)
- `smithay:src/wayland/commit_timing/` -- atomos's own module of the protocol, `src/commit_timing.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/content_type/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/cursor_shape.rs` -- the protocol is not served yet, a later slice of roadmap M22.5; written for atomos from its specification when it comes
- `smithay:src/wayland/dispatch2.rs` -- its simplified dispatch over `wayland-server`'s: the crate implements `wayland-server`'s `Dispatch` and `GlobalDispatch` itself, delegated by its `delegate_*` macros
- `smithay:src/wayland/dmabuf/` -- atomos's own module of the protocol, `src/linux_dmabuf/`, from its specification, with no line of Smithay's
- `smithay:src/wayland/drm_lease/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/drm_syncobj/` -- the protocol is not served yet, a later slice of roadmap M22.5; written for atomos from its specification when it comes
- `smithay:src/wayland/fifo/` -- atomos's own module of the protocol, `src/fifo.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/fixes.rs` -- the protocol is not served: the core's server side lists no `wl_fixes` (`atomos-wayland-protocols`' `pins.yaml`); one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/foreign_toplevel_list/` -- the protocol is not served: the shell's components, the only clients told the windows, are told them by atomos's private protocol `atomos_desktop_shell_v1` (`src/shell/mod.rs`), one protocol for what they need beyond a window list -- the overview, the switcher, the workspaces -- which neither it nor `wlr-foreign-toplevel-management` carries; one the Desktop comes to need for another client is written for atomos from its specification (M22.5)
- `smithay:src/wayland/fractional_scale/` -- atomos's own module of the protocol, `src/fractional_scale.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/idle_inhibit/` -- the protocol is not served yet, a later slice of roadmap M22.5; written for atomos from its specification when it comes
- `smithay:src/wayland/idle_notify/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/image_capture_source/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/image_copy_capture/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/input_method/` -- the protocol is not served: the desktop's 25 languages are typed without an input method (decision 0222, amended 2026-12-28)
- `smithay:src/wayland/keyboard_shortcuts_inhibit/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/pointer_constraints.rs` -- atomos's own module of the protocol, `src/seat/constraints.rs`, from its specification and Mutter's, with no line of Smithay's
- `smithay:src/wayland/pointer_gestures.rs` -- atomos's own module of the protocol, `src/seat/gestures.rs`, from its specification and Mutter's, with no line of Smithay's
- `smithay:src/wayland/pointer_warp.rs` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/presentation/` -- atomos's own module of the protocol, `src/presentation.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/relative_pointer.rs` -- atomos's own module of the protocol, `src/seat/relative.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/security_context/` -- atomos's own module of the protocol, `src/security_context.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/session_lock/` -- atomos's own module of the protocol, `src/session_lock.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/single_pixel_buffer/` -- atomos's own module of the protocol, `src/single_pixel_buffer.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/tablet_manager/` -- atomos's own module of the protocol, `src/tablet.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/text_input/` -- atomos's own module of the protocol, `src/text_input.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/viewporter/` -- atomos's own module of the protocol, `src/viewporter.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/virtual_keyboard/` -- the protocol is not served: the screen keyboard is not in 1.0 (decision 0222, amended 2026-12-28)
- `smithay:src/wayland/virtual_pointer/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/xdg_activation/` -- atomos's own module of the protocol, `src/activation.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/xdg_foreign/` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/xdg_system_bell.rs` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/xdg_toplevel_icon.rs` -- the protocol is not served; one the Desktop comes to need is written for atomos from its specification (M22.5)
- `smithay:src/wayland/xdg_toplevel_tag.rs` -- atomos's own module of the protocol, `src/toplevel_tag.rs`, from its specification, with no line of Smithay's
- `smithay:src/wayland/xwayland_keyboard_grab.rs` -- XWayland's keyboard grab protocol: atomos has no X11 session, and XWayland waits for the desktop's question DQ-10
- `smithay:src/wayland/xwayland_shell.rs` -- XWayland's shell protocol: atomos has no X11 session, and XWayland waits for the desktop's question DQ-10
- `smithay:src/xwayland/` -- XWayland and the X11 window manager: atomos has no X11 session, and XWayland waits for the desktop's question DQ-10 (`docs/desktop/ports/compositor.md`)

## Files

- `smithay:src/utils/geometry.rs` -> `src/geometry.rs` -- whole pixels (`i32`) in three spaces, instead of seven kinds of number, and only the conversions the compositor makes, each edge counted in `i64` and held to `i32`: the protocol sends whole pixels alone, and no rectangle of the wire may overflow
- `smithay:src/utils/serial.rs` -> `src/serial.rs` -- no process-wide `SERIAL_COUNTER`, a counter that starts where it is told (`starting_at`) and says its latest serial (`latest`): each state that hands out serials owns its counter, and a test begins near the wrap through the interface
- `smithay:src/wayland/compositor/cache.rs` -> `src/compositor/mod.rs` -- pending, cached and current state as one typed record, `SurfaceState`, and a waiting commit one `Committed`, instead of caches found by `TypeId`: a cache of another type was a panic, and every double-buffered field of this crate's protocols is known
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/mod.rs` -- how a commit's state merges into the cached and the current state, the offsets of synchronised commits added up where Smithay kept the last, and a buffer released once nothing holds it where Smithay released one per commit: a client that moved its buffer in two commits its parent applied at once lost the first move, and a buffer still shown was released; not-forwarded: waits for the owner
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/region.rs` -- the `wl_region` requests, each rectangle counted against its client's retained bytes: a client's objects are bounded in sum (`quota::RETAINED_BYTES`); and a region handed to a surface shared, copied only where the client changes it while a surface still holds it, where Smithay copied it at every request that handed it over (4.8 us of a thousand rectangles, now 0.37 us); not-forwarded: waits for the owner
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/subsurface.rs` -- the subsurface tree bounded in depth, breadth and size: a client could make the compositor walk and draw a tree without end; not-forwarded: waits for the owner
- `smithay:src/wayland/compositor/handlers.rs` -> `src/compositor/surface.rs` -- frame callbacks bounded (`quota::FRAME_CALLBACKS`), `wl_surface.get_release` of version 7 served with its release callbacks bounded, and a transform outside the enumeration refused with `invalid_transform` where Smithay passed over it: a client could make the compositor hold callbacks without end, and the protocol names the error; not-forwarded: waits for the owner
- `smithay:src/wayland/compositor/mod.rs` -> `src/compositor/mod.rs` -- a role is a type, `Role`, and no hook is registered at run time: the checks before a commit, xdg-shell's, the lock surface's and the viewport's, are called by name, where Smithay's hooks asserted the compositor's state type and panicked on another
- `smithay:src/wayland/compositor/mod.rs` -> `src/compositor/region.rs` -- a region's rectangles bounded (`quota::REGION_RECTANGLES`), a client past it ended with `wl_display.no_memory`: Smithay grew the list for as long as the client sent; not-forwarded: waits for the owner
- `smithay:src/wayland/compositor/transaction.rs` -> `src/compositor/mod.rs` -- a synchronised subtree's state applied with its parent's, with no transaction blockers: what holds a commit back -- fifo-v1's barrier, commit-timing-v1's time, its buffers' writers -- holds it in its surface's queue of content updates (`src/compositor/queue.rs`), as `wl_surface.commit` defines the queue since wayland 1.23
- `smithay:src/wayland/compositor/tree.rs` -> `src/compositor/mod.rs` -- the subsurface tree, walked without recursion where Smithay recursed: a deep tree could overflow the compositor's stack; not-forwarded: waits for the owner
- `smithay:src/wayland/mod.rs` -> `src/lib.rs` -- the modules' layout and the `delegate_*` macros' pattern alone: the crate serves the protocols the Desktop needs, and the rest of its root is atomos's own
- `smithay:src/wayland/output/handlers.rs` -> `src/output.rs` -- the bind and an instance's end, with one mode, current and preferred, where Smithay tells every mode, the output itself each instance's data, no scale of a client's own, and no handler told of a bind: a monitor is shown in the one mode the compositor chose, its scale has one type from the monitor's choice to every client (decision 0341), and the output keeps its instances itself (`Output::instances_of`)
- `smithay:src/wayland/output/mod.rs` -> `src/output.rs` -- `wl_output` alone, without `xdg-output`; a change tells every instance the output's whole description again, its scale the ceiling of the one `Scale`; the surfaces shown held until each leaves or is forgotten as it is destroyed (`Output::forget`), where Smithay held them weakly and swept them: `xdg-output` comes with the desktop shell's needs, a scale has one type (decision 0341), and a destroyed surface's outputs are dropped where it ends, as Mutter drops them
- `smithay:src/wayland/seat/keyboard.rs` -> `src/seat/keyboard.rs` -- no xkbcommon, the keys and modifiers the compositor read sent as it tells them, and the keymap one sealed memfd handed to every client: the compositor reads keys, as Mutter's `MetaWaylandKeyboard` does, and no client can change the keymap under another
- `smithay:src/wayland/seat/mod.rs` -> `src/seat/mod.rs` -- the protocol and the foci alone, the seats, keyboards and pointers bounded per client, and the selections offered by the seat's one move of the keyboard's focus: grabs, key repeat and focus policy are the compositor's, every event goes to each instance, and no compositor can move the focus and forget the selections; not-forwarded: waits for the owner
- `smithay:src/wayland/seat/pointer.rs` -> `src/seat/pointer.rs` -- no grabs, and a gesture under way ended for its client as the focus leaves it (`src/seat/gestures.rs`): grabs are the compositor's, and a client the pointer left is told nothing more
- `smithay:src/wayland/seat/touch.rs` -> `src/seat/touch.rs` -- the touch capability while a touch screen is plugged, each point held by the surface it went down on, and no grabs: grabs are the compositor's, as the pointer's are
- `smithay:src/wayland/selection/data_device/device.rs` -> `src/data_device.rs` -- `wl_data_device`'s requests, a drag granted by the compositor for a press on the client's own surface: no client can start a drag it was not asked for by the person
- `smithay:src/wayland/selection/data_device/mod.rs` -> `src/data_device.rs` -- the manager alone, the offers, the clipboard served through the module `selection`, and drag and drop with version 3's negotiation of actions atomos's own: one implementation of a selection serves the clipboard and the primary selection, and drag and drop follows the protocol and Mutter's choice of an action
- `smithay:src/wayland/selection/data_device/source.rs` -> `src/data_device.rs` -- a source's mime types bounded, through the module `selection`, and every refusal the protocol names made where Smithay logged it: a client could make the compositor hold mime types without end, and a request the protocol refuses must end its client; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/handlers.rs` -> `src/xdg/mod.rs` -- the module's layout alone: its handlers are each in a file of its own
- `smithay:src/wayland/shell/xdg/handlers/positioner.rs` -> `src/xdg/positioner.rs` -- an anchor rectangle of no width or height allowed, a negative size refused with `invalid_input`: the protocol allows a popover pointing at a point, and reserves `invalid_input` for a negative size; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/handlers/surface.rs` -> `src/xdg/surface.rs` -- the role object, the window geometry and the acknowledgement of a configure held by the surface's typed role state instead of a type-erased map, and an `xdg_surface` destroyed before its role object refused (`defunct_role_object`): the role's state is one record (`RoleState`), and the protocol names the error; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/handlers/surface/popup.rs` -> `src/xdg/popup.rs` -- a popup's grab the compositor's to grant or refuse, and the protocol's refusals made here: a grab after the popup is shown or above a popup that did not grab (`invalid_grab`), a reposition by an incomplete positioner (`invalid_positioner`), a popup destroyed before those above it (`not_the_topmost_popup`): the compositor places popups and decides grabs, as Mutter does, and the protocol names each error; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/handlers/surface/toplevel.rs` -> `src/xdg/toplevel.rs` -- titles and application ids bounded (`quota::TITLE_BYTES`, `quota::APP_ID_BYTES`): a client could make the compositor hold text without end; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/handlers/wm_base.rs` -> `src/xdg/wm_base.rs` -- the global's requests with its data typed, and `get_xdg_surface` refused for a surface of another role or one that is an `xdg_surface` already (`role`) and for one with a buffer attached or committed (`invalid_surface_state`), where Smithay made an `xdg_surface` of any surface: xdg-shell.xml makes an `xdg_surface` only of a surface with no role and no buffer, and names the errors; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/mod.rs` -> `src/xdg/mod.rs` -- the role's state one typed record held by the surface, configures awaiting an answer bounded (`quota::PENDING_CONFIGURES`), and no decorations or foreign toplevels: a client could make the compositor hold configures without end, and those protocols come with the blocks that need them; a window's dialog hint is kept in its state for atomos's own module of xdg-dialog, `src/dialog.rs`; not-forwarded: waits for the owner
- `smithay:src/wayland/shell/xdg/mod.rs` -> `src/xdg/positioner.rs` -- `PositionerState` and where it places a popup, in the whole pixels of `src/geometry.rs`, computed in `i64` and held to the ends of `i32`: the crate counts in `i32` alone, and a client's numbers near its ends must not overflow, which ends the compositor where overflow is checked; not-forwarded: waits for the owner
- `smithay:src/wayland/shm/handlers.rs` -> `src/shm.rs` -- the protocol's handling, a pool no larger than its file when it is made and each time it grows, and its file counted as a descriptor the client has the compositor keep: Smithay mapped whatever size the client named and caught the fault later; not-forwarded: waits for the owner
- `smithay:src/wayland/shm/mod.rs` -> `src/shm.rs` -- pools read with `pread(2)` instead of mapped, and a pool only of a file in memory (tmpfs, hugetlbfs): no process-wide `SIGBUS` handler and no `unsafe`, and no read on the compositor's one loop can wait for a FUSE daemon, NFS, a FIFO or a device
- `smithay:src/wayland/socket.rs` -> `src/socket.rs` -- a refused `accept(2)` pauses the listener and backs off instead of ending the event loop, and the directory it binds in is its caller's to name, never `XDG_RUNTIME_DIR` read from the environment: a client that filled the compositor's descriptors ended the session for every client (the porting record's F-3), and inside the compositor's unit the directory PAM names in `XDG_RUNTIME_DIR` is not there (it binds in `$RUNTIME_DIRECTORY`); not-needed: Smithay mends it itself after the commit followed (commit `0316804`), an `accept(2)` that fails ending the loop no longer
- own -> `src/access.rs` -- the privileged-role gate
- own -> `src/activation.rs`
- own -> `src/alpha_modifier.rs`
- own -> `src/clients/account.rs` -- what a dispatch's processor time went to, counted by the one delegation
- own -> `src/clients/connections.rs` -- the connections served, bounded per holder and over all
- own -> `src/clients/call.rs` -- a dispatch measured on its thread's processor time
- own -> `src/clients/machine/group.rs`
- own -> `src/clients/machine/mod.rs`
- own -> `src/clients/machine/processors.rs`
- own -> `src/clients/machine/stall.rs`
- own -> `src/clients/machine/task.rs`
- own -> `src/clients/mod.rs`
- own -> `src/clients/passing.rs` -- the descriptors passed each client and not yet read, bounded per client and over all (rulebook R22.64)
- own -> `src/clients/room.rs` -- room on a client's connection: whether what is sent it now is taken without waiting
- own -> `src/clients/spent.rs`
- own -> `src/clipboard_history.rs` -- the clipboard history's stand-in for a copy whose program has closed, its role alone
- own -> `src/commit_timing.rs`
- own -> `src/compositor/queue.rs` -- a surface's queue of content updates, held by fifo-v1's barrier, commit-timing-v1's target time and its buffers' readiness
- own -> `src/compositor/readiness.rs` -- the readiness of a content update's buffers, the queue's third constraint: a DMA-BUF's writers' fences, asked at the commit without a wait and waited for as a sync file, and any fence handed in
- own -> `src/data_control.rs` -- the clipboard history's view of the seat's two selections, its role alone
- own -> `src/descriptors.rs` -- the descriptors a client has the compositor keep, counted against one bound
- own -> `src/dialog.rs` -- xdg-dialog, from its specification; Mutter's `meta-wayland-xdg-dialog.c` read for when a hint applies, no line translated
- own -> `src/fifo.rs`
- own -> `src/fractional_scale.rs`
- own -> `src/harness/lock.rs`
- own -> `src/harness/mod.rs`
- own -> `src/harness/wire.rs`
- own -> `src/linux_dmabuf/mod.rs` -- held against Smithay's `src/wayland/dmabuf/` at the commit: no line taken
- own -> `src/linux_dmabuf/params.rs`
- own -> `src/linux_dmabuf/table.rs`
- own -> `src/locking.rs`
- own -> `src/motion.rs` -- atomos's private protocol, `atomos_motion_v1`
- own -> `src/naming.rs` -- how the compositor's journal names a client, by who gave the name, a name another gave quoted whole
- own -> `src/presentation.rs` -- the feedback a field of the surface's typed state, bounded per surface
- own -> `src/primary_selection.rs`
- own -> `src/protected_surface.rs` -- atomos's private protocol, `atomos_protected_surface_v1`: a surface left out of every capture, its mark granted to a secret field's client or a security role alone
- own -> `src/quota.rs`
- own -> `src/retained.rs` -- the bytes a client has the compositor keep, counted against one bound
- own -> `src/seat/constraints.rs` -- pointer-constraints, from its specification; Mutter's `meta-wayland-pointer-constraints.c` read for when a constraint holds and where a lock leaves the pointer, no line translated
- own -> `src/seat/gestures.rs` -- pointer-gestures, from its specification; Mutter's `meta-wayland-pointer-gesture-*.c` read for what a client is told, no line translated
- own -> `src/seat/relative.rs` -- relative-pointer, from its specification
- own -> `src/seat/resolved.rs` -- atomos's private protocol, `atomos_keys_v1`: each key as the compositor resolved and composed it
- own -> `src/security_context.rs`
- own -> `src/selection.rs` -- the one implementation of the clipboard and the primary selection
- own -> `src/session_lock.rs`
- own -> `src/session_management.rs`
- own -> `src/shell/mod.rs` -- atomos's private protocol, `atomos_desktop_shell_v1`
- own -> `src/shell/outbox.rs` -- what one component of the shell has been told, what it has still to be told, and the pieces it is told in
- own -> `src/single_pixel_buffer.rs`
- own -> `src/tablet.rs` -- tablet-v2, from its specification: each tablet, tool and pad handed to every tablet seat, a tool's and a pad's focus, bounded per client
- own -> `src/tearing_control.rs`
- own -> `src/text_input.rs`
- own -> `src/toplevel_tag.rs`
- own -> `src/viewporter.rs`
