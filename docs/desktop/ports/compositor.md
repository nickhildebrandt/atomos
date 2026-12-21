# Porting Mutter and gnome-shell 51 onto atomos's own Smithay fork

The porting specification of the atomos Desktop's compositor
([the playbook](../porting.md), step 0.2). It covers:

- the map of Mutter's and gnome-shell's parts onto atomos's crates;
- what of Smithay the fork keeps, cuts or rewrites, and why;
- the Smithay commit the fork was taken from;
- the defects of Smithay and its dependencies that the research and this
  block found, and how the fork deals with each: fixed (**F**), or left to
  a product decision or a later block (**D**).

Its basis is the owner's decision of 2026-12-18: Smithay becomes atomos's
own trimmed fork inside the monorepo; Mutter and gnome-shell are ported on
top of it; the desktop looks and moves like GNOME; it is drawn on the GPU
and always fluid; and there is no X11 session.

The crates' own documentation says what each module is now, and each
`ATTRIBUTION.md` says what it ports. Where the code departs from this plan,
the code is right and this page is the record of what was planned.

## 1. The crates

| Crate | Licence | What it is |
|---|---|---|
| `atomos-wayland` | Apache-2.0, with Smithay's MIT notice | The Wayland protocol as the compositor serves it: atomos's fork of Smithay's protocol frontend. `#![forbid(unsafe_code)]`. |
| `atomos-graphics` | Apache-2.0 | The one place atomos talks to Mesa: EGL, GLES and GBM behind a safe interface. The graphics exception of CONTRIBUTING §3, decision 0113. |
| `atomos-compositor` | GPL-3.0-or-later | The program, and the port of Mutter and gnome-shell. `#![forbid(unsafe_code)]`. |

**calloop, forked by one line of its manifest** (decision 0112, point 5).
`forks/calloop/` is calloop 0.14.5 as crates.io serves it, but for its
tracing without the `log` feature, which no feature of calloop's turns off,
and which gave every crate of the workspace a log fallback in every event
macro. `ci/forks.py` holds it to the published crate at every `deps` stage.

**Why the fork is not GPL.** The brief put the fork "under the desktop's
GPL boundary". CONTRIBUTING §11 and decision 0103 make the boundary "no
wider than the port": a crate is GPL because it ports GPL code, and nothing
of Smithay is GPL. So the fork stays on atomos's own licence and keeps
Smithay's MIT notice. Only `atomos-compositor`, which ports Mutter's code,
is GPL. The boundary check (`ci/licence-boundary.py`) holds this: the GPL
crate may link the Apache-2.0 ones, and never the other way round.

## 2. Mutter and gnome-shell, part by part

Line counts are of the 51.2 trees, as the desktop research measured them
(its §4.1). The code this block ports is Mutter 51.1, commit
`41875922dabba1b03afd2edf3a5b5da8ad02ef9a`, the tree at hand; each
`ATTRIBUTION.md` names it.

| Upstream part | Lines | Where it goes | State after this block |
|---|---:|---|---|
| Clutter's frame clock (`clutter-frame-clock.c`) and `mtk-time-utils.c` | 2,400 | `atomos-compositor::frame_clock` | **Ported**: fixed refresh, double and triple buffering, the update-duration estimator. Variable refresh, the passive mode, timelines, deferred times and inhibition come later. |
| The rest of Clutter: scene graph, layout, events, gestures, accessibility, colour pipeline | 75,000 | `atomos-compositor` (a scene module, a crate of its own once it is large) | Not started. The painter (`paint`) draws a background and the windows' surface trees. |
| Cogl | 43,000 | `atomos-graphics` | The GLES 2 subset a first frame needs: textures, an offscreen and a GBM target, solid and textured quads, readback. |
| Native backend: KMS, GBM, EGL, secondary GPU, virtual monitors | 30,000 | `atomos-compositor::kms`, `atomos-compositor::headless`, `atomos-graphics` | One monitor, legacy mode set and page flip, and a headless screen; the card opened by logind, and drawing paused while the session is not in front. Not yet: atomic commits, planes, hot plug, a secondary GPU. |
| Core window management (`window.c`, constraints, placement, stacking, key bindings) | 30,000 | `atomos-compositor::desktop`, `atomos-compositor::input`, later a `window` module | A new window is told the output as its bounds, is centred on the output, and once shown is focused, raised and told it is activated (`focus-new-windows`). Click to focus and raise; the focus on a window's going to its parent or the most recent (`focus_ancestor_or_mru_window`); the MRU list; gnome-shell's application switcher on Alt+Tab, its window switcher on Alt+`Above_Tab`, `cycle-windows` on Alt+Escape, virtual terminals on Control+Alt+F1 to F12, and no binding on Control+Alt+Delete (D-16); a window moved by its client's request or with Super and the left button; popups placed by their positioner and kept on the output (`meta-window-wayland.c`'s constraints), and a menu's grab. Window management (M22.7, first slice): a new window centred on the work area, the next cascaded, a window with a parent centred over it a third down (`place.c`); a window covering most of the work area maximised as it shows, and floating again at four fifths at most (`window.c`); maximising, tiling halves and full screen by the client's request, by GNOME's keys (Super+Up/Down/Left/Right, Alt+F5, Alt+F10, Super+H, Alt+F4) and by a drag to an edge with the place shown, shaken loose by the shake threshold (`meta-window-drag.c`); resizing from an edge, held to the window's smallest and largest; minimising; GNOME's dynamic workspaces (`WorkspaceTracker`) on Super+Page Up/Down, Super+Home/End, Super+Alt+Left/Right and Control+Alt+Left/Right, with Shift carrying the window; the activities overview on Super alone, drawn by the compositor -- the windows laid out as `UnalignedLayoutStrategy` lays them, the workspaces' strip, a 250 ms passage -- and the shell's components told the windows, the focus, the workspaces, the switcher and the windows' slots (D-19). The work area is the output less the layer surfaces' exclusive zones and the top bar, and the windows follow it; the top layer is beneath a window shown full screen; while the session is locked the overview stays shut, and the lock ends a move, a resize and a snap (M22.5). Not yet: D-20 to D-27. |
| Wayland protocols and surfaces | 37,000 | `atomos-wayland` (state machines), `atomos-compositor::desktop` (policy) | `wl_compositor`, `wl_subcompositor`, `wl_shm`, `wl_output`, `xdg_wm_base` (version 7), `wl_data_device_manager` (version 3, D-10), and since M22.5's first slice the protocols of §7, each privileged global behind the role gate of `atomos_wayland::access`. |
| Input: libinput, xkb, seats, keyboard accessibility, barriers | 17,000 | `atomos-wayland` (`wl_seat`) and `atomos-compositor` (`logind`, `input`) | **Followed, not copied** (decision 0116): the seat's devices taken through logind as `meta-launcher.c` takes them, read by libinput and set as `meta-input-settings-native.c` sets GNOME's defaults; keymaps by xkbcommon; the seat's keyboard and pointer, their foci, an implicit grab, scrolling as `meta-wayland-pointer.c` tells it, and the Adwaita cursor. Not yet: keyboard accessibility, pointer barriers, touch, tablets, text input, layout switching, the compositor's own key repeat (seat version 10). |
| Compositor: window actors, shaped textures, effects, drag and drop | 16,000 | `atomos-compositor` | Not started beyond the painter. |
| Monitor configuration (`monitors.xml`, EDID, DisplayConfig) | 15,000 | `atomos-compositor` | Not started. |
| Screen cast, remote desktop, input capture | 16,000 | `atomos-compositor`, and PipeWire buffers in `atomos-graphics` | Not started. |
| Colour management, mtk, backend core | 17,500 | `atomos-compositor`, `atomos-graphics` | Not started. |
| X11 for Xwayland clients | 20,000 | Not ported until DQ-10 decides | — |
| gnome-shell: St, `src/`, the `js/` the desktop keeps | 25,000 C, 15,000 C, about 45,000 JS | `atomos-compositor`, as the shell block decides | Not started. |

## 3. Smithay: what the fork keeps, cuts and rewrites

**The commit.** Smithay `master` at
`c132890145517efe8a114767357afa392b7862dc` of 2026-12-17: 112,543 lines,
MIT, copyright 2017 Victor Berger and Victoria Brekenfeld and the
contributors.

**How it was taken.** The fork is a rewrite along Smithay's design, not a
copy. Smithay's module boundaries, its delegation of `wayland-server`'s
dispatch to per-protocol state types, and its handler traits stay. Changed:

- Type-erased state goes: `UserDataMap`, `TypeId`-keyed hooks and `Any`
  downcasts become typed state.
- No `tracing`.
- No lock is unwrapped: a poisoned lock is taken over, so a panic in one
  handler does not cascade.
- Every bound of `atomos_wayland::quota` is added.

The upstream modules the fork took are 11,407 lines: ten of 10,176, and
`selection/data_device` of 1,231. The fork's source is 5,725 lines with
its unit tests, and its protocol tests another 4,730. Every source file
names its origin in its header. These counts are of block DESK-2; block D-3 added the seat
(`wayland/seat/`, rewritten, the table's row).

| Smithay | The fork | Why |
|---|---|---|
| `utils/geometry.rs`, `utils/serial.rs` | `geometry`, `serial` | **Rewritten smaller.** Whole pixels and three coordinate spaces, instead of seven number kinds; saturating arithmetic. |
| `wayland/compositor/` | `compositor` | **Rewritten.** A typed role; a bounded, iterative surface tree; buffer offsets of merged synchronised commits summed; no transaction blockers yet (they come with explicit sync). |
| `wayland/shm/` | `shm` | **Rewritten.** A pool is memory alone: a memfd, or a regular file of tmpfs or hugetlbfs (F-12). Pools are read with `pread`, never mapped: no `SIGBUS` handler, no `unsafe` (F-4). Mapping sealed pools is `atomos-graphics`' later work (D-5). |
| `wayland/output/` | `output` | **Kept, smaller.** `wl_output` only; `xdg-output` comes with the shell's needs. |
| `wayland/shell/xdg/` | `xdg` | **Rewritten.** Toplevels and popups with their protocol errors; zero-size anchor rectangles accepted (F-7); a popup's grab and reposition handed to the compositor, which places it (D-8). `xdg-decoration` and `xdg-dialog` come later. |
| `wayland/socket.rs` | `socket` | **Rewritten.** A refused `accept(2)` pauses and backs off (F-3). |
| `backend/egl`, `backend/renderer/gles` | `atomos-graphics` | **Replaced**: the graphics exception crate is written fresh from the Khronos specifications (decision 0113), its `unsafe` in one `raw` module, safe types around it. |
| `backend/drm`, `backend/allocator/gbm` | `atomos-compositor::kms`, `atomos-graphics`, `atomos-syscall::drm` | **Replaced** for one monitor: a scanout buffer's framebuffer is made of GBM's own handle on the same open of the device, as Mutter does (`ADDFB2`), through atomos-syscall's KMS calls (decision 0157; the drm crate before). `DrmCompositor`'s planes and atomic logic come later (D-6). |
| `wayland/seat/` | `seat` | **Rewritten** (decision 0116): `wl_seat` at version 9, `wl_keyboard` and `wl_pointer` with their foci held by the seat and handed by the compositor; every instance bounded per client (`quota::SEAT_OBJECTS`), the keymap in a sealed memfd of at most `quota::KEYMAP_BYTES`; a cursor set only by the focused client for its latest entry; no touch (`missing_capability`). The pointer's grabs and the keyboard's focus policy are the compositor's, not the seat's. |
| `backend/libinput`, `backend/session`, `backend/udev`, `input/` | `atomos-compositor::input`, `atomos-compositor::logind` | **Replaced**: libinput through the `input` crate and logind over `atomos-dbus` (decision 0150), as Mutter speaks them; no libseat (decision 0116). A device is asked of logind by the numbers sysfs says for its name (`/sys/class/<class>/<name>/dev`, the class whose `DEVNAME` is the path below `/dev`, a character device), never by a device file: the compositor's own `/dev` holds none of the seat's devices, which are the session's only as logind opens them. |
| `desktop/` | — | **Not taken.** Mutter's window management is ported instead (§2). |
| `backend/x11`, `backend/winit`, `xwayland/`, `wayland/xwayland_*` | — | **Cut.** No X11 session (owner); Xwayland waits for DQ-10; a nested session runs on the headless screen instead of winit. |
| `backend/vulkan`, `renderer/pixman`, `renderer/glow`, `renderer/test` | — | **Cut.** The renderer is GLES on EGL. |
| `wayland/selection/data_device/` | `data_device` | **Rewritten, the requests alone.** `wl_data_device_manager`, sources and devices with their bounded MIME types; nothing is offered until a seat gives focus (D-10). GTK 4 does not show a window without the global. |
| Every other protocol of `wayland/` | — | **Written for atomos** where M22.5 serves one (§7): from the protocols' specifications, with no code of Smithay's. The rest come one by one, each when the desktop needs it: dmabuf, text input, primary selection and others. |

## 4. Defects found, and what the fork does

Every **F** has a test that pins it, in the crate named.

| | Defect | Where | What the fork does |
|---|---|---|---|
| F-1 | **An uninitialised read**: `get_dmabuf_formats` allocates with `with_capacity`, lets `eglQueryDmaBufModifiersEXT` fill, then calls `set_len`. llvmpipe never writes `external_only`, so Rust reads uninitialised memory (valgrind, research US-8). | Smithay `backend/egl/display.rs` | `atomos-graphics` initialises every buffer a foreign call fills (decision 0113, GR-n). |
| F-2 | **Unbounded resources per client**: damage rectangles, region rectangles, frame callbacks (pending, and cached by synchronised subsurfaces), subsurface depth, children and tree size, pending configures, title and app id lengths. | Smithay `wayland/compositor`, `wayland/shell/xdg` | Each is bounded in `atomos_wayland::quota`. Damage past its bound becomes the whole surface. A client past a bound that cannot degrade is disconnected with `wl_display.no_memory`. The compositor bounds what it holds for a client in `desktop`: frame callbacks held for a frame, texture bytes, and the padding of a buffer's rows; and it reads only the buffers a frame shows. |
| F-3 | **A refused `accept(2)` ends the event loop**: `ListeningSocketSource` returns the error, and calloop stops. One client holding `EMFILE` ended cosmic-comp; five ended niri. | Smithay `wayland/socket.rs` | The socket pauses, backs off from 10 ms to 1 s, says so at each doubling, and accepts again (`atomos_journal::accepting`). Connected clients never notice. |
| F-4 | **A process-wide `SIGBUS` handler** for `wl_shm` pools, with no seal check, reading a thread-local inside the handler (`LocalKey::with` is not documented as async-signal-safe). | Smithay `wayland/shm/pool.rs` | No mapping, no handler: rows are read with `pread`. A pool shrunk under the compositor reads short, and its client is disconnected with `wl_shm.invalid_fd`, as libwayland does. |
| F-5 | **Recursive surface-tree walks**: a deep subsurface tree could overflow the stack. | Smithay `wayland/compositor/tree.rs` | Iterative walks, and a depth bound of 32. |
| F-6 | **A merged synchronised commit keeps only the last buffer offset**. | Smithay `wayland/compositor/cache.rs` | Offsets are summed as commits merge; a replaced buffer that was never read is released. |
| F-7 | **A zero-size `xdg_positioner` anchor rectangle is refused**; the protocol allows one. | Smithay `wayland/shell/xdg/handlers/positioner.rs` | Accepted; negative sizes are refused with `invalid_input`. |
| F-8 | **Panicking hooks and global identifier sets**: `TypeId`-asserting hooks, and a process-global `HashSet` with a panic in `utils/ids.rs`. | Smithay `wayland/compositor/hooks`, `utils/ids.rs` | Neither exists: the state is typed, and no handler path panics. |
| F-9 | **Events above a client's bound version**: `wl_output.name` and `.description` (version 4) were sent to a version-3 bind. GTK 4.18 binds version 3, and libwayland aborts it. | Found in this fork by the GTK window test; Smithay gates these. | Every event is gated by its `since` version, and the fork's tests bind every version. |
| F-10 | **A refresh rate of zero**, which `wl_output` uses for "unknown", becomes an infinite interval cast to an integer: undefined behaviour in C. | Mutter `clutter-frame-clock.c` | `frame_clock` counts it as 60 Hz. Its arithmetic is integer throughout, rounding as `roundf` does. |
| F-11 | **Client numbers added without bound**: a positioner's anchor, size and offset near the ends of `i32` overflowed, which with overflow checks aborts the compositor. Found in this fork by the second review. | `atomos-wayland::xdg::positioner` | Computed in `i64` and held to the ends of `i32`, with a property test over every input. |
| F-12 | **A pool's file was never asked what it is**: any descriptor of a fitting length was taken, and its rows were read on the compositor's one loop. A file on a FUSE mount its client made unprivileged, on NFS, a FIFO or a device can make that read wait, and every client freezes with it. Smithay took any descriptor too, and maps it: its `SIGBUS` handler catches a shrink, not a wait. Found in this fork by QA's review. Shown with a fuse-overlayfs daemon stopped by `SIGSTOP`: a `pread` of its file waited until the daemon went on (over 2 s), while `fcntl(F_GET_SEALS)` on the same descriptor refused it in 15 microseconds. | `atomos-wayland::shm` | Only memory is taken. `F_GET_SEALS` is asked first: the kernel answers it from the file itself, for shmem and hugetlbfs files alone, and refuses pipes, sockets, FIFOs and devices, even on tmpfs, without asking any file system. Only then `fstatfs` (tmpfs or hugetlbfs) and `fstat` (a regular file). Anything else is `wl_shm.invalid_fd`, ending that client alone. A shrink under a read stays safe: a pool sealed with `F_SEAL_SHRINK` cannot shrink, and an unsealed one reads short and ends its client (F-4). A pool that passes but cannot be read (opened for writing alone, or memory with a hardware error) ends its client with `wl_shm.invalid_fd` at its first read, rather than being read again at every commit. What a client can still make a read cost is bounded and not a wait on any process: pages it pushed out to swap are read back from the swap device, as a mapped pool's would be. The independent security review that checked this fix found nothing a client can make wait, and confirmed by a FUSE daemon of its own, which logged every request, that `F_GET_SEALS` sends it none, while `fstatfs` and `pread` waited on it; a `pread` of a FUSE file that is never answered cannot even be killed. `pread` is kept over mapping, measured on a 1920x1080 memfd: 0.77 ms a frame (p99 0.95 ms), against 0.20 ms for a pool mapped once and 0.53 ms mapped, copied and unmapped each frame; 5 % of a 60 Hz frame at full damage, against a process-wide handler and `unsafe` (D-5). No other request hands the fork a descriptor it reads: `wl_data_offer.receive` comes only with an offer, and none is made (D-10); the seat's keymap is the compositor's own file, which it writes and clients read (D-3); no `linux-dmabuf` is served. |
| F-13 | **The overview's layout compares a signed gain with a signed loss**: `_isBetterScaleAndSpace` weighs a layout that gains scale but loses room (or the reverse) by `scalePower > spacePower` on the signed differences. A positive gain always beats a negative loss, so a layout is taken even when the room it loses far outweighs the scale it gains. Found by this port's unit tests. | gnome-shell `js/ui/workspace.js` | `desktop::expose::better` compares the magnitudes, as the comments upstream describe ("keep new layout only if scale gain outweighs aspect space loss"). A unit test pins both outcomes. Not reported upstream: anything public needs the owner's permission. |
| D-1 | **wayland-backend's pure-Rust server keeps every file descriptor a client sends**, in an unbounded `in_fds` queue, until a message consumes it: a client can exhaust the compositor's descriptors with stray `SCM_RIGHTS`. It also sends no `wl_display.error` for a malformed message, and accepts unaligned sizes. | `wayland-backend` 0.3.17 `rs/socket.rs`, `rs/server_impl` | Not fixable from the fork's layer: the wire is wayland-backend's. **Decision asked:** fork wayland-backend's server side as atomos code, with a bounded descriptor queue, a fuzzed wire parser and `wl_display.error` (CONTRIBUTING §3's fork rule); or carry the risk until upstream fixes it (A-3 rules out contributing). F-3's backoff limits how far an `EMFILE` reaches meanwhile. |
| D-2 | **Object and buffer counts per client** are not bounded: a client can make objects until memory runs out. | `wayland-backend` object map | With D-1: the bound belongs where objects are made. |
| D-3 | **No input** -- **closed** by block D-3 (decision 0116). | Smithay `input/`, `wayland/seat/` | The seat's devices through logind and libinput, keymaps by xkbcommon, `wl_seat` version 9, focus, stacking, the switcher, the session's keys, moving and popups; tested with input handed to the session as its devices would hand it (`tests/input.rs`) and a GTK 4 window that is typed into on the German layout and clicked (`tests/gtk.rs`). What stays open is D-12 to D-18. |
| D-4 | **Every frame repaints the whole output**, and the painter allocates per frame. | `atomos-compositor::paint`, `session` | Damage tracking (FL-6) and zero allocations per frame (FL-11) come with the scene graph. |
| D-5 | **Unsealed and large pools are read whole on a new buffer size**; sealed pools could be mapped without risk. A pool mapped once is copied in a quarter of `pread`'s time (F-12). | `atomos-wayland::shm` | Mapping pools sealed with `F_SEAL_SHRINK`, whose seal F-12 already reads, is `atomos-graphics`' (research US-6); dmabuf makes most of this moot on a GPU. That work must never take a pool's inode lock (`F_ADD_SEALS`, `ftruncate`, `fallocate` on a client's file), which a client can hold without end, and must still survive a `SIGBUS` of a sealed pool: a hardware memory error, or a huge page hugetlbfs cannot supply. |
| D-6 | **One monitor, legacy KMS.** A framebuffer is made of the handle GBM holds on the same open, as Mutter's is. The card is logind's since D-3. | `atomos-compositor::kms` | Atomic commits, planes and hot plug come with monitor configuration. |
| D-7 | **The frame clock's measure of a frame on KMS leaves out the GPU**: the ready time is taken when `eglSwapBuffers` and the page flip return, before the GPU has finished, so a frame heavy on the GPU is dispatched too late and can miss its vertical blank. The first frame's mode set reports the time it returned as its presentation. | `atomos-compositor::session`, `kms` | A GPU fence or timestamp query as the ready time (Mutter's `kms_ready_time` from the flip's completion), with the frame-budget measurements on hardware. The vertical blank's length is taken from the mode, as Mutter does (`timing`). |
| D-8 | **Popups were dismissed** at once -- **closed** by block D-3. | `atomos-compositor::desktop` | A popup is placed by its positioner and kept on the output (flipped, slid, cut, in the protocol's order, with a property test), moved when its client asks, stacked directly above its own window (a child above its parent), drawn and picked only inside its configured geometry, and dismissed once its parent is no longer shown, so that no client's menu covers or intercepts another window above its own. A menu's grab is granted for its client's last press while that client still has the focus of the device pressed, and once (spent by the grant, by the focus going to another client, and by the switcher taking the keyboard; a nested menu shares its parent's), as Mutter's `meta_wayland_seat_get_grab_info`: it takes the keyboard, only its client has the pointer, and a press elsewhere or another client's window focused dismisses it. Found by the security review of the block. |
| D-9 | **The KMS screen has no automated test**: no build machine has a display the compositor may become DRM master of, and the development host's display is its owner's. | `atomos-compositor::kms` | Excepted from coverage, owner's approval asked. The KMS calls beneath it are tested on vkms since 2026-12-20 -- a mode set, eight flips each at a vertical blank a frame after the last, their events, and the kernel's refusals (`EBUSY`, `EACCES` beside the master, `ENOENT`, `EINVAL`) -- by atomos-syscall's `kms` tests in a QEMU guest of Debian's 6.12 kernel with vkms built from its source, run by hand (decision 0157, measurement 0143). What is left is the compositor itself on vkms, drawn through GBM: roadmap M22.31's harness, which also makes those tests a gate. |
| D-10 | **The clipboard and drag and drop**: `wl_data_device_manager` is served because GTK 4 requires it, but nothing is ever offered. | `atomos-wayland::data_device` | The seat and the keyboard's focus a selection needs are there since D-3; the selection, its offers and drag and drop are the next block's. |
| D-11 | **The texture budget bounds memory, not a frame's work, and only per client.** A client may hold 530 MB of textures (`desktop::TEXTURE_BYTES`); one that damages all of them every frame makes each frame copy and upload that much, holding up every other client's frame, and the number of clients is not bounded. | `atomos-compositor::desktop` | A per-frame upload budget shared round-robin, with what does not fit carried to the next frame, and a cap over all clients; with the scene graph's damage tracking (D-4) and dmabuf, which uploads nothing. |
| D-12 | **No text input or input method**: `zwp_text_input_v3` is not served, so a client composes text from keys alone; dead keys and compose work, as xkbcommon's compose tables are the client's. | `atomos-compositor` | With an input method in the desktop's image (IBus or its successor), which the brief left to "if cheap": it is not, without one. |
| D-13 | **One layout, no switching**: the machine's layout is compiled once, at start (Q-088 writes one), and a changed `/etc/default/keyboard` is read at the next session. Super+Space is not bound. | `atomos-compositor::input` | With the settings' keyboard page, should several layouts ever be offered. |
| D-14 | **The devices' events reach no test**: libinput's events need a machine's keyboards, mice and touchpads, or virtual ones that only root makes (uinput). `input/libinput.rs` is excepted from coverage, owner's approval asked; what its events become is tested by handing the session the same events. | `atomos-compositor::input::libinput` | A test in the qemu tier, where root makes uinput devices in the guest and the compositor runs on a virtio-gpu (with D-9). |
| D-15 | **The pointer is drawn in the frame**, not on a cursor plane, so it moves only as fast as frames are drawn. | `atomos-compositor::desktop::pointer`, `kms` | With planes (D-6). |
| D-16 | **Control+Alt+Delete ends nothing.** It ended the session at once until the review of block D-3; GNOME's `logout` asks first, with a 60-second countdown, and one habitual chord would lose every unsaved document. **Decided by the owner (2026-12-20):** it stays unbound until a confirmation dialog exists. | `atomos-compositor::input::bindings` | Bound to GNOME's `logout` once the shell has the dialog that asks, with its countdown; until then the chord reaches the client with the focus as any other key. |
| D-17 | **Suspend and resume have no path of their own**: logind does not pause the session's devices on suspend, and the kernel restores the CRTC on resume. A touchpad on i2c may be removed and found again on resume, which is libinput's hot-plug path. | `atomos-compositor::session`, `input::libinput` | On the laptop trial's checklist (§6); a path of its own only if the trial shows one is needed. |
| D-18 | **A popup's shadow was cut** -- **closed** by block desktopmachine (2026-12-21). GTK draws a popover's shadow, and the outside of its rounded corners, around the window geometry it configures. The compositor clipped a popup to that geometry (D-8), so in the live demo the shadow stopped at a hard edge and each corner showed a square of it. | `atomos-compositor::desktop` | A popup is drawn within its configured geometry grown by `SHADOW`, 32 logical pixels; Adwaita's popover shadow reaches 19. It takes input only inside the geometry. The margin keeps D-8's bound on what a menu may cover of another window. Tested by `a_popup_s_shadow_is_drawn_around_its_geometry_which_alone_is_picked`, a half-transparent margin over a window, and by `a_menu_is_drawn_within_a_margin_and_takes_the_pointer_only_inside_its_configured_geometry` at the margin's edge. |
| D-19 | **The overview's window layout is the compositor's own** ([decision 0232](../../decisions/0232-the-compositor-draws-the-overview.md)). No window's pixels leave the compositor. It draws the windows scaled into their slots and the workspaces' strip itself, with no readback and no copy, and the shell's overview component -- a transparent, output-sized `xdg_toplevel` taking input only on its widgets -- is told each window's slot and number over the private protocol `atomos_shell_v1`, behind the security-context gate. The shell's components are plain `xdg_toplevel`s placed by the part their client plays (`ShellSurface`), never managed as applications. | `atomos-compositor::desktop::{overview, expose, shell}` | The protocol's glue in `atomos-compositor::shell` is the shell lane's, on this lane's Rust interface (`Desktop::take_shell_changes`, `shell_state` and the requests). |
| D-20 | **No workspace slide**: switching shows the other workspace at once; gnome-shell slides it, 250 ms. Neither are adjacent workspaces peeked at in the overview, nor touchpad swipes tracked 1:1. | `atomos-compositor::desktop` | With the scene graph and the reference animations of M22.31. |
| D-21 | **No rounded corners or shadows** on the overview's windows, the strip's thumbnails or the tile preview; gnome-shell draws them. | `atomos-compositor::desktop::overview`, `paint` | With the painter's shaders. |
| D-22 | **Left-to-right only**: the cascade and the halves are not mirrored for a right-to-left language, as Mutter mirrors them. | `atomos-compositor::desktop::place` | With the session's language. |
| D-23 | **No keyboard move or resize** (Alt+F7, Alt+F8), and no window menu (Alt+Space, `show_window_menu`): the request is heard and nothing is shown. | `atomos-compositor::input`, `desktop` | The menu is the shell's component; the keyboard grabs with it. |
| D-24 | **A minimised window is shown again only by the switcher, the overview or the shell** (`activate_window`): there is no dock or window list yet. | `atomos-compositor::desktop` | The shell's dash, with the shell lane. |
| D-25 | **The toplevel's capabilities** (`xdg_toplevel.wm_capabilities`, version 5) are not sent: clients assume every one. | `atomos-wayland::xdg`, `desktop::window` | Maximise, full screen and minimise announced once the protocol lane's `capabilities` field lands. |
| D-26 | **One output**: the monitor keys (Super+Shift+Left/Right) and workspaces on the primary monitor only (`workspaces-only-on-primary`) wait for several monitors. | `atomos-compositor::input::bindings` | With monitor configuration (D-6). |
| D-27 | **Modal dialogs are placed over their parent but not attached to it** (`attach-modal-dialogs`, gnome-shell's default): they move on their own, and `xdg_dialog_v1` is not served. | `atomos-compositor::desktop::place` | With `xdg-dialog-v1` in `atomos-wayland`. |

## 5. Tests and measurements

- `atomos-wayland`: unit and property tests of every module, and protocol
  tests through `wayland-client` over a socket pair. They cover every
  protocol error the fork posts, every quota, every version gate, and the
  socket's `EMFILE` backoff in a child process with a lowered descriptor
  limit. A pool's file (F-12): a disk file, a pipe, a socket, a FIFO on
  tmpfs, `/dev/null` and a procfs file refused with `wl_shm.invalid_fd`,
  a second client of the display still served; a memfd, one sealed against
  shrinking, one of huge pages and a file of `/dev/shm` taken; a pool shrunk
  under a read, or one that cannot be read, ending its client alone.
- `atomos-graphics`: each GR-n precondition, on EGL surfaceless (llvmpipe
  on the build machines), and under valgrind (decision 0113).
- `atomos-compositor`:
  - The frame clock: unit and property tests over synthetic flip streams.
    Targets stay on the vertical-blank grid; the estimate stays within
    three refreshes.
  - The session: a client's window configured, centred, drawn and read
    back; damage of a band; idle frames paced by the display and drawing
    nothing; a destroyed window; buffers released once, and released when
    never read; a buffer of a new size drawn whole; a refused buffer said
    once and the old pixels kept at their size; frame callbacks bounded
    per client; maximising and full screen answered with a configure.
  - Window management (`tests/windows.rs`, `tests/shell.rs`), driven by
    test clients as an application and a person drive it: placement,
    maximising, tiling and full screen by request, by key and by a drag
    to an edge, shaking loose, resizing from each edge and its limits,
    minimising and closing, workspaces made and dropped as GNOME's,
    the overview opened by Super alone and left by a click or Escape, and
    what the shell's components are told -- each read back as the client
    is configured, as the desktop holds it and as the screen shows it,
    against golden pictures (`tests/golden/windows/`, blessed with
    `ATOMOS_BLESS=1`). Unit and property tests hold the policy: no window
    placed off the work area, the workspaces always settled with an empty
    last one, no two windows' slots in the overview overlapping.
  - The screen: a frame presented when its page flip is read, as on KMS,
    by a test screen; a source the loop refuses; what the listening
    socket brings, served or said; a frame refused for want of DRM's
    master dropped, not an end, and answered on coming back; a session
    started on a virtual terminal not in front, or switched away while it
    started, drawing nothing until logind says it is in front.
  - Input: keys, the pointer, focus, the switcher, moving and popups,
    heard by a client; the session leaving the front -- the releases its
    devices queue handed on before the keyboard and the pointer leave,
    held buttons and a move ended, the focus entered again on coming
    back, Caps Lock kept and lit -- with devices of the tests' own whose
    queue no descriptor signals, read after the seat is taken and after
    each suspend and resume; logind leaving the bus, and a forged word of
    it.
  - The program: its arguments, the `EMFILE` backoff in the child with a
    lowered descriptor limit, and a clean stop on `SIGTERM` that removes
    the socket, however soon after the line naming the socket it comes
    (the signals are blocked before Mesa starts a thread).
  - A GTK 4 window, shown by a client process, read back.
  - The mode arithmetic of KMS (`timing`): refresh rate and the vertical
    blank's length, as Mutter reckons them.
- The frame time on the headless renderer against rules §20 is
  measurement 0106.

## 6. The laptop trial's checklist

What only a machine shows, tried on the HP laptop before the desktop is
called usable there, each with the journal read back:

- Control+Alt+F3 while a client animates and the pointer moves, and back
  with Control+Alt+F2: the session survives, the client is drawn again,
  and no key stays down in it.
- The compositor started on a virtual terminal not in front, then
  switched to: the keyboard and the touchpad work.
- The first tap and the first two-finger scroll after the start, and
  after each return: a tap clicks, the scroll is natural.
- Caps Lock: its light follows the lock, and survives a switch.
- The lid closed and opened (suspend and resume, D-17): the screen is
  shown again, and the touchpad works, also where it was found again
  on i2c.
- A keyboard or mouse plugged in and out while the session runs.
- `systemctl restart systemd-logind`: the session ends, said, and is not
  left without input.

## 7. The protocol surface (M22.5, first slice)

What the first slice of roadmap row M22.5 serves, and who sees it. Each
global's version is the highest its bindings know. The gate is one table,
`atomos_wayland::access::ROLES`: the public socket advertises no privileged
global (rules R22.34, desktop-quality SE-16), and a component of the shell
sees what its role is given, on a socket pair the compositor made
(`Session::insert_shell_client`); nothing goes by path, application id or
environment (ST-3). A bind of a global a client may not see is refused by
the backend as a bind of no global (`wl_display.invalid_object`), which
`tests/access.rs` holds for every access and every privileged global
(the breaker SE-B7).

| Protocol | Version | Seen by | The protocol module | The compositor |
|---|---:|---|---|---|
| `xdg_wm_base` | 7 | everyone | Every request and error, the constrained states by version, the window manager's capabilities set by the compositor and told again only when they change, `invalid_popup_parent`, a nested grab only above a grabbing popup | As before; the capabilities are the window-management lane's to set |
| `zwlr_layer_shell_v1` | 5 | Panel, Overview, Notifications | Every request and error, double-buffered state, the configure handshake, `get_popup`, and `arrange`: wlroots' placement by anchors, margins and exclusive zones, in `i64` and held to the output | Arranged on every layer commit and destroy -- a surface given no room closed and the arrangement made again without it, a zone held while it is in it (one surface more never widens the work area) --; drawn background, bottom, the windows, top, overlay; the exclusive surface of the top and overlay layers has the keyboard, an on-demand one once clicked; the exclusive zones leave `Desktop::work_area`, which the windows follow; the top layer beneath a window shown full screen |
| `ext_session_lock_manager_v1` | 1 | Lock | One lock at a time; a lock destroyed or whose client died leaves the session locked (SE-21); the lock surfaces configured with their output's size and held to it at each commit | Fail closed: while locked only lock surfaces are drawn and picked, the keyboard goes to the first; every grab -- a popup's, the pointer's implicit one, a move -- the last press's grants and the switcher end, and of the compositor's keys only the virtual terminals' switch works, as GNOME's lock screen allows; `locked` is sent once a frame drawn after the lock was accepted was presented (SE-20) |
| `xdg_activation_v1` | 1 | everyone | 128-bit tokens from OpenSSL's generator (Q-204), single use, 30 s old at most, bounded per client and overall; a refused request is answered with a token never held | Granted for the last press a client still holding that device's focus was told of, and to every shell component; an activation raises and focuses a shown window, never while locked |
| `wp_presentation` | 2 | everyone | Feedback bounded per surface; any later commit, with feedback or without, discards the earlier commit's unshown feedback, cached or applied, as Weston's `weston_surface_commit_state` and `weston_subsurface_commit_to_cache` do | One commit's feedback held a surface, whatever frames wait; told the flip's time and the retrace counter of the kernel's page-flip event, with `vsync`, `hw_clock` and `hw_completion`; a frame the screen only predicted is told with no flag; feedback of a surface not shown, or of a dropped frame, is discarded |
| `wp_viewporter` | 1 | everyone | Source in exact 256ths, `bad_value`, `bad_size`, `out_of_buffer` against the attached buffer turned and scaled, `no_surface`; `surface_size`, the one rule of a surface's logical size | A surface is sized by `surface_size` and drawn from the crop of its texture the source names |
| `wp_fractional_scale_manager_v1` | 1 | everyone | The preferred scale told on change, and when the object is made | Every surface is told the output's scale, 120ths of 1 on today's outputs |
| `wp_security_context_manager_v1` | 1 | Launcher | The listening socket checked (`SO_ACCEPTCONN`, `AF_UNIX`, stream), the metadata bounded and set once, a commit once; no nesting | Each committed socket is a source of the loop, its clients served sandboxed -- the public globals alone, with the app's identity -- until the close descriptor hangs up |

**The fuzz targets.** Each protocol is driven from a client's side by a
`drive_*` target (CONTRIBUTING §7): `atomos_wayland::harness`, under the
`harness` feature, holds a reference compositor and a driver that frames
each request on an object the client holds with arguments of any value,
and the compositor's acts between them; the oracle is the server's --
served or a protocol error of an interface the client holds, never a
panic -- and a second client still served. Pure checks inside have their
own: `arrange_layer_surfaces`, `check_viewport`, `read_activation_token`.

**What this slice found and left.**

| | Finding | Where | What is done |
|---|---|---|---|
| P-1 | **wayland-backend panics when a request's handler sends a destructor event on the object that request makes** (`common_poll.rs:284`: the object's data is set after the handler returns). A feedback past its quota answered with `discarded` at once ended the compositor. | `wayland-backend` 0.3.17 | The quota ends the client with `wl_display.no_memory` instead; no handler of the crate ends an object in the request that makes it. A defect of the backend, beside D-1, for its adoption (M22.5's later slice). |
| P-2 | **GTK 4 cannot be a layer surface without gtk4-layer-shell**, which interposes libwayland's symbols, is version 1.0.4 in trixie (session lock only from 1.1), and is installed on no build host. The shell's lane chose role-placed `xdg_toplevel`s, placed by the window-management lane by their connection's role. | the shell, M22.12, M22.13 | layer-shell is served behind the gate for the brief and for clients other than GTK's; whether it stays served with no client of the image's is the owner's question. |
| P-3 | **The lock client, GTK, has the same limit**: `ext_session_lock_surface_v1` needs gtk4-layer-shell 1.1. | M22.11 | The lock is served to the specification; the login lane's recommendation, a Lock-role client that locks through the protocol and draws in role-placed toplevels, is M22.11's. |
| P-4 | **Not yet served from the row**: cursor-shape (its bindings compile only with `wayland-protocols`' `unstable` feature, for the tablet's tool its requests name; it comes with block M22.74's checked-in protocol code, decision 0112), fifo, commit-timing, linux-drm-syncobj, single-pixel-buffer, linux-dmabuf, tearing-control, idle-inhibit, the selection and primary selection, and wayland-backend's adoption (D-1, D-2). | M22.5 | The row's later slices. |
