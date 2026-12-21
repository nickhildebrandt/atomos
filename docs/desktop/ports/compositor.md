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
| The rest of Clutter: scene graph, layout, events, gestures, accessibility, colour pipeline | 75,000 | `atomos-compositor` (a scene module, a crate of its own once it is large) | **The scene's first slice** (M22.6): a flat list of elements per output, the painter (`paint`) handing it the windows' surface trees and the pointer; damage from each texture's updates, moves, cuts, fades and restacking, four frames' history against a buffer's age, culling under opaque elements, no frame drawn where nothing changed, and frame statistics. Not yet: layout, events, gestures, accessibility, colour, effects and animations. |
| Cogl | 43,000 | `atomos-graphics` | The GLES 2 subset a first frame needs: textures, an offscreen and a GBM target, solid and textured quads, readback. |
| Native backend: KMS, GBM, EGL, secondary GPU, virtual monitors | 30,000 | `atomos-compositor::kms`, `atomos-compositor::headless`, `atomos-graphics` | Atomic KMS (`meta-kms-impl-device-atomic.c`'s order: properties by name, a modeset tested with `TEST_ONLY`, then committed), every connected monitor a head with its CRTC and primary plane, the cursor plane switched off, VRR off, a link that failed set again, hot plug heard from udev's monitor group (`drm`'s events alone, by a socket filter, and root's alone taken), and a headless screen; the card opened by logind, and drawing paused while the session is not in front. Not yet: a KMS thread, the cursor and overlay planes used, direct scanout, damage clips, a secondary GPU, virtual monitors. |
| Core window management (`window.c`, constraints, placement, stacking, key bindings) | 30,000 | `atomos-compositor::desktop`, `atomos-compositor::input`, later a `window` module | A new window is told the output as its bounds, is centred on the output, and once shown is focused, raised and told it is activated (`focus-new-windows`). Click to focus and raise; the focus on a window's going to its parent or the most recent (`focus_ancestor_or_mru_window`); the MRU list; gnome-shell's application switcher on Alt+Tab, its window switcher on Alt+`Above_Tab`, `cycle-windows` on Alt+Escape, virtual terminals on Control+Alt+F1 to F12, and no binding on Control+Alt+Delete (D-16); a window moved by its client's request or with Super and the left button; popups placed by their positioner and kept on the output (`meta-window-wayland.c`'s constraints), and a menu's grab. Not yet: resizing, maximising, tiling, workspaces, the switcher's popup (a raised preview stands in for it). |
| Wayland protocols and surfaces | 37,000 | `atomos-wayland` (state machines), `atomos-compositor::desktop` (policy) | `wl_compositor`, `wl_subcompositor`, `wl_shm`, `wl_output`, `xdg_wm_base` (version 6), and `wl_data_device_manager` (version 3, D-10). |
| Input: libinput, xkb, seats, keyboard accessibility, barriers | 17,000 | `atomos-wayland` (`wl_seat`) and `atomos-compositor` (`logind`, `input`) | **Followed, not copied** (decision 0116): the seat's devices taken through logind as `meta-launcher.c` takes them, read by libinput and set as `meta-input-settings-native.c` sets GNOME's defaults; keymaps by xkbcommon; the seat's keyboard and pointer, their foci, an implicit grab, scrolling as `meta-wayland-pointer.c` tells it, and the Adwaita cursor. Not yet: keyboard accessibility, pointer barriers, touch, tablets, text input, layout switching, the compositor's own key repeat (seat version 10). |
| Compositor: window actors, shaped textures, effects, drag and drop | 16,000 | `atomos-compositor` | Not started beyond the painter. |
| Monitor configuration (`monitors.xml`, EDID, DisplayConfig) | 15,000 | `atomos-compositor::monitor` | The EDID's base block read (`monitor::edid`, fuzzed as `read_edid`) for a monitor's identity -- maker, product, serial, name -- size and preferred timing; the mode its preferred one (`meta-monitor.c`); the built-in panel the primary, the others to its right; a scale chosen in exact 120ths from the physical density and said, not yet applied (D-19). Not yet: a stored configuration, DisplayConfig, CTA-861 and DisplayID. |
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
| `backend/drm`, `backend/allocator/gbm` | `atomos-compositor::kms`, `atomos-graphics`, `atomos-syscall::drm` | **Replaced**: a scanout buffer's framebuffer is made of GBM's own handle on the same open of the device, as Mutter does (`ADDFB2`), and shown by atomic commits, through atomos-syscall's KMS calls (decision 0112's amendment; the drm crate before). `DrmCompositor`'s overlay planes and direct scanout come later (D-6). |
| `wayland/seat/` | `seat` | **Rewritten** (decision 0116): `wl_seat` at version 9, `wl_keyboard` and `wl_pointer` with their foci held by the seat and handed by the compositor; every instance bounded per client (`quota::SEAT_OBJECTS`), the keymap in a sealed memfd of at most `quota::KEYMAP_BYTES`; a cursor set only by the focused client for its latest entry; no touch (`missing_capability`). The pointer's grabs and the keyboard's focus policy are the compositor's, not the seat's. |
| `backend/libinput`, `backend/session`, `backend/udev`, `input/` | `atomos-compositor::input`, `atomos-compositor::logind` | **Replaced**: libinput through the `input` crate and logind over libdbus, as Mutter speaks them; no libseat (decision 0116). |
| `desktop/` | — | **Not taken.** Mutter's window management is ported instead (§2). |
| `backend/x11`, `backend/winit`, `xwayland/`, `wayland/xwayland_*` | — | **Cut.** No X11 session (owner); Xwayland waits for DQ-10; a nested session runs on the headless screen instead of winit. |
| `backend/vulkan`, `renderer/pixman`, `renderer/glow`, `renderer/test` | — | **Cut.** The renderer is GLES on EGL. |
| `wayland/selection/data_device/` | `data_device` | **Rewritten, the requests alone.** `wl_data_device_manager`, sources and devices with their bounded MIME types; nothing is offered until a seat gives focus (D-10). GTK 4 does not show a window without the global. |
| Every other protocol of `wayland/` | — | **Later**, one by one, each when the desktop needs it: dmabuf, presentation-time, viewporter, fractional scale, text input, primary selection, layer shell and others. |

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
| D-1 | **wayland-backend's pure-Rust server keeps every file descriptor a client sends**, in an unbounded `in_fds` queue, until a message consumes it: a client can exhaust the compositor's descriptors with stray `SCM_RIGHTS`. It also sends no `wl_display.error` for a malformed message, and accepts unaligned sizes. | `wayland-backend` 0.3.17 `rs/socket.rs`, `rs/server_impl` | Not fixable from the fork's layer: the wire is wayland-backend's. **Decision asked:** fork wayland-backend's server side as atomos code, with a bounded descriptor queue, a fuzzed wire parser and `wl_display.error` (CONTRIBUTING §3's fork rule); or carry the risk until upstream fixes it (A-3 rules out contributing). F-3's backoff limits how far an `EMFILE` reaches meanwhile. |
| D-2 | **Object and buffer counts per client** are not bounded: a client can make objects until memory runs out. | `wayland-backend` object map | With D-1: the bound belongs where objects are made. |
| D-3 | **No input** -- **closed** by block D-3 (decision 0116). | Smithay `input/`, `wayland/seat/` | The seat's devices through logind and libinput, keymaps by xkbcommon, `wl_seat` version 9, focus, stacking, the switcher, the session's keys, moving and popups; tested with input handed to the session as its devices would hand it (`tests/input.rs`) and a GTK 4 window that is typed into on the German layout and clicked (`tests/gtk.rs`). What stays open is D-12 to D-18. |
| D-4 | **Every frame repaints the whole output**, and the painter allocates per frame. **Damage closed by M22.6's first slice (2026-12-21)**: a frame draws only what changed since the frame its buffer holds, nothing an opaque element hides, and nothing at all where nothing changed; the allocations stay open. | `atomos-compositor::paint`, `scene`, `session` | The scene (`scene`): a client's damage, recorded by `atomos-graphics` with each texture update, mapped to the output; geometry, opacity and order compared with the last frame's; the damage of the last four frames for a buffer's age, which `EGL_EXT_buffer_age` gives on GBM (2 on radeonsi) and the headless framebuffer always has as 1. Its proof is a property test that a frame drawn in part equals the same elements drawn whole without the scene, on swap chains of one to three buffers; the damage bench (one pixel of 1080p repaints one pixel); and the check (`compose`, SIGUSR1), which reads each frame back before it is shown and holds it to it drawn whole over it, both drawn layer by layer so that a rasteriser's rounding is no difference (softpipe rounds a blend where its tile cache evicts a tile, measurement 0155) -- on in the desktop's QEMU suite, and the catcher of a driver that misreports a buffer's age. Zero allocations per frame (FL-11) wait for `Desktop::visible` and the element list (M22.6). |
| D-5 | **Unsealed and large pools are read whole on a new buffer size**; sealed pools could be mapped without risk. A pool mapped once is copied in a quarter of `pread`'s time (F-12). | `atomos-wayland::shm` | Mapping pools sealed with `F_SEAL_SHRINK`, whose seal F-12 already reads, is `atomos-graphics`' (research US-6); dmabuf makes most of this moot on a GPU. That work must never take a pool's inode lock (`F_ADD_SEALS`, `ftruncate`, `fallocate` on a client's file), which a client can hold without end, and must still survive a `SIGBUS` of a sealed pool: a hardware memory error, or a huge page hugetlbfs cannot supply. |
| D-6 | **Atomic KMS on the compositor's one loop, the primary plane alone.** The legacy path of one monitor is gone since roadmap M22.9's first slice: every head is set in one atomic modeset tested first -- where the device refuses the whole, the heads are given up from the last, the primary never, and what is left laid out --, each frame is a nonblocking commit of its primary plane whose event names the commit by its number, and a hot plug reads the device again. The loop waits while the kernel sets a mode, and while a hot plug's reading probes every connector (`GETCONNECTOR` asked with no room for modes), which every head's frames wait for; the commits are made where frames are drawn. A head given up for a configuration the device refused is tried again only at the next hot plug, and no lower mode is tried in its place, as Mutter's fallback configurations do. | `atomos-compositor::kms` | The commit thread at `SCHED_RR` (DQ-4), the cursor plane (D-15), overlay planes and direct scanout with their rejections counted, and `FB_DAMAGE_CLIPS` (roadmap M22.9). |
| D-7 | **The frame clock's measure of a frame on KMS leaves out the GPU**: the ready time is taken when `eglSwapBuffers` and the page flip return, before the GPU has finished, so a frame heavy on the GPU is dispatched too late and can miss its vertical blank. The first frame's mode set reports the time it returned as its presentation. | `atomos-compositor::session`, `kms` | A GPU fence or timestamp query as the ready time (Mutter's `kms_ready_time` from the flip's completion), with the frame-budget measurements on hardware. The vertical blank's length is taken from the mode, as Mutter does (`timing`). Since M22.6's first slice the session counts a frame shown half a refresh or more after the blank the clock aimed it at as late (`statistics`), so that a miss is seen; the fence is still open. |
| D-8 | **Popups were dismissed** at once -- **closed** by block D-3. | `atomos-compositor::desktop` | A popup is placed by its positioner and kept on the output (flipped, slid, cut, in the protocol's order, with a property test), moved when its client asks, stacked directly above its own window (a child above its parent), drawn and picked only inside its configured geometry, and dismissed once its parent is no longer shown, so that no client's menu covers or intercepts another window above its own. A menu's grab is granted for its client's last press while that client still has the focus of the device pressed, and once (spent by the grant, by the focus going to another client, and by the switcher taking the keyboard; a nested menu shares its parent's), as Mutter's `meta_wayland_seat_get_grab_info`: it takes the keyboard, only its client has the pointer, and a press elsewhere or another client's window focused dismisses it. Found by the security review of the block. |
| D-9 | **The KMS screen has no automated test**: no build machine has a display the compositor may become DRM master of, and the development host's display is its owner's. | `atomos-compositor::kms` | Excepted from coverage, owner's approval asked. The KMS calls beneath it are tested on vkms since 2026-12-20 -- a mode set, eight flips each at a vertical blank a frame after the last, their events, and the kernel's refusals (`EBUSY`, `EACCES` beside the master, `ENOENT`, `EINVAL`) -- by atomos-syscall's `kms` tests in a QEMU guest of Debian's 6.12 kernel with vkms built from its source, run by hand (decision 0112's amendment). Since 2026-12-21 the same tests use the atomic calls alone -- the client capabilities, properties, plane resources, a mode blob, `TEST_ONLY`, a modeset and nonblocking flips with their events -- and the compositor ran on two virtio-gpu heads in QEMU with a monitor plugged out and in, by hand. What is pure in the KMS screen -- the plan of heads, the CRTCs matched, the planes chosen, each property of a modeset and a flip, which heads are kept, given up and flipped, a udev message read -- is in `kms/plan.rs` and `kms/udev.rs`, covered by their tests, and the session's handling of two heads by a test screen of two (`tests/heads.rs`). What is left is the compositor itself on vkms, drawn through GBM: roadmap M22.31's harness, which also makes those tests a gate. |
| D-10 | **The clipboard and drag and drop**: `wl_data_device_manager` is served because GTK 4 requires it, but nothing is ever offered. | `atomos-wayland::data_device` | The seat and the keyboard's focus a selection needs are there since D-3; the selection, its offers and drag and drop are the next block's. |
| D-11 | **The texture budget bounds memory, not a frame's work, and only per client.** A client may hold 530 MB of textures (`desktop::TEXTURE_BYTES`); one that damages all of them every frame makes each frame copy and upload that much, holding up every other client's frame, and the number of clients is not bounded. | `atomos-compositor::desktop` | A per-frame upload budget shared round-robin, with what does not fit carried to the next frame, and a cap over all clients; with the scene graph's damage tracking (D-4) and dmabuf, which uploads nothing. Still open after M22.6's first slice: damage now bounds what a frame draws, not what it uploads. |
| D-12 | **No text input or input method**: `zwp_text_input_v3` is not served, so a client composes text from keys alone; dead keys and compose work, as xkbcommon's compose tables are the client's. | `atomos-compositor` | With an input method in the desktop's image (IBus or its successor), which the brief left to "if cheap": it is not, without one. |
| D-13 | **One layout, no switching**: the machine's layout is compiled once, at start (Q-088 writes one), and a changed `/etc/default/keyboard` is read at the next session. Super+Space is not bound. | `atomos-compositor::input` | With the settings' keyboard page, should several layouts ever be offered. |
| D-14 | **The devices' events reach no test**: libinput's events need a machine's keyboards, mice and touchpads, or virtual ones that only root makes (uinput). `input/libinput.rs` is excepted from coverage, owner's approval asked; what its events become is tested by handing the session the same events. | `atomos-compositor::input::libinput` | A test in the qemu tier, where root makes uinput devices in the guest and the compositor runs on a virtio-gpu (with D-9). |
| D-15 | **The pointer is drawn in the frame**, not on a cursor plane, so it moves only as fast as frames are drawn. The cursor plane is found and switched off at every modeset. | `atomos-compositor::desktop::pointer`, `kms` | With the commit thread (D-6): a cursor-only commit there (FL-8, FL-10). |
| D-16 | **Control+Alt+Delete ends nothing.** It ended the session at once until the review of block D-3; GNOME's `logout` asks first, with a 60-second countdown, and one habitual chord would lose every unsaved document. **Decided by the owner (2026-12-20):** it stays unbound until a confirmation dialog exists. | `atomos-compositor::input::bindings` | Bound to GNOME's `logout` once the shell has the dialog that asks, with its countdown; until then the chord reaches the client with the focus as any other key. |
| D-17 | **Suspend and resume have no path of their own**: logind does not pause the session's devices on suspend, and the kernel restores the CRTC on resume. A touchpad on i2c may be removed and found again on resume, which is libinput's hot-plug path. | `atomos-compositor::session`, `input::libinput` | On the laptop trial's checklist (§6); a path of its own only if the trial shows one is needed. |
| D-18 | **A popup's shadow is not drawn**: GTK draws a popover's shadow outside the window geometry it configures, and the compositor clips a popup to that geometry (D-8), as the security review asked; Mutter draws the whole surface, within its window's layer. | `atomos-compositor::desktop` | Drawing a bounded margin around a popup's geometry for its shadow, taking no input there, once the shell's look is checked against GNOME's. |
| D-19 | **The scale is chosen, not applied.** Each monitor's scale is chosen as Mutter's `meta-monitor.c` aims -- the density nearest a target, 135 dpi for a built-in panel and 110 for a desk monitor -- but only among the scales of exact 120ths that divide the mode's width and height, which `wp_fractional_scale` says without rounding (Mutter's near-exact scales, such as 1.50235, it cannot), and none leaving less than 800x480. It is said in the journal; the scene is drawn at 1 on every head. | `atomos-compositor::monitor`, `session` | `wp_fractional_scale` and `wp_viewporter`, a scene scaled per head, and the extended desktop laid out in logical pixels. |
| D-20 | **Frame callbacks are paced by the primary head**, and a window is told the outputs only as `wl_output` globals: a window on another head is drawn at that head's refresh, but its client's callbacks follow the primary's, and no surface is sent `wl_surface.enter` or `leave`. | `atomos-compositor::session`, `desktop` | Each surface's outputs known from the scene, its callbacks from the fastest head it is shown on, as Mutter does. |
| D-21 | **A closed lid is not followed.** With an external monitor connected, logind does not suspend when the lid closes (`HandleLidSwitchDocked=ignore`, its default), and the built-in panel stays a head behind the closed lid -- lit, the primary, its area where a new window opens and the pointer starts. Mutter leaves a closed laptop's panel out of the configuration (`meta_monitor_manager_is_lid_closed`, the lid read from UPower's `LidIsClosed`) and makes an external monitor the primary. Not built in roadmap M22.9's first slice. | `atomos-compositor::kms`, `session` | The lid read from logind's `LidClosed` on the bus the session already follows, the panel left out of the plan while the lid is closed and another monitor is connected, the first external monitor the primary, and the panel taken in again when the lid opens (roadmap M22.9). |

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
  - Monitors and heads: the EDID of a laptop panel and arbitrary base
    blocks; the mode and scale chosen for panels and desk monitors of
    known sizes, and a size that is none; the plan of heads, the CRTCs
    matched without taking a panel's, the planes chosen, and every
    property of a modeset and a flip, also over arbitrary inventories,
    and the heads kept, given up and flipped; a udev message read, a hot
    plug known for its card alone and from root alone, and a battery's
    events dropped by the socket filter before they wake the compositor;
    two heads at 60 and 75 Hz each drawn on its own clock, a monitor
    plugged out and in again with the outputs told and a window brought
    home, the global of a monitor gone bound late and removed ten seconds
    on, a monitor plugged while the session was away shown when it comes
    back, and a flip of a head that is gone answering no frame
    (`tests/heads.rs`).
- The scene: regions that never overlap and cover exactly what was
  added (property tests), a pixel changed, a window moved, gone, raised
  or faded, a fill recoloured, a scaled texture's change widened by a
  pixel, what opaque elements hide, buffer ages from 0 to past the
  history, and a property test that a frame drawn in part shows what a
  frame drawn whole shows over random moves, raises, updates and windows
  hidden, on swap chains of one to three buffers. In the session: one
  pixel of 1080p repainted alone, a commit that changes nothing on the
  output answered and not drawn, and a frame flipped after its blank
  counted late; a frame of 50,000 surfaces compared in n log n steps.
  The check: a headless session checked frame by frame differs in no
  frame, and a buffer older than it says is caught, said and drawn whole
  again; SIGUSR1 switches it on and off, and switched on it draws the
  next frame whole. A frame drawn layer by layer in pieces is the frame drawn whole
  to the bit on softpipe, whose tile cache otherwise rounds a blend a
  step apart (measurement 0155). In the desktop's QEMU suite, a
  session's frames checked while its apps draw and a sentence is typed.
  A GBM back buffer's age, read by hand on a render node, and every
  decision around EGL's question (`atomos-graphics::age`).
- The frame time on the headless renderer against rules §20 is
  measurement 0106; with damage tracking, on the headless renderer and
  in the QEMU desktop,
  [measurement 0155](../../measurements/0155-the-compositor-s-frames-drawn-by-their-damage.md).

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
- The panel on i915 (roadmap M22.9): the line said for the eDP head -- its
  EDID's maker and name, the native mode and the scale chosen; the atomic
  modeset accepted by `TEST_ONLY` and shown; the plane types, `VRR_ENABLED`
  and `link-status` among the properties read; flips a refresh apart; the
  panel's self refresh (PSR) neither tearing nor stalling a frame.
- An external monitor on DP or HDMI plugged in and out while a window is
  on it: one reading of the device per plug, a head added to the right
  and taken away, the window brought back to the panel.
- The lid closed with an external monitor on DP or HDMI (D-21): until it
  is built, the panel stays a head and the primary behind the closed lid,
  and logind does not suspend; once built, the panel is off, the external
  monitor the primary with every window on it, and the panel back when
  the lid opens.
