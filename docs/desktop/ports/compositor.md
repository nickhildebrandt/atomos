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
| `atomos-graphics` | Apache-2.0 | The one place atomos talks to Mesa: EGL, GLES and GBM behind a safe interface. The graphics exception of CONTRIBUTING §3, decision 0151. |
| `atomos-compositor` | GPL-3.0-or-later | The program, and the port of Mutter and gnome-shell. `#![forbid(unsafe_code)]`. |

**calloop, forked by one line of its manifest** (decision 0150, point 5).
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
| Native backend: KMS, GBM, EGL, secondary GPU, virtual monitors | 30,000 | `atomos-compositor::kms`, `atomos-compositor::headless`, `atomos-graphics` | One monitor, legacy mode set and page flip, and a headless screen. Not yet: atomic commits, planes, hot plug, logind, a secondary GPU. |
| Core window management (`window.c`, constraints, placement, stacking, key bindings) | 30,000 | `atomos-compositor::desktop`, later a `window` module | A new window is told the output as its bounds and that it is active, is centred on the output, and is stacked on top. |
| Wayland protocols and surfaces | 37,000 | `atomos-wayland` (state machines), `atomos-compositor::desktop` (policy) | `wl_compositor`, `wl_subcompositor`, `wl_shm`, `wl_output`, `xdg_wm_base` (version 6), and `wl_data_device_manager` (version 3, D-10). |
| Input: libinput, xkb, seats, keyboard accessibility, barriers | 17,000 | `atomos-wayland` (`wl_seat`) and `atomos-compositor` (libinput, xkbcommon) | Not started (D-3). |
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
names its origin in its header.

| Smithay | The fork | Why |
|---|---|---|
| `utils/geometry.rs`, `utils/serial.rs` | `geometry`, `serial` | **Rewritten smaller.** Whole pixels and three coordinate spaces, instead of seven number kinds; saturating arithmetic. |
| `wayland/compositor/` | `compositor` | **Rewritten.** A typed role; a bounded, iterative surface tree; buffer offsets of merged synchronised commits summed; no transaction blockers yet (they come with explicit sync). |
| `wayland/shm/` | `shm` | **Rewritten.** A pool is memory alone: a memfd, or a regular file of tmpfs or hugetlbfs (F-12). Pools are read with `pread`, never mapped: no `SIGBUS` handler, no `unsafe` (F-4). Mapping sealed pools is `atomos-graphics`' later work (D-5). |
| `wayland/output/` | `output` | **Kept, smaller.** `wl_output` only; `xdg-output` comes with the shell's needs. |
| `wayland/shell/xdg/` | `xdg` | **Rewritten.** Toplevels and popups with their protocol errors; zero-size anchor rectangles accepted (F-7). Popup constraint solving and `xdg-decoration` and `xdg-dialog` come later. |
| `wayland/socket.rs` | `socket` | **Rewritten.** A refused `accept(2)` pauses and backs off (F-3). |
| `backend/egl`, `backend/renderer/gles` | `atomos-graphics` | **Replaced**: the graphics exception crate is written fresh from the Khronos specifications (decision 0151), its `unsafe` in one `raw` module, safe types around it. |
| `backend/drm`, `backend/allocator/gbm` | `atomos-compositor::kms`, `atomos-graphics` | **Replaced** for one monitor: a scanout buffer's framebuffer is made of GBM's own handle on the same open of the device, as Mutter does, through drm-rs's safe calls. `DrmCompositor`'s planes and atomic logic come later (D-6). |
| `backend/libinput`, `backend/session`, `backend/udev`, `input/`, `wayland/seat/` | — | **Later** (D-3). libinput and libseat are not installed on the build hosts yet. |
| `desktop/` | — | **Not taken.** Mutter's window management is ported instead (§2). |
| `backend/x11`, `backend/winit`, `xwayland/`, `wayland/xwayland_*` | — | **Cut.** No X11 session (owner); Xwayland waits for DQ-10; a nested session runs on the headless screen instead of winit. |
| `backend/vulkan`, `renderer/pixman`, `renderer/glow`, `renderer/test` | — | **Cut.** The renderer is GLES on EGL. |
| `wayland/selection/data_device/` | `data_device` | **Rewritten, the requests alone.** `wl_data_device_manager`, sources and devices with their bounded MIME types; nothing is offered until a seat gives focus (D-10). GTK 4 does not show a window without the global. |
| Every other protocol of `wayland/` | — | **Later**, one by one, each when the desktop needs it: dmabuf, presentation-time, viewporter, fractional scale, text input, primary selection, layer shell and others. |

## 4. Defects found, and what the fork does

Every **F** has a test that pins it, in the crate named.

| | Defect | Where | What the fork does |
|---|---|---|---|
| F-1 | **An uninitialised read**: `get_dmabuf_formats` allocates with `with_capacity`, lets `eglQueryDmaBufModifiersEXT` fill, then calls `set_len`. llvmpipe never writes `external_only`, so Rust reads uninitialised memory (valgrind, research US-8). | Smithay `backend/egl/display.rs` | `atomos-graphics` initialises every buffer a foreign call fills (decision 0151, GR-n). |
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
| F-12 | **A pool's file was never asked what it is**: any descriptor of a fitting length was taken, and its rows were read on the compositor's one loop. A file on a FUSE mount its client made unprivileged, on NFS, a FIFO or a device can make that read wait, and every client freezes with it. Smithay took any descriptor too, and maps it: its `SIGBUS` handler catches a shrink, not a wait. Found in this fork by QA's review. Shown with a fuse-overlayfs daemon stopped by `SIGSTOP`: a `pread` of its file waited until the daemon went on (over 2 s), while `fcntl(F_GET_SEALS)` on the same descriptor refused it in 15 microseconds. | `atomos-wayland::shm` | Only memory is taken. `F_GET_SEALS` is asked first: the kernel answers it from the file itself, for shmem and hugetlbfs files alone, and refuses pipes, sockets, FIFOs and devices, even on tmpfs, without asking any file system. Only then `fstatfs` (tmpfs or hugetlbfs) and `fstat` (a regular file). Anything else is `wl_shm.invalid_fd`, ending that client alone. A shrink under a read stays safe: a pool sealed with `F_SEAL_SHRINK` cannot shrink, and an unsealed one reads short and ends its client (F-4). A pool that passes but cannot be read (opened for writing alone, or memory with a hardware error) ends its client with `wl_shm.invalid_fd` at its first read, rather than being read again at every commit. What a client can still make a read cost is bounded and not a wait on any process: pages it pushed out to swap are read back from the swap device, as a mapped pool's would be. The independent security review that checked this fix found nothing a client can make wait, and confirmed by a FUSE daemon of its own, which logged every request, that `F_GET_SEALS` sends it none, while `fstatfs` and `pread` waited on it; a `pread` of a FUSE file that is never answered cannot even be killed. `pread` is kept over mapping, measured on a 1920x1080 memfd: 0.77 ms a frame (p99 0.95 ms), against 0.20 ms for a pool mapped once and 0.53 ms mapped, copied and unmapped each frame; 5 % of a 60 Hz frame at full damage, against a process-wide handler and `unsafe` (D-5). No other request hands the fork a descriptor it reads: `wl_data_offer.receive` comes only with an offer, and none is made (D-10); no seat sends a keymap (D-3); no `linux-dmabuf` is served. |
| D-1 | **wayland-backend's pure-Rust server keeps every file descriptor a client sends**, in an unbounded `in_fds` queue, until a message consumes it: a client can exhaust the compositor's descriptors with stray `SCM_RIGHTS`. It also sends no `wl_display.error` for a malformed message, and accepts unaligned sizes. | `wayland-backend` 0.3.17 `rs/socket.rs`, `rs/server_impl` | Not fixable from the fork's layer: the wire is wayland-backend's. **Decision asked:** fork wayland-backend's server side as atomos code, with a bounded descriptor queue, a fuzzed wire parser and `wl_display.error` (CONTRIBUTING §3's fork rule); or carry the risk until upstream fixes it (A-3 rules out contributing). F-3's backoff limits how far an `EMFILE` reaches meanwhile. |
| D-2 | **Object and buffer counts per client** are not bounded: a client can make objects until memory runs out. | `wayland-backend` object map | With D-1: the bound belongs where objects are made. |
| D-3 | **No input yet**: no `wl_seat`, keyboard, pointer, libinput or libseat. GTK 4.18 shows a window without a seat, given a data device manager (the GTK test). | Smithay `input/`, `wayland/seat/` | The next block. libinput and libseat are to be added to the build hosts. |
| D-4 | **Every frame repaints the whole output**, and the painter allocates per frame. | `atomos-compositor::paint`, `session` | Damage tracking (FL-6) and zero allocations per frame (FL-11) come with the scene graph. |
| D-5 | **Unsealed and large pools are read whole on a new buffer size**; sealed pools could be mapped without risk. A pool mapped once is copied in a quarter of `pread`'s time (F-12). | `atomos-wayland::shm` | Mapping pools sealed with `F_SEAL_SHRINK`, whose seal F-12 already reads, is `atomos-graphics`' (research US-6); dmabuf makes most of this moot on a GPU. That work must never take a pool's inode lock (`F_ADD_SEALS`, `ftruncate`, `fallocate` on a client's file), which a client can hold without end, and must still survive a `SIGBUS` of a sealed pool: a hardware memory error, or a huge page hugetlbfs cannot supply. |
| D-6 | **One monitor, legacy KMS, the device opened directly.** A framebuffer is made of the handle GBM holds on the same open, as Mutter's is. | `atomos-compositor::kms` | Atomic commits, planes, hot plug and logind come with monitor configuration. |
| D-7 | **The frame clock's measure of a frame on KMS leaves out the GPU**: the ready time is taken when `eglSwapBuffers` and the page flip return, before the GPU has finished, so a frame heavy on the GPU is dispatched too late and can miss its vertical blank. The first frame's mode set reports the time it returned as its presentation. | `atomos-compositor::session`, `kms` | A GPU fence or timestamp query as the ready time (Mutter's `kms_ready_time` from the flip's completion), with the frame-budget measurements on hardware. The vertical blank's length is taken from the mode, as Mutter does (`timing`). |
| D-8 | **Popups are dismissed** at once, as the protocol allows a compositor that refuses one. | `atomos-compositor::desktop` | Their placement (`xdg_positioner` unconstraining) and grabs come with input. |
| D-9 | **The KMS screen has no automated test**: no build machine has a display the compositor may become DRM master of, and the development host's display is its owner's. | `atomos-compositor::kms` | Excepted from coverage, owner's approval asked. The way to a gate is a virtual GPU in a QEMU guest (virtio-gpu, or vkms in a test kernel, desktop-quality FL-20), driven through the qemu tier. |
| D-10 | **The clipboard and drag and drop**: `wl_data_device_manager` is served because GTK 4 requires it, but nothing is ever offered; a selection needs a seat and keyboard focus. | `atomos-wayland::data_device` | With input (D-3). |
| D-11 | **The texture budget bounds memory, not a frame's work, and only per client.** A client may hold 530 MB of textures (`desktop::TEXTURE_BYTES`); one that damages all of them every frame makes each frame copy and upload that much, holding up every other client's frame, and the number of clients is not bounded. | `atomos-compositor::desktop` | A per-frame upload budget shared round-robin, with what does not fit carried to the next frame, and a cap over all clients; with the scene graph's damage tracking (D-4) and dmabuf, which uploads nothing. |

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
  on the build machines), and under valgrind (decision 0151).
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
    socket brings, served or said.
  - The program: its arguments, the `EMFILE` backoff in the child with a
    lowered descriptor limit, and a clean stop on `SIGTERM` that removes
    the socket, however soon after the line naming the socket it comes
    (the signals are blocked before Mesa starts a thread).
  - A GTK 4 window, shown by a client process, read back.
  - The mode arithmetic of KMS (`timing`): refresh rate and the vertical
    blank's length, as Mutter reckons them.
- The frame time on the headless renderer against rules §20 is
  measurement 0150.
