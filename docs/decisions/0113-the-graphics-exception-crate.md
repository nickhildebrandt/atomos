# 0113 -- The graphics exception crate: Mesa called from one module, behind a safe interface

**Date:** 2026-12-18 · **Status:** amended; accepted (the owner's graphics
exception of 2026-12-18 for the desktop's compositor, DESK-2) ·
**Paragraphs:** §3, §5, §7, §15 · **Amended by:** [decision
0157](0157-kernel-mode-setting-through-atomos-syscall.md), the scanout
buffer's dmabuf and modifier gone, and `libdrm-dev`; on 2026-12-22, clients'
DMA-BUFs imported ([below](#amended-2026-12-22-clients-dma-bufs-imported)),
and libgbm declared by hand as EGL is, the `gbm` crate gone
([below](#amended-2026-12-22-libgbm-declared-by-hand-the-gbm-crate-gone));
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: the exception serves every program that draws;
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md), 2026-12-27: every modern card Intel's and AMD's, no NVIDIA's

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner, 2026-12-26 16:51, D-20261226-1651, answering the design's
> question F1 (a)): `atomos-graphics` serves every program that draws, not
> only the compositor -- one crate, one place for the calls into Mesa. The
> applications' renderer (`atomos-renderer`) reaches Mesa through it alone,
> with about 17 entry points more in `src/raw.rs`: GBM's buffers with
> modifiers and their export as DMA-BUFs, rendering into them, GLES 3's
> instancing and texture storage, the render fence, a robust context's
> reset status, waits on DRM syncobj descriptors, and timer queries -- each
> one function making one foreign call, each with its precondition pinned
> by a test (C-UNSAFE-2), as the rest of `raw.rs`. The owner asks for
> excellent graphics performance and complete support on every modern card
> the kernel supports, Intel, AMD and NVIDIA, each with its open-source
> driver. Applications draw on the graphics card alone; there is no
> processor renderer (D-20261226-1714, D-20261226-1715-2). The compositor
> still interprets nothing rich from an application.

## Context

The desktop's compositor draws its clients' windows and hands frames to the
display. On Linux that means Mesa: EGL to get a GPU context, GLES to draw,
and GBM to allocate buffers the display can scan out. Each of these is a C
interface, so calling it needs `unsafe`.

CONTRIBUTING §3 used to allow `unsafe` in exactly one place, the syscall
module of `atomos-init`. The compositor's own crates forbid it. Smithay,
the compositor library DESK-2 imports into `atomos-wayland`, has a renderer
of its own, but its unsafe code is spread across many modules. Our research
also found that its dmabuf query reserves its arrays and then sets their
length, so Mesa's software driver leaves one of them unwritten and Smithay
reads memory nobody wrote.

## Decision

**`atomos-graphics` is the second crate §3 lets say `unsafe`, and inside it
only `src/raw.rs`.** It is Apache-2.0 and written fresh from the Khronos
specifications. No code is taken from Smithay.

1. **What it links.** It links `libEGL` and `libGLESv2` by name
   (`#[link]`, recorded as `DT_NEEDED`), never through `dlopen`. It reaches
   `libgbm` through the `gbm` crate (0.18, without `drm-support`, which
   would bring drm 0.14 and rustix 0.38; the compositor makes a scanout
   buffer a KMS framebuffer of the handle GBM holds for it, through
   atomos-syscall's KMS calls since decision 0157). Extension entry points
   come only from `eglGetProcAddress`, cast to the signature `eglext.h`
   gives them. There is no build script, no `cc` and no `bindgen`: the
   dozens of declarations are written by hand from `egl.h`, `eglext.h` and
   `gl2.h`.
2. **One file holds the unsafe code.** The crate root says
   `#![deny(unsafe_code)]`. `raw.rs` lifts that once with
   `#![allow(unsafe_code)]`, and the `unsafe` stage of `ci/run-all.sh`
   counts that one attribute on that one path. A function in `raw.rs`
   makes one foreign call, and turns its result into a value or the
   crate's error for that call. Two make two, because a precondition is
   the pair's: `display` (`eglGetPlatformDisplay`, then `eglInitialize`;
   GR-1) and `swap_and_lock` (`eglSwapBuffers`, then GBM's lock of the
   front buffer; GR-10). The two uploads set the unpack state they are
   read by first (GR-4). Every function is safe to call, nothing in the
   crate is `pub unsafe fn`, and every decision lives in the safe modules
   around `raw.rs`.
3. **Named preconditions.** The module documentation of `raw.rs` defines
   its preconditions, GR-1 to GR-14 at first, GR-15 to GR-17 with the
   three amendments of 2026-12-22 below. Every `// SAFETY:` comment names the
   ones it relies on, and each one has a test that names it.
   - Displays: a handle that only `display` makes, no termination of a
     surfaceless display, and a GBM display terminated only once nothing
     made on it is left -- every context released before it is destroyed,
     since EGL destroys a current one only once it is released, and a GBM
     device gone under a context still current crashed the thread's next
     `eglMakeCurrent`.
   - `EGL_NONE` ends every attribute list.
   - A context is current before every GL call -- a frame makes its own
     current again before each of its calls, so a drop or another renderer
     in between gets none of them -- an object another renderer made is
     refused, and the types are `!Send`.
   - Pixel slices cover every byte GL reads, by the unpack state the same
     function sets just before the upload.
   - Buffers that foreign calls fill are zero-filled, never given a length
     with `set_len`, and their counts are clamped.
   - Strings are checked for null and copied.
   - Extension entry points are used only where the display names the
     extension.
   - A GL object is deleted once, in its own context.
   - Vertices are read from a buffer object.
   - A GBM front buffer is locked only after a swap, and every locked
     buffer keeps its EGL surface alive until it is given back.
   - Declarations match the Khronos headers.
   - The tests' counting allocator passes every call on to the system
     allocator unchanged.
   - A scanout buffer's GEM handle is read from the union GBM returns it
     in; it stays GBM's, valid while the buffer lives and never closed.
   - A context of the surfaceless display is never destroyed while the
     process runs: released and kept for the next renderer. radeonsi
     destroys a context by finishing the screen's shared shader-compiler
     queue, and Mesa 25.0.7's `util_queue_finish` reads the queue's thread
     count again, unlocked, after queuing its barrier jobs; a thread another
     context's compile added in between made it wait for a fence past its
     array, forever, holding the display's lock -- every parallel test's
     next EGL call waited behind it (seen in gdb with Debian's debug
     symbols: `num_threads` 11, the barrier and the array made for 10, the
     wait at index 10). The stress test `tests/threads.rs` hung in three
     runs of four before, in none of fifteen after. A kept context that
     cannot be made current again is left, neither kept nor destroyed, and
     a renderer that fails deletes what it made in its context first.
4. **Valgrind.** Every test binary runs under memcheck on llvmpipe
   (`LIBGL_ALWAYS_SOFTWARE=1 valgrind --error-exitcode=1 --leak-check=no
   <binary> --test-threads=1`), and so does the GBM measurement on
   radeonsi. All of them report 0 errors.
   - The control experiment: Smithay's form of the dmabuf modifier query
     (`with_capacity` and then `set_len` on `external_only`) gives exit 1,
     with 22 "conditional jump depends on uninitialised value" errors from 2
     contexts.
   - The zero-filled form used here gives 0 errors.
5. **Mesa pairings that fail are refused.** Both were measured with Mesa
   25.0.7 on a Radeon 780M:
   - `LIBGL_ALWAYS_SOFTWARE` without `GBM_ALWAYS_SOFTWARE` puts EGL on the
     software rasteriser and GBM on the hardware driver, and Mesa then
     calls a null pointer at the first swap. `Display::gbm` refuses it.
   - The software rasteriser on a render node fails every swap with
     `EGL_BAD_ALLOC`, because `kms_swrast` needs dumb buffers and only a
     primary node has them. `GbmTarget::new` refuses it.
   - On a primary node with both variables set, llvmpipe presents frames.
6. **The pure check is fuzzed.** `check_upload`, which decides whether a
   client's buffer geometry holds every byte GL reads, is pure. It is the
   fuzz target `check_texture_upload`, and two property tests check it.

## Consequences

- **The §3 amendment.** CONTRIBUTING §3 names two granted exceptions, and
  `ci/run-all.sh` allowlists `crates/atomos-graphics/src/raw.rs` and makes
  `crates/atomos-graphics/src/lib.rs` a deny root. Both changes land in the
  same block as this crate.
- **The coverage caveat (DQ-8).** Line coverage is 100 % except where a
  DRM node is needed, which no build machine has:
  - `src/gbm.rs`: GBM displays and surfaces. Its pure helpers are covered.
  - The GBM-only functions of `raw.rs`: `terminate`,
    `create_window_surface`, `destroy_surface` and `swap_and_lock`.

  Both are rows of `ci/coverage-machines.tsv` since roadmap M0.101: the
  release tier measures them in the desktop machine of M12.1 (bochs-drm,
  Mesa's software rasteriser), which reaches all but the teardown and the
  refusals. Those are held by ignored tests, run by hand on a render node
  and under memcheck.
- **Build hosts** need `libegl-dev`, `libgles-dev`, `libgbm-dev`,
  `libegl-mesa0`, `libgl1-mesa-dri` and `valgrind` (`ci/host-setup.sh`);
  `libdrm-dev` no more, which nothing links; atomos-syscall makes the KMS
  requests itself (decision 0157).
- **GBM stays inside this crate.** The compositor holds a scanned-out
  buffer as `atomos_graphics::ScanoutBuffer` -- its GEM handle, size,
  stride and format, `!Send`, and sharing the surface it came from, so a
  buffer dropped after its target is given back to a surface that still
  exists -- and needs no `gbm` dependency of its own. Its dmabuf and
  modifier went with decision 0157, whose framebuffer is made of the
  handle.

## Amended 2026-12-22: clients' DMA-BUFs imported

Block dmabuf, roadmap M22.5 (the coordinator's decision of 2026-12-22,
review item 7 (a)). The compositor serves `zwp_linux_dmabuf_v1`, and this
crate imports the buffers -- the DMA-BUFs a client's GPU drew into -- as
textures it samples where they lie (`EGL_EXT_image_dma_buf_import` and
`EGL_EXT_image_dma_buf_import_modifiers`, `GL_OES_EGL_image`, and
`GL_OES_EGL_image_external` for a format only `samplerExternalOES`
samples). Within this exception, not a new one:

- **Item 2, a third pair of foreign calls.** `with_dmabuf_image` makes two
  foreign calls around its caller's one use of the image: `eglCreateImage`
  of the DMA-BUFs, then, once the callback bound a texture to it,
  `eglDestroyImage`. The pair's precondition is the image's lifetime --
  no image outlives that call, so none is ever left behind or used after
  it went -- as `display`'s and `swap_and_lock`'s are theirs. It is the
  third function of `raw.rs` that makes two calls; item 2 now reads
  "three".
- **Item 3, a fifteenth precondition.** GR-15: an image of DMA-BUFs is made
  only of the attribute list the `dmabuf` module builds -- every plane's
  descriptor, offset and pitch, the modifier where one is named, `EGL_NONE`
  after the last pair -- and is destroyed right after its one texture is
  bound. Item 3's "fourteen" reads "fifteen"; its test is named for it.
- **The crate depends on `atomos-syscall`**, and is a leaf no more:
  Mesa's software rasteriser imports *any* descriptor as a DMA-BUF and
  reads it as far as the planes say (porting record F-17, measured with an
  eventfd), so the importer asks each descriptor what it is first -- an
  anonymous inode (`statx` with `AT_STATX_DONT_SYNC`, which never waits on
  a FUSE or NFS server), then its length (`lseek` to its end) -- and holds
  a buffer read in rows (linear, or of the implicit modifier) to the plane
  layout `drm_fourcc.h` defines for its format (`check_dmabuf_layout`,
  fuzzed as item 6's check is). CONTRIBUTING §5 and `ci/legacy.sh`'s table
  of the crates' edges name the edge.
- **The extensions degrade, they do not fail.** A context without
  `GL_OES_EGL_image` or `GL_OES_EGL_image_external` makes a renderer all
  the same; only its importer is refused, and clients draw into shared
  memory, as they do where EGL lacks the import extensions.
- **Item 4 holds.** Every test binary of the crate, the import tests among
  them, runs under memcheck on llvmpipe with 0 errors.
- **The alternative** was the same check through std's `File::metadata`
  and `Seek`, without `AT_STATX_DONT_SYNC`: a `stat` of a descriptor on a
  network file system waits on its server, a client's descriptor holding
  up the compositor's one thread.

## Amended 2026-12-22: libgbm declared by hand, the `gbm` crate gone

**Why.** The release package could not be made from d42e0f402 on: its
copyright file names every crate a shipped program links with that
crate's own licence text, and `drm-fourcc` 2.2.0, which `gbm` 0.18
depends on, ships none -- nor does `gbm-sys` 0.4.0 under it. Both are the
newest releases. Neither can be adopted under `gbm` (decision 0149 allows
no `[patch]` table), and a table of licence texts written for crates
that ship none is no answer either: it says what the crate did not.
Adopting all three as atomos's own code (decision 0149) would mean three
crates kept for twelve C functions, their foreign calls an `unsafe` of
a new crate outside this decision's grant, and `gbm`'s safe
`Device::new` mended anyway (GR-16 below); declaring the twelve here
stays inside the one module this decision already grants, under its
rules (the coordinator, 2026-12-22).

**What.** `src/raw.rs` declares the twelve functions of Mesa's `gbm.h` the
crate calls, as it declares EGL's and GLES's (point 1: no build script,
no `bindgen`), and links `libgbm` by name. The `gbm`, `gbm-sys` and
`drm-fourcc` crates leave both lock files; `libgbm.so.1` stays in every
compositor's `DT_NEEDED`. What the crate held through `gbm` it holds
through three types of `raw.rs`, each keeping alive what it is made on,
as `gbm`'s reference counts did: a `GbmSurface` its `GbmDevice`, a
`GbmBuffer` its surface, which it is given back to exactly once, when it
is dropped; and a device is destroyed before its DRM node is closed. A
buffer's format is the surface's, XRGB8888, as the crate's own `Format`,
where `gbm` re-exported `drm-fourcc`'s enum; `Display::gbm_device`, which
lent `gbm`'s device out and only a test called, is gone.

**Held to the header.** The owner's rule of 2026-12-22 for C libraries
is one pattern: declarations generated, and one checked wrapper. Until
the block that generates EGL's and GLES's declarations generates these
too, `tests/libgbm_header.rs` holds the hand declarations to `gbm.h`:
bindgen, the pinned `bindgen-cli` 0.73.2 of roadmap M4.94 and
`ci/tools.tsv`, generates exactly the twelve functions, the
`gbm_bo_handle` union and the two flags from the header Debian's
`libgbm-dev` installs, and the test compares each declaration with
bindgen's, type by type and in order (the header's opaque structures
are `c_void` behind their pointers); a second test proves that a
parameter's width, a return type, a union member, a flag's value or a
function the header does not hold is found.

**GR-16, found on the way.** Mesa 25.0.7's `gbm_create_device` refuses
only a descriptor that is no character device and makes a device of any
other: of `/dev/null` it made a device, a surface on
it and an EGL 1.5 display, and the surface's first use
(`gbm_surface_has_free_buffers`) crashed the process with `SIGSEGV`
(atomos-build13, 2026-12-22). `gbm` 0.18 passed the descriptor on
unchecked, so its safe `Device::new` was unsound for such a file.
`Display::gbm` now refuses a file that is no character device of DRM's
major number (226) with `Error::NoDrmNode`, before GBM is handed it, and
`raw.rs` names the precondition GR-16 and makes it a type, as GR-1 makes
its display handle one: `create_device` takes a `DrmNode`, which only
`DrmNode::new` makes, after it checked the file.

**Coverage.** What `gbm` did for the crate is now the crate's own code,
and so counted. Measured in the desktop machine on atomos-build12
(2026-12-22, the release tier's coverage, the run joined line by line as
the stage joins it): `gbm.rs` is short by 22 lines, its figure as
before; `raw.rs` by 24, 13 more than its figure of 11 -- the device's
and the surface's destruction (6 lines), which the desktop machine does
not reach before it is powered off, and a buffer's export as a DMA-BUF
(7), which scanout on its primary node never asks for. No test on the
host reaches them: no build machine has a DRM node without root's
module, and GBM on any other file breaks GR-16 itself. Two roadmap rows
end the 13 lines: M0.200, the desktop machine logging its person out
cleanly before it is powered off (the teardown), and M0.201, a measured
machine with a render node (the export). Until both are built, the file
is short by 24. No exception is asked for that figure (the coordinator,
2026-12-22 22:45): a figure only rises with the owner's grant (roadmap
M0.124), so the line of `raw.rs` in `ci/coverage-machines.tsv` stays 11,
and the release waits for the two tests; its coverage fails `raw.rs` by
13 lines until both are built.

## Alternatives

- **`khronos-egl` and `glow`.** These are established bindings, but they
  are broad: every entry point is a method on a loaded table. That spreads
  the trust over far more surface than the compositor calls. They also
  load the libraries with `libloading` (`dlopen`), so the linker and
  `ldd` no longer show what a binary needs.
- **`libloading` on its own.** It brings the same `dlopen` and leaves the
  same declarations to write, plus a second way for a symbol to be missing,
  this time at run time.
- **Smithay's renderer.** It has unsafe code across many modules, and it
  has the uninitialised read measured above.
- **`unsafe` in the compositor itself.** That would lift the lint in a
  crate that also parses what clients send. One small crate that holds the
  foreign calls and nothing else is the boundary §3 asks for.

## Amendment of 2026-12-22: GR-17, and every precondition held by a test

Decision 0286 holds point 3 in stage 1 (rule `C-UNSAFE-2`): every
`SAFETY:` comment names a GR id the module defines, and every precondition
is held by a `#[test]` whose documentation says `Verifies:` its id. Four
comments named none -- `eglGetError`, `eglBindAPI`, `eglGetCurrentContext`
and `eglGetCurrentDisplay`, calls that take nothing or numbers alone -- and
rest on a precondition of their own, **GR-17**: such a call hands the
library no memory and reads or sets only the calling thread's own state of
EGL, and a handle it returns is only compared with one this module made.
The test `egl_s_error_and_current_context_are_each_thread_s_own_gr_16`
holds it. The list is GR-1 to GR-17.

## Amendment of 2026-12-23: GR-18, a buffer object made alone

The pointer's buffers on a cursor plane (decision 0289) are GBM buffer
objects made alone, not locked from a surface: `gbm_bo_create`, linear and
for scanout, written by the processor through `gbm_bo_map` and
`gbm_bo_unmap`, destroyed by `gbm_bo_destroy`. They were made through the
`gbm` crate until the graphics crate's own calls replaced it; the block
inputlatency2 moved them onto `raw.rs`, beside its present GBM calls, under
a precondition of their own, **GR-18**:

- the object is made in ARGB8888 alone, the one format of four bytes a
  pixel the mapping's arithmetic below is of: the module's maker takes no
  format, so no caller can make an object whose mapping is shorter than
  the slice it would be handed;
- the object is held by a type of the module that keeps the GBM device it
  is made on alive and destroys the object once, when dropped;
- it is mapped only by one function, `write_mapped`, which maps it whole,
  for reading and writing -- so the mapping holds the object's content
  and no byte of it is uninitialised --, hands the caller a slice of
  exactly the bytes its rows cover at the stride GBM gave, refuses a
  stride shorter than a row, and unmaps it once after the caller's one
  closure, also where it unwinds; it is the module's fourth function of two
  calls, as GR-18 is the pair's;
- the object is borrowed mutably for the whole mapping, so it is never
  mapped twice at once nor destroyed while mapped, and no slice outlives
  the call;
- every accessor of a buffer object -- width, height, stride, GEM handle,
  DMA-BUF -- takes a borrowed object only this module makes, of a locked
  buffer or of an object made alone, so both kinds are asked through one
  function each.

The format and the arithmetic of the slice's length are held by
`an_object_is_made_in_the_one_format_its_mapping_counts_gr_18` and
`a_mapping_is_handed_on_as_exactly_its_rows_at_their_stride_gr_18`, which
every build machine runs; the object's life on a device, step by step, by
`a_cursor_buffer_s_life_from_its_making_to_its_destruction_gr_18`, which
needs a render node, and in the desktop machine on a virtio GPU, whose
cursor plane shows the buffers (`ci/coverage-machines.tsv`). The list is
GR-1 to GR-18.

## Amendment of 2026-12-24: GR-19 and GR-20, a read back that does not wait

Roadmap M22.81 (block screencast; decision 0219's amendment of the same
day) reads every capture back without the compositor's thread waiting for
the GPU: the pixels copied into a pixel pack buffer, a fence behind the
copy, the fence waited for by a thread of the safe `readback` module's
own. Six foreign functions are declared anew, each called by a function
of its own as point 2 says: `eglCreateSync`, `eglClientWaitSync` and
`eglDestroySync` (core in EGL 1.5, which point 1 already requires), and
`glFlush`, `glMapBufferRange` and `glUnmapBuffer` (`glMapBufferRange` and
`glUnmapBuffer` are OpenGL ES 3.0's, which libGLESv2 exports beside 2.0's
and the crate calls only in a context of 3.0 or newer, read from
`GL_VERSION`); `glBindBuffer` and `glBufferData`, declared before, are
called with the pack buffer's target, and `glReadPixels` while a pack
buffer is bound. `read_pack_buffer`
makes two calls, the map and the unmap, because its precondition is the
pair's, as `display`'s, `swap_and_lock`'s and `with_dmabuf_image`'s are.
Two preconditions are added, each held by a test that names it:

- **GR-19** A fence is its display's, not a context's: made on the
  thread whose context issued what it fences, behind those commands, then
  flushed with them, and waited for on any thread (EGL 1.5, section
  3.8.1). Its handle is `Send` for that reason alone -- one thread waits
  for it -- destroyed once by its own drop -- on the waiting thread, once
  its one wait ended -- and the
  display is initialised for as long as it lives: the read backs join
  their thread before the context that keeps the display can go.
- **GR-20** A pixel pack buffer is GL's memory: while one is bound,
  `glReadPixels`' pointer is an offset into it, and it is mapped only by
  `read_pack_buffer`, for exactly the length its storage was given,
  copied whole and unmapped before the function returns, once its fence
  signalled. The list is GR-1 to GR-20.

## Amended 2026-12-27: Intel's and AMD's cards, no NVIDIA's

[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (the owner, D-20261227-1051): the complete support on every
modern card that D-20261226-1651 asked for is Intel's and AMD's in atomos
1.0; no NVIDIA card is driven. The crate stays vendor-neutral: it asks EGL,
GBM and the kernel what the driver can do and names no vendor, so that a
vendor can come back without a change here.

## Amendment of 2026-12-26: GR-21, the device a surfaceless display draws on

Block headlessnode (roadmap M22.467). The headless compositor's
surfaceless display named no DRM device, so `zwp_linux_dmabuf_v1` stood
at version 3 without feedback and Mesa's Wayland clients drew in software
beside a compositor drawing on the GPU (uigbmprobe's finding 1). The
display now asks EGL which device it is made on, by
`EGL_EXT_device_query`: two entry points found by name, as point 1 finds
every extension's -- `eglQueryDisplayAttribEXT`, asked `EGL_DEVICE_EXT`,
and `eglQueryDeviceStringEXT`, asked `EGL_DRM_RENDER_NODE_FILE_EXT`
(`EGL_EXT_device_drm_render_node`) and, for the card's name the headless
compositor's start line gives, `EGL_DRM_DEVICE_FILE_EXT` -- each called
by a function of its own as point 2 says, and `eglQueryString`, declared
before, asked of
`EGL_NO_DISPLAY` for the client extensions that advertise them; GR-7 is
widened to say so (a client extension's entry point is called only where
the client extensions advertise it). What the
answer means is the safe `display` module's: the file EGL names is told to
clients only once `stat(2)` finds a character device of a DRM render
node's number, and only where a GPU's driver draws on it -- Mesa's
`kms_swrast` on a render node it has no driver for is told to none. The
answer is learned once a process, as the surfaceless display is first had
and initialised: Mesa 25.0.7 forgets the display's device when the display
is had and initialised again -- `eglQueryDisplayAttribEXT` then answers
with no device and no error (measured on the build machines, block
headlessnode) -- and GR-1 already makes the surfaceless display one a
process, never terminated. One precondition is added, held by a test that
names it:

- **GR-21** An `EGLDeviceEXT` handed to `eglQueryDeviceStringEXT` is the
  one `eglQueryDisplayAttribEXT` returned, not null, for the surfaceless
  display, the one display it is asked of, which GR-1 never terminates. A
  device is the implementation's: `EGL_EXT_device_base` has no call that
  releases one, so it stays valid while the implementation does, beyond
  any display, and the client never frees it. That is the proof; the
  handle's borrow of the display it was asked of only keeps the two
  together in the code, as a display handle is copied and a GBM display
  is terminated by its device. The client extensions are asked of
  `EGL_NO_DISPLAY`, which is no display and is read through by nothing.
  The list is GR-1 to GR-21.

A GBM display keeps telling its clients the node it is made on, whatever
draws on it: the desktop machine in QEMU draws in software on its card
and tells clients the card (its test asserts version 5 on 226:0). Whether
a software-drawn GBM display should tell none, as a surfaceless one now
does, is left to the blocks that end software drawing
(D-20261224-1343, D-20261224-1346), which remove that path.

## Amendment of 2026-12-28: GR-22 to GR-24, OpenGL ES 3 and instancing

Block uirenderer1 (roadmap M22.474), under the amendment of 2026-12-26 by
decision 0393: the applications' renderer, `atomos-renderer`, draws
instanced quads with OpenGL ES 3.0 (D-20261224-1343, the floor it draws
on). Every context the crate makes is now asked for OpenGL ES 3.0, robust
where the display offers `EGL_EXT_create_context_robustness`, and the
public `Context` makes programs, instance arrays, texture targets and
passes over the entry points below, each called by a function of its own
as point 2 says. The Khronos numbers moved out of `raw.rs` into
`src/khronos.rs`, a module of constants that holds no `unsafe`. Three
preconditions are added, each held by tests that name it:

- **GR-22** OpenGL ES 3.0's entry points (`gl3.h`) are called only in a
  context made for OpenGL ES 3.0 or newer: every context is asked for 3.0
  (`EGL_CONTEXT_MAJOR_VERSION` 3), which EGL refuses where the driver has
  no 3.0, so a context made is one of 3.0 or newer. OpenGL ES 3.2's
  `glGetGraphicsResetStatus` is called only in a context whose
  `GL_VERSION` says 3.2 or newer. `glMapBufferRange` of a read back is one
  of 3.0's, so the read backs no longer read the version themselves. Held
  by `a_context_is_of_opengl_es_3_or_newer_and_says_what_it_is` and
  `a_version_string_names_its_opengl_es`.
- **GR-23** An instance array's attributes read from its own buffer, never
  from the process's memory: each pointer is an offset into the buffer
  bound when it is set and lies within one stride, checked when the array
  is made; an instanced draw draws exactly the whole strides the bytes it
  streamed hold, refused for none or more than GL counts. Held by
  `instances_are_drawn_as_quads_each_under_the_draw_s_scissor_and_blend`
  and `a_draw_of_no_instance_or_more_than_gl_counts_is_refused`, among
  others.
- **GR-24** A texture given immutable storage (`glTexStorage2D`) is one
  the crate made and bound just before, given one level of RGBA8 of a size
  within `GL_MAX_TEXTURE_SIZE` and of no side nought, checked before the
  call; GL allocates the storage, which no pointer of the process names.
  Held by `texture_storage_is_refused_a_side_gl_does_not_take_before_gl_is_called`
  and `a_texture_target_is_drawn_into_and_then_sampled`.

The list is GR-1 to GR-24.
