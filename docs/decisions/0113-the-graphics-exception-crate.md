# 0113 -- The graphics exception crate: Mesa called from one module, behind a safe interface

**Date:** 2026-12-18 · **Status:** accepted (the owner's graphics exception
of 2026-12-18 for the desktop's compositor, DESK-2) · **Paragraphs:** §3,
§5, §7, §15 · **Amended:** by [decision
0157](0157-kernel-mode-setting-through-atomos-syscall.md), the scanout
buffer's dmabuf and modifier gone, and `libdrm-dev`; on 2026-12-22, clients'
DMA-BUFs imported ([below](#amended-2026-12-22-clients-dma-bufs-imported))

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
   fourteen preconditions, GR-1 to GR-14. Every `// SAFETY:` comment names
   the ones it relies on, and each one has a test that names it.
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

## Amendment of 2026-12-22: GR-16, and every precondition held by a test

Decision 0286 holds point 3 in stage 1 (rule `C-UNSAFE-2`): every
`SAFETY:` comment names a GR id the module defines, and every precondition
is held by a `#[test]` whose documentation says `Verifies:` its id. Four
comments named none -- `eglGetError`, `eglBindAPI`, `eglGetCurrentContext`
and `eglGetCurrentDisplay`, calls that take nothing or numbers alone -- and
rest on a precondition of their own, **GR-16**: such a call hands the
library no memory and reads or sets only the calling thread's own state of
EGL, and a handle it returns is only compared with one this module made.
The test `egl_s_error_and_current_context_are_each_thread_s_own_gr_16`
holds it. The list is GR-1 to GR-16.
