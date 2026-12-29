// SPDX-License-Identifier: Apache-2.0

//! The foreign calls into Mesa, and the only module of this crate that may
//! say `unsafe`: CONTRIBUTING §3's second granted exception (decision 0113).
//!
//! Every function here makes one call into libEGL, libGLESv2 or libgbm,
//! with its arguments converted and its result turned into a value or the
//! crate's [`Error`] for that call, and nothing else: the decisions are in
//! the safe modules beside it, which test them without this one. Five
//! functions make two calls, because a precondition is the pair's:
//! [`display`] (GR-1), [`swap_and_lock`] (GR-10), [`with_dmabuf_image`]
//! (GR-15, an image made and destroyed around its one use),
//! [`write_mapped`] (GR-18) and [`read_pack_buffer`] (GR-20), each a mapping
//! made and unmade around its one use; and the two uploads
//! set the unpack state they are read by through [`unpack`] first (GR-4). No function here is
//! `unsafe` to call: what each foreign call needs is held by the types it
//! takes -- a handle only this module makes, a slice whose length it checks
//! -- and the module's preconditions are named once, below, so that each
//! `SAFETY:` comment says only which of them it relies on. Each has a test
//! that names it.
//!
//! - **GR-1** An `EGLDisplay` handed to EGL is the one `eglGetPlatformDisplay`
//!   returned for a native display that outlives it -- none for the
//!   surfaceless platform, for the GBM platform the GBM device the
//!   [`crate::Display`] holds and its surfaces share -- and on which `eglInitialize` succeeded: a
//!   [`DisplayHandle`], which only [`display`] makes, after both. The
//!   surfaceless display is never terminated: EGL keeps one display per
//!   native display and process, and termination is not counted, so a second
//!   [`crate::Display`] on it would lose its own. A GBM display is terminated
//!   once, by the GBM device it is made on, when nothing made on it is left
//!   -- no context, surface or buffer, and nothing of it current on the
//!   thread: a context is released before it is destroyed, since EGL
//!   destroys a current one only once it is released, and a GBM device
//!   gone under a context still current leaves the thread's next
//!   `eglMakeCurrent` reading freed memory.
//! - **GR-2** Every attribute list handed to EGL ends with `EGL_NONE`; a list
//!   that does not is refused before the call.
//! - **GR-3** GL is called only by a method of the renderer, or of its
//!   frame, that made its own context current on this thread just before --
//!   a frame again before each of its calls, since a drop or another
//!   renderer may have made another current in between -- with objects that
//!   renderer made, another's refused; and every value that holds the
//!   context is `!Send`: a context is current on one thread, and its
//!   objects' names mean nothing in another context.
//! - **GR-4** The pixels handed to `glTexImage2D` and `glTexSubImage2D` cover
//!   every byte GL reads for the rows it is told, at the row length it is
//!   told; a slice that is shorter is refused before the call, the length
//!   computed with checked arithmetic. The unpack state GL reads them by --
//!   the row length, the alignment, no rows or pixels skipped -- is set by
//!   the same function just before the call, never left to another.
//! - **GR-5** Every buffer a foreign call fills is allocated zero-filled at
//!   the size the call is told, never reserved and then given a length, and
//!   a count the call returns is clamped to that size. (Smithay's dmabuf
//!   query reserved its arrays and set their length; Mesa's software driver
//!   never writes one of them, so it read memory nobody had written.)
//! - **GR-6** A string handed to EGL or GL is a `CStr` or goes with its
//!   length; a string either returns is checked for null and copied before
//!   the next call.
//! - **GR-7** An extension's entry point is turned into a function only from
//!   the non-null address `eglGetProcAddress` gave for exactly its name, as
//!   the signature its specification gives, and called only on a display
//!   that advertises the extension -- a client extension's, only where
//!   EGL's client extensions advertise it (GR-21).
//! - **GR-8** A GL object is deleted once, by the value that created it in its
//!   context, while that context is current.
//! - **GR-9** The vertex attribute array reads from the renderer's vertex
//!   buffer, bound when the attribute's pointer is set, never from the
//!   process's memory: its pointer is an offset into that buffer.
//! - **GR-10** A native window handed to EGL is a GBM surface that outlives
//!   the EGL surface made on it, and its front buffer is locked once after
//!   each successful `eglSwapBuffers` on it, never before one; a locked
//!   buffer keeps both surfaces alive until it is given back, since GBM's
//!   release of it calls back into the EGL surface. The GBM objects are
//!   held by the types this module makes of them, each keeping alive what
//!   it is made on: a [`GbmSurface`] its [`GbmDevice`], a [`GbmBuffer`]
//!   its surface, which it is given back to exactly once, when it is
//!   dropped; and a device is destroyed before the node it was made on is
//!   closed.
//! - **GR-11** Each foreign function, and each extension entry point's type,
//!   is declared as the Khronos headers (`egl.h`, `eglext.h`, `gl2.h`) and
//!   Mesa's `gbm.h` give it for this platform's C ABI: `EGLint`, `GLint`
//!   and `int` are `i32`, `EGLBoolean`, `GLenum`, `GLuint` and `uint32_t`
//!   are `u32`, `EGLAttrib` is `isize`, `union gbm_bo_handle` is the union
//!   of its five members, and every handle is a pointer.
//! - **GR-12** (tests only) The tests' counting allocator hands every call on
//!   to the system's allocator unchanged, and counts in a thread-local cell
//!   that needs no allocation of its own.
//! - **GR-14** A context of the surfaceless display is never destroyed while
//!   the process runs; a renderer that goes releases it and keeps it, as a
//!   [`Spare`], for the next renderer on that display. radeonsi destroys a
//!   context by waiting for the screen's shader-compiler queue, which every
//!   context on the display shares (`si_destroy_context` ->
//!   `util_queue_finish`), and Mesa 25.0.7's `util_queue_finish` reads the
//!   queue's number of threads again, unlocked, after it queued one barrier
//!   job a thread: a thread another context's compile adds in between makes
//!   it wait for a fence past its array, which nothing signals, while it
//!   holds the display's lock, so every thread's next EGL call on the
//!   display waits behind it. A spare is current on no thread and taken by
//!   one renderer at a time, so it may move between threads, as EGL lets a
//!   released context. One that cannot be made current again -- bound to
//!   another thread, lost with the GPU -- is left: never kept again, never
//!   destroyed. A renderer that fails deletes what it made in its context
//!   before it goes, since the context outlives it.
//! - **GR-13** A scanout buffer's GEM handle is read from the `u32` member of
//!   the `gbm_bo_handle` union `gbm_bo_get_handle` returns, the member GBM's
//!   DRI backend writes it to for a buffer on a DRM device; the union holds
//!   plain integers and a pointer, each a value whatever its bytes. The
//!   handle is GBM's: valid while the buffer lives, and never closed by
//!   this crate or the caller it is handed to. A buffer's DMA-BUF
//!   descriptor, which `gbm_bo_get_fd` returns, is the opposite: a new one
//!   each call, the caller's to own and close, which GBM keeps no copy of.
//! - **GR-15** An EGL image of a client's DMA-BUF is made from an attribute
//!   list ([`ImageAttributes`]) that only the `dmabuf` module makes: every
//!   descriptor it names is borrowed by the list for as long as it lives, so
//!   each is open through the call, and EGL takes its own reference to the
//!   buffer, never the descriptor. The image is destroyed once, on the
//!   display it was made on, right after its one texture is bound to it: a
//!   texture is the image's sibling, and keeps the buffer's storage as long
//!   as it lives (`EGL_KHR_image_base`), so nothing of the image outlives
//!   the function that made it.
//! - **GR-16** The descriptor `gbm_create_device` is handed is a DRM node's:
//!   a character device of DRM's major number, a [`DrmNode`], which only
//!   [`DrmNode::new`] makes, after it checked the file. GBM refuses only a
//!   descriptor that is no character device and makes a device of any
//!   other -- of `/dev/null`, with Mesa 25.0.7, a device, a surface and an
//!   EGL display, and a crash at the surface's first use -- so it is no
//!   check of its own.
//! - **GR-17** A foreign call that takes nothing, or numbers alone, hands
//!   the library no memory: it reads or sets only the calling thread's own
//!   state of EGL -- its last error, its bound API, its current context and
//!   display -- and a handle it returns is only compared with one this
//!   module made, never handed back to the library or read through.
//! - **GR-18** A GBM buffer object made alone (`gbm_bo_create`), not
//!   locked from a surface, is made in [`OBJECT_FORMAT`] alone --
//!   ARGB8888, four bytes a pixel, the one format the mapping's
//!   arithmetic below is of: [`create_object`] takes no format --, and is
//!   held by a [`GbmObject`], which keeps the [`GbmDevice`] it is made on
//!   alive and destroys the object once, when it is dropped. It is mapped only by [`write_mapped`]: from its corner
//!   over its whole size, for reading and writing, so that every byte of
//!   the mapping holds the object's content and none is uninitialised; the
//!   mapping is handed to the caller as a slice of exactly the bytes the
//!   object's rows cover at the stride `gbm_bo_map` gave --
//!   `stride * (height - 1) + width * 4`, computed with checked arithmetic,
//!   and no mapping handed on where the stride is shorter than a row --
//!   for the one closure, and unmapped once after it, also where the
//!   closure unwinds. The object is borrowed mutably for the whole of it,
//!   so a second mapping is never made while one is open, the object is
//!   never destroyed under one, and the slice never outlives the call. A
//!   buffer object's accessors ([`buffer_stride`] and its kin) take a
//!   [`BufferObject`], which only this module makes, from a [`GbmBuffer`]
//!   or a [`GbmObject`] it borrows: the object lives while it is asked.
//! - **GR-21** A GBM buffer object imported from a client's DMA-BUFs
//!   (`gbm_bo_import` of `GBM_BO_IMPORT_FD_MODIFIER`) is asked with a
//!   `struct gbm_import_fd_modifier_data` that only [`import_request`]
//!   makes: one to four planes, the count `num_fds` names, each a
//!   descriptor the caller borrows for the call, its stride and offset
//!   numbers that fit C's `int`, and the slots past the count nought; GBM
//!   takes its own reference to the buffer, never the descriptors, as an
//!   EGL image does (GR-15). The object is held by a [`GbmImport`], which
//!   keeps the [`GbmDevice`] it is made on alive and destroys it once,
//!   when it is dropped; each plane's GEM handle is read from the `u32`
//!   member of the union `gbm_bo_get_handle_for_plane` returns, for the
//!   planes `gbm_bo_get_plane_count` counts, and is GBM's, as GR-13's is.
//! - **GR-19** A fence (`EGL_KHR_fence_sync`, core in EGL 1.5) is its
//!   display's, not a context's: made by [`create_fence`] on the thread
//!   whose context issued the commands it fences, behind them, sent with
//!   them by [`flush`], and waited for on any thread (EGL 1.5, section
//!   3.8.1), which needs no context of its own. A [`FenceHandle`] is
//!   destroyed once, by its own drop on whichever thread lets it go last,
//!   never while a wait on it runs; only the readback module holds one, and
//!   joins its waiting thread before the context that keeps the display can
//!   go; a surfaceless display is never terminated at all (GR-1).
//! - **GR-20** A pixel pack buffer is GL's memory, never the process's:
//!   while one is bound, `glReadPixels`' pointer is an offset into it, and
//!   GL refuses a read past its storage rather than writing anywhere.
//!   [`read_pack_buffer`] alone maps it, exactly the length its storage was
//!   given, copies it whole into a buffer of its own (GR-5) and unmaps it
//!   before it returns, so no pointer into the mapping outlives the
//!   function; it maps only once its fence signalled (GR-19), waiting for
//!   nothing.
//! - **GR-21** An `EGLDeviceEXT` handed to `eglQueryDeviceStringEXT` is
//!   the one `eglQueryDisplayAttribEXT` returned, not null, as the
//!   `EGL_DEVICE_EXT` of the surfaceless display -- the one display it is
//!   asked of, which GR-1 never terminates: a [`DeviceHandle`], which only
//!   [`DeviceQueries::device`] makes. A device is the EGL implementation's
//!   (`EGL_EXT_device_base`), which has no call that releases one: it
//!   stays valid while the implementation does, beyond any display, and
//!   the client never frees it -- that is why a device may be asked. The
//!   handle's borrow of the display it was asked of only keeps the two
//!   together in the code; it proves nothing, as a [`DisplayHandle`] is
//!   copied and a GBM display is terminated by its device, not by its
//!   handle. The client extensions both entry points are
//!   advertised by are asked of `EGL_NO_DISPLAY` (EGL 1.5, section 3.3),
//!   which is no display and is read through by nothing: EGL answers it
//!   with a string of its own, read as GR-6 reads every string.
//! - **GR-22** OpenGL ES 3.0's entry points (`gl3.h`), which libGLESv2
//!   exports beside 2.0's, are called only in a context made for OpenGL ES
//!   3.0 or newer: every context this crate makes is asked for 3.0
//!   (`EGL_CONTEXT_MAJOR_VERSION` 3), which EGL refuses where the driver has
//!   no 3.0, so that a context made is one of 3.0 or newer. OpenGL ES 3.2's
//!   (`gl32.h`), `glGetGraphicsResetStatus`, is called only in a context
//!   whose `GL_VERSION` says 3.2 or newer, as the [`crate::Context`] read
//!   it when it was made.
//! - **GR-23** An instance array's attributes read from its own buffer,
//!   never from the process's memory: each pointer is an offset into the
//!   buffer bound when it is set, and lies within one stride -- the
//!   attribute's offset plus its components' bytes at most the stride,
//!   checked when the array is made ([`crate::Context::instances`]). An
//!   instanced draw ([`draw_instances`]) draws exactly the instances the
//!   bound array buffer holds whole strides of: a pass streams a draw's
//!   bytes ([`stream_instances`]), refused unless they are whole strides
//!   of the bound array's, then draws their number, so that no attribute
//!   reads past what GL holds.
//! - **GR-24** A texture given immutable storage (`glTexStorage2D`) is one
//!   this crate made and bound just before, given one level of RGBA8 of a
//!   size within `GL_MAX_TEXTURE_SIZE` and of no side nought, checked
//!   before the call; GL allocates the storage, which no pointer of the
//!   process names.

// The one place this crate lifts the lint, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0113: the calls into Mesa, and nothing beyond them.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::ptr::{self, NonNull};
use std::rc::Rc;

use crate::error::Error;
use crate::format::Format;
use crate::khronos::{
    BYTES_PER_PIXEL, EGL_CONDITION_SATISFIED, EGL_DEVICE_EXT, EGL_EXTENSIONS,
    EGL_LINUX_DMA_BUF_EXT, EGL_NONE, EGL_OPENGL_ES_API, EGL_PLATFORM_GBM_KHR, EGL_SYNC_FENCE,
    GL_ARRAY_BUFFER, GL_COLOR_ATTACHMENT0, GL_COLOR_BUFFER_BIT, GL_COMPILE_STATUS, GL_FALSE,
    GL_FLOAT, GL_FRAMEBUFFER, GL_INFO_LOG_LENGTH, GL_LINK_STATUS, GL_MAP_READ_BIT,
    GL_MAX_TEXTURE_SIZE, GL_ONE, GL_ONE_MINUS_SRC_ALPHA, GL_PIXEL_PACK_BUFFER, GL_RENDERBUFFER,
    GL_RGBA, GL_RGBA8, GL_STATIC_DRAW, GL_STREAM_DRAW, GL_STREAM_READ, GL_TEXTURE_2D, GL_TEXTURE0,
    GL_TRIANGLE_STRIP, GL_TRUE, GL_UNPACK_ALIGNMENT, GL_UNPACK_ROW_LENGTH, GL_UNPACK_SKIP_PIXELS,
    GL_UNPACK_SKIP_ROWS, GL_UNSIGNED_BYTE,
};

// ---------------------------------------------------------------------------
// The types and numbers of the Khronos headers this crate uses.
// ---------------------------------------------------------------------------

type EglBoolean = u32;
type EglInt = i32;
type EglAttribute = isize;
type EglPointer = *mut c_void;

#[link(name = "EGL")]
// SAFETY: GR-11, as egl.h declares them.
unsafe extern "C" {
    fn eglGetPlatformDisplay(
        platform: u32,
        native: *mut c_void,
        attributes: *const EglAttribute,
    ) -> EglPointer;
    fn eglInitialize(display: EglPointer, major: *mut EglInt, minor: *mut EglInt) -> EglBoolean;
    fn eglTerminate(display: EglPointer) -> EglBoolean;
    fn eglQueryString(display: EglPointer, name: EglInt) -> *const c_char;
    fn eglGetError() -> EglInt;
    fn eglBindAPI(api: u32) -> EglBoolean;
    fn eglChooseConfig(
        display: EglPointer,
        attributes: *const EglInt,
        configs: *mut EglPointer,
        size: EglInt,
        count: *mut EglInt,
    ) -> EglBoolean;
    fn eglGetConfigAttrib(
        display: EglPointer,
        config: EglPointer,
        attribute: EglInt,
        value: *mut EglInt,
    ) -> EglBoolean;
    fn eglCreateContext(
        display: EglPointer,
        config: EglPointer,
        share: EglPointer,
        attributes: *const EglInt,
    ) -> EglPointer;
    fn eglDestroyContext(display: EglPointer, context: EglPointer) -> EglBoolean;
    fn eglMakeCurrent(
        display: EglPointer,
        draw: EglPointer,
        read: EglPointer,
        context: EglPointer,
    ) -> EglBoolean;
    fn eglGetCurrentContext() -> EglPointer;
    fn eglGetCurrentDisplay() -> EglPointer;
    fn eglGetProcAddress(name: *const c_char) -> *mut c_void;
    fn eglCreatePlatformWindowSurface(
        display: EglPointer,
        config: EglPointer,
        window: *mut c_void,
        attributes: *const EglAttribute,
    ) -> EglPointer;
    fn eglDestroySurface(display: EglPointer, surface: EglPointer) -> EglBoolean;
    fn eglSwapBuffers(display: EglPointer, surface: EglPointer) -> EglBoolean;
    fn eglCreateImage(
        display: EglPointer,
        context: EglPointer,
        target: u32,
        buffer: EglPointer,
        attributes: *const EglAttribute,
    ) -> EglPointer;
    fn eglDestroyImage(display: EglPointer, image: EglPointer) -> EglBoolean;
    fn eglQuerySurface(
        display: EglPointer,
        surface: EglPointer,
        attribute: EglInt,
        value: *mut EglInt,
    ) -> EglBoolean;
    fn eglCreateSync(display: EglPointer, kind: u32, attributes: *const EglAttribute)
    -> EglPointer;
    fn eglClientWaitSync(
        display: EglPointer,
        sync: EglPointer,
        flags: EglInt,
        timeout: u64,
    ) -> EglInt;
    fn eglDestroySync(display: EglPointer, sync: EglPointer) -> EglBoolean;
}

#[link(name = "GLESv2")]
// SAFETY: GR-11, as gl2.h declares them.
unsafe extern "C" {
    fn glGetError() -> u32;
    fn glGetString(name: u32) -> *const u8;
    fn glGetIntegerv(name: u32, value: *mut i32);
    fn glGenTextures(count: i32, names: *mut u32);
    fn glDeleteTextures(count: i32, names: *const u32);
    fn glBindTexture(target: u32, name: u32);
    fn glActiveTexture(unit: u32);
    fn glTexParameteri(target: u32, name: u32, value: i32);
    fn glPixelStorei(name: u32, value: i32);
    fn glTexImage2D(
        target: u32,
        level: i32,
        internal: i32,
        width: i32,
        height: i32,
        border: i32,
        format: u32,
        kind: u32,
        pixels: *const c_void,
    );
    fn glTexSubImage2D(
        target: u32,
        level: i32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        format: u32,
        kind: u32,
        pixels: *const c_void,
    );
    fn glGenFramebuffers(count: i32, names: *mut u32);
    fn glDeleteFramebuffers(count: i32, names: *const u32);
    fn glBindFramebuffer(target: u32, name: u32);
    fn glFramebufferRenderbuffer(target: u32, attachment: u32, kind: u32, name: u32);
    fn glFramebufferTexture2D(target: u32, attachment: u32, kind: u32, name: u32, level: i32);
    fn glCheckFramebufferStatus(target: u32) -> u32;
    fn glGenRenderbuffers(count: i32, names: *mut u32);
    fn glDeleteRenderbuffers(count: i32, names: *const u32);
    fn glBindRenderbuffer(target: u32, name: u32);
    fn glRenderbufferStorage(target: u32, internal: u32, width: i32, height: i32);
    fn glViewport(x: i32, y: i32, width: i32, height: i32);
    fn glScissor(x: i32, y: i32, width: i32, height: i32);
    fn glEnable(capability: u32);
    fn glDisable(capability: u32);
    fn glBlendFunc(source: u32, destination: u32);
    fn glClearColor(red: f32, green: f32, blue: f32, alpha: f32);
    fn glClear(mask: u32);
    fn glCreateShader(kind: u32) -> u32;
    fn glShaderSource(shader: u32, count: i32, sources: *const *const c_char, lengths: *const i32);
    fn glCompileShader(shader: u32);
    fn glGetShaderiv(shader: u32, name: u32, value: *mut i32);
    fn glGetShaderInfoLog(shader: u32, size: i32, length: *mut i32, log: *mut c_char);
    fn glDeleteShader(shader: u32);
    fn glCreateProgram() -> u32;
    fn glAttachShader(program: u32, shader: u32);
    fn glBindAttribLocation(program: u32, index: u32, name: *const c_char);
    fn glLinkProgram(program: u32);
    fn glGetProgramiv(program: u32, name: u32, value: *mut i32);
    fn glGetProgramInfoLog(program: u32, size: i32, length: *mut i32, log: *mut c_char);
    fn glDeleteProgram(program: u32);
    #[cfg(test)]
    fn glIsProgram(program: u32) -> u8;
    #[cfg(test)]
    fn glIsShader(shader: u32) -> u8;
    fn glUseProgram(program: u32);
    fn glGetUniformLocation(program: u32, name: *const c_char) -> i32;
    fn glUniform1i(location: i32, value: i32);
    fn glUniform1f(location: i32, value: f32);
    fn glUniform2f(location: i32, first: f32, second: f32);
    fn glUniform4f(location: i32, first: f32, second: f32, third: f32, fourth: f32);
    fn glGenBuffers(count: i32, names: *mut u32);
    fn glDeleteBuffers(count: i32, names: *const u32);
    fn glBindBuffer(target: u32, name: u32);
    fn glBufferData(target: u32, size: isize, data: *const c_void, usage: u32);
    fn glVertexAttribPointer(
        index: u32,
        size: i32,
        kind: u32,
        normalised: u8,
        stride: i32,
        offset: *const c_void,
    );
    fn glEnableVertexAttribArray(index: u32);
    fn glDrawArrays(mode: u32, first: i32, count: i32);
    fn glReadPixels(
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        format: u32,
        kind: u32,
        pixels: *mut c_void,
    );
    fn glFinish();
    fn glFlush();
    // As gl3.h declares them: OpenGL ES 3.0's, which libGLESv2 exports
    // beside 2.0's, called only in a context of 3.0 or newer.
    fn glMapBufferRange(target: u32, offset: isize, length: isize, access: u32) -> *mut c_void;
    fn glUnmapBuffer(target: u32) -> u8;
    fn glGenVertexArrays(count: i32, names: *mut u32);
    fn glDeleteVertexArrays(count: i32, names: *const u32);
    fn glBindVertexArray(name: u32);
    fn glVertexAttribDivisor(index: u32, divisor: u32);
    fn glDrawArraysInstanced(mode: u32, first: i32, count: i32, instances: i32);
    fn glTexStorage2D(target: u32, levels: i32, internal: u32, width: i32, height: i32);
    // As gl32.h declares it: OpenGL ES 3.2's, called only in a context of
    // 3.2 or newer (GR-22).
    fn glGetGraphicsResetStatus() -> u32;
}

/// `GBM_BO_USE_SCANOUT`: a buffer the display controller can scan out.
const GBM_BO_USE_SCANOUT: u32 = 1 << 0;
/// `GBM_BO_USE_RENDERING`: a buffer GL can draw into.
const GBM_BO_USE_RENDERING: u32 = 1 << 2;
/// `GBM_BO_USE_LINEAR`: a buffer laid out row after row, untiled, as a
/// cursor plane scans it.
const GBM_BO_USE_LINEAR: u32 = 1 << 4;
/// `GBM_BO_IMPORT_FD_MODIFIER`: an import of a buffer's DMA-BUFs, a
/// descriptor a plane, in the layout of a modifier (GR-21).
const GBM_BO_IMPORT_FD_MODIFIER: u32 = 0x5504;
/// `GBM_BO_TRANSFER_READ_WRITE`, `GBM_BO_TRANSFER_READ` and
/// `GBM_BO_TRANSFER_WRITE` together: a mapping read and written, which
/// holds the buffer's content (GR-18).
const GBM_BO_TRANSFER_READ_WRITE: u32 = 3;

/// `union gbm_bo_handle`, as `gbm_bo_get_handle` returns it (GR-13).
#[repr(C)]
#[derive(Clone, Copy)]
union GbmBufferHandle {
    pointer: *mut c_void,
    s32: i32,
    u32: u32,
    s64: i64,
    u64: u64,
}

/// `struct gbm_import_fd_modifier_data`, as [`import_request`] fills it
/// (GR-21).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GbmImportFdModifierData {
    width: u32,
    height: u32,
    format: u32,
    num_fds: u32,
    fds: [c_int; 4],
    strides: [c_int; 4],
    offsets: [c_int; 4],
    modifier: u64,
}

#[link(name = "gbm")]
// SAFETY: GR-11, as gbm.h declares them.
unsafe extern "C" {
    fn gbm_create_device(fd: c_int) -> *mut c_void;
    fn gbm_device_destroy(device: *mut c_void);
    fn gbm_surface_create(
        device: *mut c_void,
        width: u32,
        height: u32,
        format: u32,
        flags: u32,
    ) -> *mut c_void;
    fn gbm_surface_destroy(surface: *mut c_void);
    fn gbm_surface_has_free_buffers(surface: *mut c_void) -> c_int;
    fn gbm_surface_lock_front_buffer(surface: *mut c_void) -> *mut c_void;
    fn gbm_surface_release_buffer(surface: *mut c_void, buffer: *mut c_void);
    fn gbm_bo_get_width(buffer: *mut c_void) -> u32;
    fn gbm_bo_get_height(buffer: *mut c_void) -> u32;
    fn gbm_bo_get_stride(buffer: *mut c_void) -> u32;
    fn gbm_bo_get_handle(buffer: *mut c_void) -> GbmBufferHandle;
    fn gbm_bo_get_fd(buffer: *mut c_void) -> c_int;
    fn gbm_bo_create(
        device: *mut c_void,
        width: u32,
        height: u32,
        format: u32,
        flags: u32,
    ) -> *mut c_void;
    fn gbm_bo_destroy(buffer: *mut c_void);
    fn gbm_bo_map(
        buffer: *mut c_void,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        flags: u32,
        stride: *mut u32,
        map_data: *mut *mut c_void,
    ) -> *mut c_void;
    fn gbm_bo_unmap(buffer: *mut c_void, map_data: *mut c_void);
    fn gbm_bo_import(
        device: *mut c_void,
        kind: u32,
        buffer: *mut c_void,
        flags: u32,
    ) -> *mut c_void;
    fn gbm_bo_get_plane_count(buffer: *mut c_void) -> c_int;
    fn gbm_bo_get_handle_for_plane(buffer: *mut c_void, plane: c_int) -> GbmBufferHandle;
}

/// `eglQueryDmaBufFormatsEXT` (`EGL_EXT_image_dma_buf_import_modifiers`).
// SAFETY: GR-11, as eglext.h declares `PFNEGLQUERYDMABUFFORMATSEXTPROC`.
type Formats = unsafe extern "C" fn(EglPointer, EglInt, *mut EglInt, *mut EglInt) -> EglBoolean;
/// `eglQueryDmaBufModifiersEXT` (`EGL_EXT_image_dma_buf_import_modifiers`).
// SAFETY: GR-11, as eglext.h declares `PFNEGLQUERYDMABUFMODIFIERSEXTPROC`.
type Modifiers = unsafe extern "C" fn(
    EglPointer,
    EglInt,
    EglInt,
    *mut u64,
    *mut EglBoolean,
    *mut EglInt,
) -> EglBoolean;

/// `eglQueryDisplayAttribEXT` (`EGL_EXT_device_query`).
// SAFETY: GR-11, as eglext.h declares `PFNEGLQUERYDISPLAYATTRIBEXTPROC`.
type DisplayAttribute = unsafe extern "C" fn(EglPointer, EglInt, *mut EglAttribute) -> EglBoolean;
/// `eglQueryDeviceStringEXT` (`EGL_EXT_device_query`).
// SAFETY: GR-11, as eglext.h declares `PFNEGLQUERYDEVICESTRINGEXTPROC`.
type DeviceString = unsafe extern "C" fn(EglPointer, EglInt) -> *const c_char;

/// `glEGLImageTargetTexture2DOES` (`GL_OES_EGL_image`).
// SAFETY: GR-11, as gl2ext.h declares `PFNGLEGLIMAGETARGETTEXTURE2DOESPROC`.
type ImageTarget = unsafe extern "C" fn(u32, EglPointer);
/// `glMaxShaderCompilerThreadsKHR` (`GL_KHR_parallel_shader_compile`).
// SAFETY: GR-11, as gl2ext.h declares `PFNGLMAXSHADERCOMPILERTHREADSKHRPROC`.
type CompilerThreadsLimit = unsafe extern "C" fn(u32);

// ---------------------------------------------------------------------------
// The handles, which only this module makes.
// ---------------------------------------------------------------------------

/// An initialised EGL display (GR-1). A copy is the same display: the GBM
/// device keeps one to terminate it, after every context made on it is
/// gone and nothing else uses the display.
#[derive(Debug, Clone)]
pub(crate) struct DisplayHandle(EglPointer);

/// One of a display's configs, as `eglChooseConfig` gave it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConfigHandle(EglPointer);

/// A fence of a display (GR-19): made by [`create_fence`], waited for on
/// any thread by [`wait_fence`], destroyed by its drop.
#[derive(Debug)]
pub(crate) struct FenceHandle {
    display: EglPointer,
    sync: EglPointer,
}

// SAFETY: GR-19, a fence is its display's and EGL lets any thread wait for
// it; the display outlives it.
unsafe impl Send for FenceHandle {}

impl Drop for FenceHandle {
    fn drop(&mut self) {
        // SAFETY: GR-1, GR-19: the fence was made on this display, which
        // is initialised, and is destroyed once, by the one value that
        // holds it, never while a wait on it runs.
        unsafe { eglDestroySync(self.display, self.sync) };
    }
}

/// A context made on a display.
#[derive(Debug)]
pub(crate) struct ContextHandle(EglPointer);

/// A context of a display that no renderer holds, released, kept for the
/// next renderer on that display (GR-14).
#[derive(Debug)]
pub(crate) struct Spare {
    display: EglPointer,
    context: EglPointer,
}

// SAFETY: GR-14, a spare is current on no thread and held by one owner at a
// time; EGL's handles are the process's, and a context released on one
// thread is made current on another by EGL's own rules (EGL 1.5, 3.7.3).
unsafe impl Send for Spare {}

impl Spare {
    /// `context` of `display`, kept: the caller releases it first, and holds
    /// no other handle of it afterwards.
    pub(crate) fn keep(display: &DisplayHandle, context: &ContextHandle) -> Self {
        Self {
            display: display.0,
            context: context.0,
        }
    }

    /// Whether it was made on `display`.
    pub(crate) fn is_on(&self, display: &DisplayHandle) -> bool {
        self.display == display.0
    }

    /// Whether it is the same context as `other`.
    #[cfg(test)]
    pub(crate) fn is(&self, other: &Self) -> bool {
        self.context == other.context
    }

    /// Whether it is the context `context`.
    #[cfg(test)]
    pub(crate) fn holds(&self, context: &ContextHandle) -> bool {
        self.context == context.0
    }

    /// The context, taken by its next renderer.
    pub(crate) fn taken(self) -> ContextHandle {
        ContextHandle(self.context)
    }
}

/// A window surface made on a display (GR-10).
#[derive(Debug)]
pub(crate) struct SurfaceHandle(EglPointer);

/// A DRM node: the descriptor of a character device of DRM's major number,
/// which only [`DrmNode::new`] makes, once the file is checked -- the one
/// file `gbm_create_device` may be handed (GR-16).
#[derive(Debug)]
pub(crate) struct DrmNode {
    node: OwnedFd,
    number: u64,
}

impl DrmNode {
    /// `node` where it is a DRM node, as [`crate::gbm::drm_number`] decides,
    /// and none where it is any other file or cannot be asked.
    pub(crate) fn new(node: OwnedFd) -> Option<Self> {
        let number = crate::gbm::drm_number(&node)?;
        Some(Self { node, number })
    }

    /// Its device number, of DRM's major number.
    pub(crate) fn number(&self) -> u64 {
        self.number
    }
}

/// A GBM device and the DRM node it is made on, destroyed before the node
/// is closed (GR-10).
#[derive(Debug)]
struct DeviceOwner {
    device: NonNull<c_void>,
    // Declared after the device, so closed after it is destroyed.
    _node: OwnedFd,
}

impl Drop for DeviceOwner {
    fn drop(&mut self) {
        // SAFETY: GR-1, the EGL display made on the device was terminated
        // by its owner first; GR-10, no surface made on it is left, as each
        // holds this owner; the device is destroyed once, here.
        unsafe { gbm_device_destroy(self.device.as_ptr()) };
    }
}

/// A GBM device made on a DRM node (`gbm_create_device`). A copy is the
/// same device: every surface made on it holds one (GR-10).
#[derive(Debug, Clone)]
pub(crate) struct GbmDevice(Rc<DeviceOwner>);

impl GbmDevice {
    /// The device as EGL's GBM platform takes its native display (GR-1).
    pub(crate) fn native(&self) -> NativeDisplay {
        NativeDisplay {
            platform: EGL_PLATFORM_GBM_KHR,
            pointer: self.0.device.as_ptr(),
        }
    }
}

/// A GBM surface and the device it is made on, which it keeps (GR-10).
#[derive(Debug)]
struct SurfaceOwner {
    surface: NonNull<c_void>,
    _device: GbmDevice,
}

impl Drop for SurfaceOwner {
    fn drop(&mut self) {
        // SAFETY: GR-10, the EGL surface made on it is destroyed and every
        // buffer locked from it given back, as each holds this owner; the
        // surface is destroyed once, here, while its device lives.
        unsafe { gbm_surface_destroy(self.surface.as_ptr()) };
    }
}

/// A GBM surface of scanout buffers GL draws into (`gbm_surface_create`):
/// the native window of an EGL window surface (GR-10).
#[derive(Debug)]
pub(crate) struct GbmSurface(Rc<SurfaceOwner>);

/// A GBM surface's front buffer, locked for scanout; given back to its
/// surface when dropped (GR-10).
#[derive(Debug)]
pub(crate) struct GbmBuffer {
    buffer: NonNull<c_void>,
    surface: Rc<SurfaceOwner>,
}

impl Drop for GbmBuffer {
    fn drop(&mut self) {
        // SAFETY: GR-10, the buffer was locked from this surface, which
        // lives, and is given back once, here; the EGL surface the release
        // calls back into lives too, as the one owner of a buffer,
        // crate::gbm's ScanoutBuffer, drops it before its window.
        unsafe { gbm_surface_release_buffer(self.surface.surface.as_ptr(), self.buffer.as_ptr()) };
    }
}

impl GbmBuffer {
    /// The buffer, borrowed for one of its accessors (GR-18).
    pub(crate) fn object(&self) -> BufferObject<'_> {
        BufferObject {
            object: self.buffer,
            _owner: PhantomData,
        }
    }
}

/// A GBM buffer object made alone on a device (`gbm_bo_create`), of its
/// width and height, destroyed once when dropped, while the device it
/// keeps lives (GR-18). It is public only as a renderer's
/// [`crate::CursorDevice::Object`]: made only with a cursor buffer's leave
/// ([`crate::Granted`]), and held by that buffer alone.
#[derive(Debug)]
pub struct GbmObject {
    object: NonNull<c_void>,
    width: u32,
    height: u32,
    // Dropped once `drop` has destroyed the object, so the device outlives
    // it (GR-18).
    _device: GbmDevice,
}

impl GbmObject {
    /// The object, borrowed for one of its accessors (GR-18).
    pub(crate) fn object(&self) -> BufferObject<'_> {
        BufferObject {
            object: self.object,
            _owner: PhantomData,
        }
    }
}

impl Drop for GbmObject {
    fn drop(&mut self) {
        // SAFETY: GR-18, the object was made by gbm_bo_create on the device
        // this value keeps alive, is not mapped -- a mapping borrows it
        // mutably and is unmapped before the borrow ends -- and is
        // destroyed once, here.
        unsafe { gbm_bo_destroy(self.object.as_ptr()) };
    }
}

/// A GBM buffer object imported from a client's DMA-BUFs
/// (`gbm_bo_import`), destroyed once when dropped, while the device it
/// keeps lives (GR-21).
#[derive(Debug)]
pub(crate) struct GbmImport {
    object: NonNull<c_void>,
    // Dropped once `drop` has destroyed the object (GR-21).
    _device: GbmDevice,
}

impl Drop for GbmImport {
    fn drop(&mut self) {
        // SAFETY: GR-21, the object was made by gbm_bo_import on the device
        // this value keeps alive and is destroyed once, here.
        unsafe { gbm_bo_destroy(self.object.as_ptr()) };
    }
}

/// A plane of a client's buffer as GBM imports it: its DMA-BUF, borrowed
/// for the import, the bytes of a row and where it begins.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ImportPlane<'a> {
    pub(crate) fd: std::os::fd::BorrowedFd<'a>,
    pub(crate) stride: u32,
    pub(crate) offset: u32,
}

/// The `struct gbm_import_fd_modifier_data` of a buffer of `width` by
/// `height` pixels of `format` in the layout of `modifier`, of `planes`:
/// refused as invalid input for no plane or more than four, or a stride or
/// offset past C's `int` (GR-21).
fn import_request(
    (width, height, format, modifier): (u32, u32, u32, u64),
    planes: &[ImportPlane<'_>],
) -> Result<GbmImportFdModifierData, std::io::Error> {
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    if planes.is_empty() || planes.len() > 4 {
        return Err(invalid());
    }
    let mut request = GbmImportFdModifierData {
        width,
        height,
        format,
        num_fds: u32::try_from(planes.len()).map_err(|_| invalid())?,
        fds: [0; 4],
        strides: [0; 4],
        offsets: [0; 4],
        modifier,
    };
    for (index, plane) in planes.iter().enumerate() {
        request.fds[index] = plane.fd.as_raw_fd();
        request.strides[index] = c_int::try_from(plane.stride).map_err(|_| invalid())?;
        request.offsets[index] = c_int::try_from(plane.offset).map_err(|_| invalid())?;
    }
    Ok(request)
}

/// `gbm_bo_import` of `GBM_BO_IMPORT_FD_MODIFIER`: a client's buffer of
/// `planes`, `(width, height, format, modifier)` its description, imported
/// on `device` for scanout; GBM's refusal as the error the C library was
/// left with (GR-21).
pub(crate) fn import_object(
    device: &GbmDevice,
    described: (u32, u32, u32, u64),
    planes: &[ImportPlane<'_>],
) -> Result<GbmImport, std::io::Error> {
    let mut request = import_request(described, planes)?;
    // SAFETY: GR-21, the device lives, the request is import_request's, and
    // its descriptors are borrowed through the call; the object made keeps
    // the device.
    let object = unsafe {
        gbm_bo_import(
            device.0.device.as_ptr(),
            GBM_BO_IMPORT_FD_MODIFIER,
            (&raw mut request).cast(),
            GBM_BO_USE_SCANOUT,
        )
    };
    let object = NonNull::new(object).ok_or_else(std::io::Error::last_os_error)?;
    Ok(GbmImport {
        object,
        _device: device.clone(),
    })
}

/// Each plane's GEM handle of `import`, GBM's (GR-21): as many as
/// `gbm_bo_get_plane_count` counts.
pub(crate) fn import_handles(import: &GbmImport) -> Vec<u32> {
    // SAFETY: GR-21, the object lives while it is borrowed.
    let count = unsafe { gbm_bo_get_plane_count(import.object.as_ptr()) };
    (0..count.max(0))
        .map(|plane| {
            // SAFETY: GR-21, the object lives and `plane` is one it counts.
            let handle = unsafe { gbm_bo_get_handle_for_plane(import.object.as_ptr(), plane) };
            // SAFETY: GR-21 as GR-13, the u32 member is the one GBM writes
            // the GEM handle to, and every member is a plain value.
            unsafe { handle.u32 }
        })
        .collect()
}

/// A GBM buffer object borrowed from the value that holds it alive -- a
/// surface's locked buffer or an object made alone --, which only this
/// module makes: what a buffer's accessors are handed (GR-18).
#[derive(Debug, Clone, Copy)]
pub(crate) struct BufferObject<'a> {
    object: NonNull<c_void>,
    _owner: PhantomData<&'a ()>,
}

/// The two queries of `EGL_EXT_image_dma_buf_import_modifiers`, found by
/// their names (GR-7).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DmabufQueries {
    formats: Formats,
    modifiers: Modifiers,
}

/// `EGL_EXT_device_query`'s two entry points, found by their names (GR-7).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeviceQueries {
    attribute: DisplayAttribute,
    string: DeviceString,
}

/// The EGL device a display is made on (`EGLDeviceEXT`), the EGL
/// implementation's (GR-21): the borrow of the display it was asked of
/// keeps the two together in the code, and proves nothing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeviceHandle<'a> {
    device: EglPointer,
    _display: PhantomData<&'a DisplayHandle>,
}

/// `GL_OES_EGL_image`'s one entry point, found by its name (GR-7).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ImageTargets {
    target: ImageTarget,
}

/// `GL_KHR_parallel_shader_compile`'s entry point, where the context has it
/// (GR-7): how many threads the driver may compile and link on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompilerThreads {
    limit: CompilerThreadsLimit,
}

/// That the context's `GL_VERSION` says OpenGL ES 3.2 or newer, whose
/// `glGetGraphicsResetStatus` may then be called (GR-22): only
/// [`reset_query`] makes one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResetQuery(());

/// The attribute list of an EGL image of DMA-BUFs (GR-15): its numbers, as
/// the `dmabuf` module decides them, made of a description that borrows
/// every descriptor they name for as long as the list lives.
#[derive(Debug)]
pub(crate) struct ImageAttributes<'a> {
    numbers: Vec<EglAttribute>,
    described: std::marker::PhantomData<&'a crate::dmabuf::Dmabuf<'a>>,
}

impl<'a> ImageAttributes<'a> {
    /// The list of `dmabuf`.
    pub(crate) fn of(dmabuf: &'a crate::dmabuf::Dmabuf<'a>) -> Self {
        Self {
            numbers: crate::dmabuf::attributes(dmabuf),
            described: std::marker::PhantomData,
        }
    }

    /// The numbers, as EGL is handed them.
    pub(crate) fn numbers(&self) -> &[EglAttribute] {
        &self.numbers
    }
}

/// What a native display is: its EGL platform and its pointer, null for the
/// surfaceless platform (GR-1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct NativeDisplay {
    /// The `EGL_PLATFORM_*` number.
    pub(crate) platform: u32,
    /// The native display, or null.
    pub(crate) pointer: *mut c_void,
}

// ---------------------------------------------------------------------------
// EGL.
// ---------------------------------------------------------------------------

/// `eglGetError`: the code of the last EGL call's failure on this thread.
pub(crate) fn egl_error() -> i32 {
    // SAFETY: GR-17, eglGetError takes nothing and reads thread-local state.
    unsafe { eglGetError() }
}

/// An EGL call's boolean as a result: its failure, as `failed` makes it of
/// the code EGL gives, read at once.
fn succeeded(result: EglBoolean, failed: fn(i32) -> Error) -> Result<(), Error> {
    if result == 0 {
        return Err(failed(egl_error()));
    }
    Ok(())
}

/// An EGL call's handle as a result: null is its failure, as `failed` makes
/// it of the code EGL gives, read at once.
fn made(handle: EglPointer, failed: fn(i32) -> Error) -> Result<EglPointer, Error> {
    if handle.is_null() {
        return Err(failed(egl_error()));
    }
    Ok(handle)
}

/// Refuses an attribute list that does not end with `EGL_NONE` (GR-2), as
/// `failed` makes the refusal of `EGL_BAD_ATTRIBUTE`.
fn terminated(attributes: &[i32], failed: fn(i32) -> Error) -> Result<(), Error> {
    match attributes.last() {
        Some(&EGL_NONE) => Ok(()),
        _ => Err(failed(EGL_BAD_ATTRIBUTE)),
    }
}

/// A count EGL returned, as a length: a negative one is none.
fn length(count: EglInt) -> usize {
    usize::try_from(count).unwrap_or(0)
}

/// A length as the size EGL is told of an array.
fn size(length: usize) -> EglInt {
    EglInt::try_from(length).unwrap_or(EglInt::MAX)
}

/// `EGL_BAD_ATTRIBUTE`, what an unterminated list is refused as.
pub(crate) const EGL_BAD_ATTRIBUTE: i32 = 0x3004;

/// `eglGetPlatformDisplay` and `eglInitialize`: the display of `native`,
/// initialised, and the EGL version it speaks (GR-1). The two calls are one
/// function because GR-1 is theirs together: no handle exists between them.
pub(crate) fn display(native: NativeDisplay) -> Result<(DisplayHandle, (i32, i32)), Error> {
    let attributes: [EglAttribute; 1] = [EGL_NONE as EglAttribute];
    let (platform, pointer) = (native.platform, native.pointer);
    let failed = |code| Error::Display { code };
    // SAFETY: GR-1, the native display is null or a GBM device that outlives
    // the display; GR-2, the list ends with EGL_NONE.
    let display = unsafe { eglGetPlatformDisplay(platform, pointer, attributes.as_ptr()) };
    let display = made(display, failed)?;
    let (mut major, mut minor) = (0, 0);
    // SAFETY: GR-1, the display was just returned; the two out-pointers are
    // this frame's integers.
    let initialised = unsafe { eglInitialize(display, &raw mut major, &raw mut minor) };
    succeeded(initialised, failed)?;
    Ok((DisplayHandle(display), (major, minor)))
}

/// `eglTerminate`: a GBM display ended, before its device goes (GR-1).
pub(crate) fn terminate(display: &DisplayHandle) {
    // SAFETY: GR-1, the display is initialised; it is terminated once, by
    // the GBM device it is made on, when nothing made on it is left.
    unsafe { eglTerminate(display.0) };
}

/// `eglQueryString`: a string of `display`, copied (GR-6). Null is the
/// call's failure, its code read back at once: a display that is not
/// initialised, or a `name` EGL does not know.
pub(crate) fn query_string(display: &DisplayHandle, name: i32) -> Result<String, Error> {
    // SAFETY: GR-1; the string EGL returns is checked for null and copied
    // before anything else is called (GR-6).
    let text = unsafe { eglQueryString(display.0, name) };
    if text.is_null() {
        return Err(Error::StringQuery {
            name,
            code: egl_error(),
        });
    }
    // SAFETY: GR-6, a non-null pointer EGL returned is a NUL-terminated
    // string that lives as long as the display.
    Ok(unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned())
}

/// `eglQueryString(EGL_NO_DISPLAY, EGL_EXTENSIONS)`: EGL's client
/// extensions, copied (GR-6, GR-21), which no display has to be made for;
/// none where EGL has none to say (`EGL_EXT_client_extensions`).
pub(crate) fn client_extensions() -> Option<String> {
    // SAFETY: GR-21, EGL_NO_DISPLAY is no display, and EGL answers it with
    // its client extensions; the string is checked for null and copied
    // before anything else is called (GR-6).
    let text = unsafe { eglQueryString(ptr::null_mut(), EGL_EXTENSIONS) };
    (!text.is_null()).then(|| {
        // SAFETY: GR-6, a non-null pointer EGL returned is a NUL-terminated
        // string, EGL's own, which lives as long as the library.
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    })
}

/// `eglBindAPI(EGL_OPENGL_ES_API)`.
pub(crate) fn bind_gles() -> Result<(), Error> {
    // SAFETY: GR-17, eglBindAPI takes a number and sets this thread's API.
    let bound = unsafe { eglBindAPI(EGL_OPENGL_ES_API) };
    succeeded(bound, |code| Error::Api { code })
}

/// `eglChooseConfig` with no array: how many configs of `display` match
/// `attributes`.
pub(crate) fn config_count(display: &DisplayHandle, attributes: &[i32]) -> Result<usize, Error> {
    let failed = |code| Error::Config { code };
    terminated(attributes, failed)?;
    let mut count = 0;
    // SAFETY: GR-1; GR-2, the list ends with EGL_NONE; a null array asks
    // for the count alone.
    let asked = unsafe {
        eglChooseConfig(
            display.0,
            attributes.as_ptr(),
            ptr::null_mut(),
            0,
            &raw mut count,
        )
    };
    succeeded(asked, failed)?;
    Ok(length(count))
}

/// `eglChooseConfig`: up to `count` configs of `display` that match
/// `attributes`.
pub(crate) fn choose_configs(
    display: &DisplayHandle,
    attributes: &[i32],
    count: usize,
) -> Result<Vec<ConfigHandle>, Error> {
    let failed = |code| Error::Config { code };
    terminated(attributes, failed)?;
    let mut configs = vec![ptr::null_mut(); count];
    let mut written = 0;
    // SAFETY: GR-1, GR-2; GR-5, the array is zero-filled and EGL is told its
    // size, and the count it returns is clamped to it.
    let asked = unsafe {
        eglChooseConfig(
            display.0,
            attributes.as_ptr(),
            configs.as_mut_ptr(),
            size(configs.len()),
            &raw mut written,
        )
    };
    succeeded(asked, failed)?;
    configs.truncate(length(written));
    Ok(configs.into_iter().map(ConfigHandle).collect())
}

/// `eglGetConfigAttrib`.
pub(crate) fn config_attribute(
    display: &DisplayHandle,
    config: ConfigHandle,
    attribute: i32,
) -> Result<i32, Error> {
    let mut value = 0;
    // SAFETY: GR-1; the config was chosen on this display; the out-pointer is
    // this frame's integer.
    let asked = unsafe { eglGetConfigAttrib(display.0, config.0, attribute, &raw mut value) };
    succeeded(asked, |code| Error::Config { code })?;
    Ok(value)
}

/// `eglCreateContext`, on `config` or, where there is none, with
/// `EGL_KHR_no_config_context`'s no config.
pub(crate) fn create_context(
    display: &DisplayHandle,
    config: Option<ConfigHandle>,
    attributes: &[i32],
) -> Result<ContextHandle, Error> {
    let failed = |code| Error::Context { code };
    terminated(attributes, failed)?;
    let config = config.map_or(ptr::null_mut(), |config| config.0);
    let (shared, attributes) = (ptr::null_mut(), attributes.as_ptr());
    // SAFETY: GR-1; GR-2; the config is null or one chosen on this display;
    // no context is shared.
    let context = unsafe { eglCreateContext(display.0, config, shared, attributes) };
    Ok(ContextHandle(made(context, failed)?))
}

/// `eglDestroyContext`. A context still current is destroyed once it is no
/// longer.
pub(crate) fn destroy_context(display: &DisplayHandle, context: &ContextHandle) {
    // SAFETY: GR-1; the context was made on this display and is destroyed
    // once, by the value that owns it (GR-8).
    unsafe { eglDestroyContext(display.0, context.0) };
}

/// `eglGetCurrentContext`: whether `context` is the one current on this
/// thread.
pub(crate) fn is_current_context(context: &ContextHandle) -> bool {
    // SAFETY: GR-17, eglGetCurrentContext takes nothing and reads
    // thread-local state.
    let current = unsafe { eglGetCurrentContext() };
    current == context.0
}

/// `eglGetCurrentDisplay`: whether a context of `display` is current on
/// this thread.
pub(crate) fn is_current_display(display: &DisplayHandle) -> bool {
    // SAFETY: GR-17, eglGetCurrentDisplay takes nothing and reads
    // thread-local state.
    let current = unsafe { eglGetCurrentDisplay() };
    current == display.0
}

/// `eglMakeCurrent` of no context and no surface: whatever is current on
/// this thread released, so that a context destroyed, or a display
/// terminated, next goes at once rather than with the thread (GR-1). On a
/// display GR-1 holds valid it cannot fail, and a drop could do nothing
/// with a failure.
pub(crate) fn release(display: &DisplayHandle) {
    let none = ptr::null_mut();
    // SAFETY: GR-1; no surface and no context are handed over.
    unsafe { eglMakeCurrent(display.0, none, none, none) };
}

/// `eglMakeCurrent`: `context` current on this thread, drawing to `surface`
/// or, where there is none, to no surface (`EGL_KHR_surfaceless_context`).
pub(crate) fn make_current(
    display: &DisplayHandle,
    surface: Option<&SurfaceHandle>,
    context: &ContextHandle,
) -> Result<(), Error> {
    let surface = surface.map_or(ptr::null_mut(), |surface| surface.0);
    // SAFETY: GR-1; the context and the surface, if any, were made on this
    // display and are alive while their owners are.
    let made_current = unsafe { eglMakeCurrent(display.0, surface, surface, context.0) };
    succeeded(made_current, |code| Error::Current { code })
}

/// `eglGetProcAddress`: whether `name` has an entry point (GR-6, GR-7).
fn proc_address(name: &str) -> Option<*mut c_void> {
    let name = CString::new(name).ok()?;
    // SAFETY: GR-6, the name is a NUL-terminated string that outlives the
    // call.
    let address = unsafe { eglGetProcAddress(name.as_ptr()) };
    (!address.is_null()).then_some(address)
}

/// The dmabuf queries, where `display` advertises
/// `EGL_EXT_image_dma_buf_import_modifiers` and EGL has both (GR-7).
pub(crate) fn dmabuf_queries(extensions: &str) -> Option<DmabufQueries> {
    if !extensions
        .split_ascii_whitespace()
        .any(|name| name == "EGL_EXT_image_dma_buf_import_modifiers")
    {
        return None;
    }
    let (formats, modifiers) = (
        proc_address("eglQueryDmaBufFormatsEXT")?,
        proc_address("eglQueryDmaBufModifiersEXT")?,
    );
    // SAFETY: GR-7, the address is non-null, given for exactly the name
    // `eglQueryDmaBufFormatsEXT`, on a display that advertises the
    // extension; `Formats` is its specification's signature.
    let formats = unsafe { std::mem::transmute::<*mut c_void, Formats>(formats) };
    // SAFETY: GR-7, as above, for `eglQueryDmaBufModifiersEXT` and its
    // signature, `Modifiers`.
    let modifiers = unsafe { std::mem::transmute::<*mut c_void, Modifiers>(modifiers) };
    Some(DmabufQueries { formats, modifiers })
}

impl DmabufQueries {
    /// `eglQueryDmaBufFormatsEXT` with no array: how many fourcc codes
    /// `display` imports.
    pub(crate) fn format_count(self, display: &DisplayHandle) -> Result<usize, Error> {
        let mut count = 0;
        // SAFETY: GR-1, GR-7; a null array asks for the count alone.
        let asked = unsafe { (self.formats)(display.0, 0, ptr::null_mut(), &raw mut count) };
        succeeded(asked, |code| Error::Dmabuf { code })?;
        Ok(length(count))
    }

    /// `eglQueryDmaBufFormatsEXT`: up to `count` of the fourcc codes
    /// `display` imports.
    pub(crate) fn formats(self, display: &DisplayHandle, count: usize) -> Result<Vec<u32>, Error> {
        let mut formats: Vec<EglInt> = vec![0; count];
        let mut written = 0;
        // SAFETY: GR-1, GR-7; GR-5, the array is zero-filled, EGL is told
        // its size, and the count is clamped to it.
        let asked = unsafe {
            (self.formats)(
                display.0,
                size(formats.len()),
                formats.as_mut_ptr(),
                &raw mut written,
            )
        };
        succeeded(asked, |code| Error::Dmabuf { code })?;
        formats.truncate(length(written));
        Ok(formats.into_iter().map(i32::cast_unsigned).collect())
    }

    /// `eglQueryDmaBufModifiersEXT` with no arrays: how many modifiers
    /// `format` has.
    pub(crate) fn modifier_count(
        self,
        display: &DisplayHandle,
        format: u32,
    ) -> Result<usize, Error> {
        let mut count = 0;
        // SAFETY: GR-1, GR-7; null arrays ask for the count alone.
        let asked = unsafe {
            (self.modifiers)(
                display.0,
                format.cast_signed(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut count,
            )
        };
        succeeded(asked, |code| Error::Dmabuf { code })?;
        Ok(length(count))
    }

    /// `eglQueryDmaBufModifiersEXT`: up to `count` modifiers of `format`,
    /// each with whether it can be sampled only as an external texture.
    pub(crate) fn modifiers(
        self,
        display: &DisplayHandle,
        format: u32,
        count: usize,
    ) -> Result<Vec<(u64, bool)>, Error> {
        let (mut modifiers, mut external) = (vec![0_u64; count], vec![0_u32; count]);
        let mut written = 0;
        // SAFETY: GR-1, GR-7; GR-5, both arrays are zero-filled at the size
        // EGL is told, which Mesa's software driver leaves `external`
        // unwritten in, and the count is clamped to it.
        let asked = unsafe {
            (self.modifiers)(
                display.0,
                format.cast_signed(),
                size(count),
                modifiers.as_mut_ptr(),
                external.as_mut_ptr(),
                &raw mut written,
            )
        };
        succeeded(asked, |code| Error::Dmabuf { code })?;
        Ok(modifiers
            .into_iter()
            .zip(external)
            .take(length(written))
            .map(|(modifier, external)| (modifier, external != 0))
            .collect())
    }
}

/// `EGL_EXT_device_query`'s entry points, where EGL's client extensions
/// `client_extensions` advertise it -- by itself, or as part of
/// `EGL_EXT_device_base`, which is it and the enumeration together -- and
/// EGL has both (GR-7, GR-21).
pub(crate) fn device_queries(client_extensions: &str) -> Option<DeviceQueries> {
    if !client_extensions
        .split_ascii_whitespace()
        .any(|name| name == "EGL_EXT_device_query" || name == "EGL_EXT_device_base")
    {
        return None;
    }
    let (attribute, string) = (
        proc_address("eglQueryDisplayAttribEXT")?,
        proc_address("eglQueryDeviceStringEXT")?,
    );
    // SAFETY: GR-7, the address is non-null, given for exactly this name,
    // where the client extensions advertise the extension; the type is its
    // specification's signature.
    let attribute = unsafe { std::mem::transmute::<*mut c_void, DisplayAttribute>(attribute) };
    // SAFETY: GR-7, the address is non-null, given for exactly this name,
    // where the client extensions advertise the extension; the type is its
    // specification's signature.
    let string = unsafe { std::mem::transmute::<*mut c_void, DeviceString>(string) };
    Some(DeviceQueries { attribute, string })
}

impl DeviceQueries {
    /// `eglQueryDisplayAttribEXT(EGL_DEVICE_EXT)`: the device `display` --
    /// the surfaceless display, the one it is asked of -- is made on, or
    /// the code of EGL's refusal: `EGL_SUCCESS` where it answered with no
    /// device (GR-21).
    pub(crate) fn device(self, display: &DisplayHandle) -> Result<DeviceHandle<'_>, i32> {
        let mut value: EglAttribute = 0;
        // SAFETY: GR-1, GR-7; the out-pointer is this frame's EGLAttrib.
        // The boolean is read through the value: a refusal leaves it 0,
        // which is no device (`EGL_NO_DEVICE_EXT`), as an answer of none is.
        unsafe { (self.attribute)(display.0, EGL_DEVICE_EXT, &raw mut value) };
        // An EGLAttrib is pointer-sized; EGL_DEVICE_EXT's is a handle.
        let device = ptr::with_exposed_provenance_mut::<c_void>(value.cast_unsigned());
        (!device.is_null())
            .then_some(DeviceHandle {
                device,
                _display: PhantomData,
            })
            .ok_or_else(egl_error)
    }

    /// `eglQueryDeviceStringEXT`: the string `name` of `device`, its bytes
    /// copied (GR-6), or the code of EGL's refusal -- `EGL_SUCCESS` where
    /// it has no such string, as a DRM device without a render node has
    /// none of `EGL_DRM_RENDER_NODE_FILE_EXT`.
    pub(crate) fn string(self, device: DeviceHandle<'_>, name: i32) -> Result<Vec<u8>, i32> {
        // SAFETY: GR-21, a device the implementation returned, valid
        // beyond any display; GR-7.
        let text = unsafe { (self.string)(device.device, name) };
        // Null is the refusal, its code read back at once.
        let copied = (!text.is_null()).then(|| {
            // SAFETY: GR-6, a non-null pointer EGL returned is a
            // NUL-terminated string, the device's, which is copied before
            // anything else is called.
            unsafe { CStr::from_ptr(text) }.to_bytes().to_vec()
        });
        copied.ok_or_else(egl_error)
    }
}

/// `eglCreateImage` of DMA-BUFs (`EGL_LINUX_DMA_BUF_EXT`) on `display`, as
/// `attributes` describe them, and `eglDestroyImage` of it once `bind`, the
/// one use of it, is done (GR-15): what EGL said of a refusal is its code.
pub(crate) fn with_dmabuf_image<T>(
    display: &DisplayHandle,
    attributes: &ImageAttributes<'_>,
    bind: impl FnOnce(&ImageHandle) -> T,
) -> Result<T, Error> {
    let failed = |code| Error::Import { code };
    let numbers = attributes.numbers();
    // Pairs of a name and its value, and EGL_NONE after the last pair.
    if numbers.len().is_multiple_of(2) || numbers.last() != Some(&(EGL_NONE as EglAttribute)) {
        return Err(failed(EGL_BAD_ATTRIBUTE));
    }
    // SAFETY: GR-1; GR-2, the list ends with EGL_NONE after its last pair;
    // GR-15, every descriptor it names is borrowed by it and open through
    // the call; an image of DMA-BUFs is made with no context and no client
    // buffer.
    let image = unsafe {
        eglCreateImage(
            display.0,
            ptr::null_mut(),
            EGL_LINUX_DMA_BUF_EXT,
            ptr::null_mut(),
            numbers.as_ptr(),
        )
    };
    let image = ImageHandle(made(image, failed)?);
    let bound = bind(&image);
    // SAFETY: GR-1, GR-15: the image was made on this display just above,
    // and is destroyed once, here; the texture bound to it keeps the
    // buffer's storage.
    unsafe { eglDestroyImage(display.0, image.0) };
    Ok(bound)
}

/// An EGL image, alive only inside [`with_dmabuf_image`] (GR-15).
#[derive(Debug)]
pub(crate) struct ImageHandle(EglPointer);

/// `GL_OES_EGL_image`'s entry point, where the context names the extension
/// and EGL has it (GR-7).
pub(crate) fn image_targets(extensions: &str) -> Option<ImageTargets> {
    if !extensions
        .split_ascii_whitespace()
        .any(|name| name == "GL_OES_EGL_image")
    {
        return None;
    }
    let target = proc_address("glEGLImageTargetTexture2DOES")?;
    // SAFETY: GR-7, a non-null address given for exactly this name, on a
    // context that advertises the extension; the type is its
    // specification's signature.
    let target = unsafe { std::mem::transmute::<*mut c_void, ImageTarget>(target) };
    Some(ImageTargets { target })
}

impl ImageTargets {
    /// `glEGLImageTargetTexture2DOES`: the texture bound at `target` made
    /// the sibling of `image` (GR-3, GR-15).
    pub(crate) fn texture(self, target: u32, image: &ImageHandle) {
        // SAFETY: GR-3; GR-7; GR-15, the image is alive inside
        // `with_dmabuf_image`, which alone hands one out.
        unsafe { (self.target)(target, image.0) };
    }
}

/// `eglCreatePlatformWindowSurface` on a GBM surface (GR-10).
pub(crate) fn create_window_surface(
    display: &DisplayHandle,
    config: ConfigHandle,
    window: &GbmSurface,
) -> Result<SurfaceHandle, Error> {
    let attributes: [EglAttribute; 1] = [EGL_NONE as EglAttribute];
    // SAFETY: GR-1; GR-2; GR-10, the window is a GBM surface its target owns
    // for longer than the EGL surface made on it.
    let surface = unsafe {
        eglCreatePlatformWindowSurface(
            display.0,
            config.0,
            window.0.surface.as_ptr(),
            attributes.as_ptr(),
        )
    };
    Ok(SurfaceHandle(made(surface, |code| Error::Surface {
        code,
    })?))
}

/// `eglDestroySurface`.
pub(crate) fn destroy_surface(display: &DisplayHandle, surface: &SurfaceHandle) {
    // SAFETY: GR-1; the surface was made on this display and is destroyed
    // once, by its owner.
    unsafe { eglDestroySurface(display.0, surface.0) };
}

/// `eglQuerySurface`: the value of `attribute` of `surface`, as EGL says
/// it; a surface of `None` is `EGL_NO_SURFACE`, which EGL refuses.
pub(crate) fn query_surface(
    display: &DisplayHandle,
    surface: Option<&SurfaceHandle>,
    attribute: i32,
) -> Result<i32, Error> {
    let surface = surface.map_or(ptr::null_mut(), |surface| surface.0);
    let mut value: EglInt = 0;
    // SAFETY: GR-1; the surface is null or was made on this display and is
    // alive while its owner is; the out-pointer is to a local integer.
    let queried = unsafe { eglQuerySurface(display.0, surface, attribute, &raw mut value) };
    succeeded(queried, |code| Error::Query { code })?;
    Ok(value)
}

/// `gbm_bo_get_handle(bo).u32`: the GEM handle of `buffer` on the DRM device
/// it was made on (GR-13).
pub(crate) fn buffer_handle(buffer: BufferObject<'_>) -> u32 {
    // SAFETY: GR-18, the buffer lives while it is borrowed: locked from a
    // surface that lives (GR-10), or made alone and not yet destroyed.
    let handle = unsafe { gbm_bo_get_handle(buffer.object.as_ptr()) };
    // SAFETY: GR-13, the u32 member is the one GBM writes the GEM handle to,
    // and every member of the union is a plain value.
    unsafe { handle.u32 }
}

/// `eglSwapBuffers`, then the GBM surface's front buffer locked: the two in
/// the one order GBM allows (GR-10). They are one function because GR-10
/// is theirs together: no lock without the swap just before it.
pub(crate) fn swap_and_lock(
    display: &DisplayHandle,
    surface: &SurfaceHandle,
    window: &GbmSurface,
) -> Result<GbmBuffer, Error> {
    // SAFETY: GR-1; the surface was made on this display, on `window`.
    let swapped = unsafe { eglSwapBuffers(display.0, surface.0) };
    succeeded(swapped, |code| Error::Swap { code })?;
    // SAFETY: GR-10, a swap has just succeeded on the EGL surface made on
    // this GBM surface, and its front buffer is locked once for it.
    let buffer = unsafe { gbm_surface_lock_front_buffer(window.0.surface.as_ptr()) };
    let buffer = NonNull::new(buffer).ok_or(Error::FrontBuffer)?;
    Ok(GbmBuffer {
        buffer,
        surface: Rc::clone(&window.0),
    })
}

// ---------------------------------------------------------------------------
// GBM. Each object is held by a type of this module that keeps alive what
// it is made on (GR-10).
// ---------------------------------------------------------------------------

/// `gbm_create_device`: the GBM device of the DRM node `node`, which it
/// keeps open; its refusal with the error the C library was left with.
pub(crate) fn create_device(node: DrmNode) -> Result<GbmDevice, Error> {
    // SAFETY: GR-16, the descriptor is a DRM node's, as only DrmNode::new
    // makes one; it is open, and stays open as long as the device, which
    // holds it.
    let device = unsafe { gbm_create_device(node.node.as_raw_fd()) };
    let device =
        NonNull::new(device).ok_or_else(|| Error::Device(std::io::Error::last_os_error()))?;
    Ok(GbmDevice(Rc::new(DeviceOwner {
        device,
        _node: node.node,
    })))
}

/// `gbm_surface_create`: a surface of `width` by `height` XRGB8888 pixels on
/// `device`, of buffers GL draws into and the display controller scans
/// out; its refusal as the error the C library was left with.
pub(crate) fn create_surface(
    device: &GbmDevice,
    width: u32,
    height: u32,
    format: u32,
) -> Result<GbmSurface, std::io::Error> {
    let flags = GBM_BO_USE_SCANOUT | GBM_BO_USE_RENDERING;
    let native = device.0.device.as_ptr();
    // SAFETY: GR-10, the device lives, and the surface made on it keeps it.
    let surface = unsafe { gbm_surface_create(native, width, height, format, flags) };
    let surface = NonNull::new(surface).ok_or_else(std::io::Error::last_os_error)?;
    Ok(GbmSurface(Rc::new(SurfaceOwner {
        surface,
        _device: device.clone(),
    })))
}

/// `gbm_surface_has_free_buffers`: whether a buffer of `surface` is free
/// to draw into, none held for scanout.
pub(crate) fn has_free_buffers(surface: &GbmSurface) -> bool {
    // SAFETY: GR-10, the surface lives.
    unsafe { gbm_surface_has_free_buffers(surface.0.surface.as_ptr()) != 0 }
}

/// The one format a buffer object made alone has (GR-18): ARGB8888, of
/// four bytes a pixel, as [`mapped_bytes`] counts a mapping's rows.
pub(crate) const OBJECT_FORMAT: Format = Format::Argb8888;

/// `gbm_bo_create`: a buffer object of `width` by `height` pixels of
/// [`OBJECT_FORMAT`] on `device`, linear and for scanout, made alone -- no
/// surface's --; its refusal as the error the C library was left with.
pub(crate) fn create_object(
    device: &GbmDevice,
    width: u32,
    height: u32,
) -> Result<GbmObject, std::io::Error> {
    let flags = GBM_BO_USE_SCANOUT | GBM_BO_USE_LINEAR;
    let format = OBJECT_FORMAT.fourcc();
    // SAFETY: GR-18, the device lives, and the object made on it keeps it;
    // its format is OBJECT_FORMAT, whose pixels write_mapped counts.
    let object = unsafe { gbm_bo_create(device.0.device.as_ptr(), width, height, format, flags) };
    let object = NonNull::new(object).ok_or_else(std::io::Error::last_os_error)?;
    Ok(GbmObject {
        object,
        width,
        height,
        _device: device.clone(),
    })
}

/// The bytes a mapping of `height` rows of `width` pixels of
/// [`OBJECT_FORMAT`], four bytes each, covers at `stride` bytes from one row to the next: from the first
/// row's first byte to the last row's last (GR-18). Refused as invalid
/// data where the stride is shorter than a row, the mapping holds no row,
/// or the count does not fit: no slice is made of such a mapping.
fn mapped_bytes(width: u32, height: u32, stride: u32) -> Result<usize, std::io::Error> {
    let bytes = height.checked_sub(1).and_then(|rows_above| {
        let pixel = u64::try_from(OBJECT_FORMAT.bytes_per_pixel()).ok()?;
        let row = u64::from(width).checked_mul(pixel)?;
        let bytes = u64::from(rows_above)
            .checked_mul(u64::from(stride))?
            .checked_add(row)?;
        (u64::from(stride) >= row).then_some(usize::try_from(bytes).ok()?)
    });
    bytes.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "GBM mapped {height} rows of {width} pixels {stride} bytes apart, which no slice \
                 of them covers"
            ),
        )
    })
}

/// `gbm_bo_map` of the whole of `object` for reading and writing, `write`
/// handed the mapping -- its bytes and the stride from one row to the
/// next -- and then `gbm_bo_unmap`: the two around their one use, as GR-18
/// is theirs together. Its refusal as the error the C library was left
/// with, or, where no slice covers the rows at the stride GBM gave, as
/// [`mapped_bytes`] refuses it; `write` is then not called.
pub(crate) fn write_mapped(
    object: &mut GbmObject,
    write: impl FnOnce(&mut [u8], usize),
) -> Result<(), std::io::Error> {
    /// The mapping unmade once its use ends, also by an unwinding.
    struct Mapped<'a> {
        object: &'a GbmObject,
        data: *mut c_void,
    }
    impl Drop for Mapped<'_> {
        fn drop(&mut self) {
            // SAFETY: GR-18, `data` is what gbm_bo_map gave for this
            // object, which lives, and it is unmapped once, here.
            unsafe { gbm_bo_unmap(self.object.object.as_ptr(), self.data) };
        }
    }
    let (width, height) = (object.width, object.height);
    let mut stride: u32 = 0;
    let mut data: *mut c_void = ptr::null_mut();
    // SAFETY: GR-18, the object lives and is borrowed mutably, so no other
    // mapping of it is open; the region is its whole size from its corner;
    // the out-pointers are to two locals.
    let mapping = unsafe {
        gbm_bo_map(
            object.object.as_ptr(),
            0,
            0,
            width,
            height,
            GBM_BO_TRANSFER_READ_WRITE,
            &raw mut stride,
            &raw mut data,
        )
    };
    let mapping = NonNull::new(mapping.cast::<u8>()).ok_or_else(std::io::Error::last_os_error)?;
    let mapped = Mapped { object, data };
    let bytes = mapped_bytes(width, height, stride)?;
    // SAFETY: GR-18, the mapping is open until `mapped` is dropped below,
    // after the slice's last use; it covers `bytes`, the rows at the stride
    // GBM gave, every one of them initialised, as it is mapped for reading
    // too; nothing else reaches it meanwhile, as the object is borrowed.
    let slice = unsafe { std::slice::from_raw_parts_mut(mapping.as_ptr(), bytes) };
    write(slice, usize::try_from(stride).unwrap_or(usize::MAX));
    drop(mapped);
    Ok(())
}

/// `gbm_bo_get_width`: the width of `buffer` in pixels.
pub(crate) fn buffer_width(buffer: BufferObject<'_>) -> u32 {
    // SAFETY: GR-18, the buffer lives while it is borrowed.
    unsafe { gbm_bo_get_width(buffer.object.as_ptr()) }
}

/// `gbm_bo_get_height`: the height of `buffer` in pixels.
pub(crate) fn buffer_height(buffer: BufferObject<'_>) -> u32 {
    // SAFETY: GR-18, the buffer lives while it is borrowed.
    unsafe { gbm_bo_get_height(buffer.object.as_ptr()) }
}

/// `gbm_bo_get_stride`: the bytes from one row of `buffer` to the next.
pub(crate) fn buffer_stride(buffer: BufferObject<'_>) -> u32 {
    // SAFETY: GR-18, the buffer lives while it is borrowed.
    unsafe { gbm_bo_get_stride(buffer.object.as_ptr()) }
}

/// `gbm_bo_get_fd`: `buffer` as a DMA-BUF of its own descriptor.
pub(crate) fn buffer_fd(buffer: BufferObject<'_>) -> Result<OwnedFd, Error> {
    // SAFETY: GR-18, the buffer lives while it is borrowed.
    let fd = unsafe { gbm_bo_get_fd(buffer.object.as_ptr()) };
    if fd < 0 {
        return Err(Error::Share);
    }
    // SAFETY: GR-13, a descriptor gbm_bo_get_fd returned is a new one, the
    // caller's to own and close.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// ---------------------------------------------------------------------------
// OpenGL ES 2.0's interface, which 3.0 keeps. Every function below is called
// right after its renderer or context made its context current (GR-3).
// ---------------------------------------------------------------------------

/// `glGetError`.
pub(crate) fn gl_error() -> u32 {
    // SAFETY: GR-3.
    unsafe { glGetError() }
}

/// `glGetString`, copied (GR-6).
pub(crate) fn gl_string(name: u32) -> Option<String> {
    // SAFETY: GR-3; the string is checked for null and copied (GR-6).
    let text = unsafe { glGetString(name) };
    (!text.is_null()).then(|| {
        // SAFETY: GR-6, a non-null string GL returns is NUL-terminated and
        // static.
        unsafe { CStr::from_ptr(text.cast()) }
            .to_string_lossy()
            .into_owned()
    })
}

/// `glGetIntegerv` of a single value.
pub(crate) fn gl_integer(name: u32) -> i32 {
    let mut value = 0;
    // SAFETY: GR-3; every name this crate asks has one value.
    unsafe { glGetIntegerv(name, &raw mut value) };
    value
}

/// `glGenTextures` of one texture.
pub(crate) fn create_texture() -> u32 {
    let mut name = 0;
    // SAFETY: GR-3; one name into one integer.
    unsafe { glGenTextures(1, &raw mut name) };
    name
}

/// `glDeleteTextures` of one texture (GR-8).
pub(crate) fn delete_texture(name: u32) {
    // SAFETY: GR-3, GR-8.
    unsafe { glDeleteTextures(1, &raw const name) };
}

/// `glBindTexture` at `target`, [`GL_TEXTURE_2D`] or
/// [`GL_TEXTURE_EXTERNAL_OES`]; the unit is set once, by the renderer.
pub(crate) fn bind_texture(target: u32, name: u32) {
    // SAFETY: GR-3; a target the context lacks is a GL error, not a memory
    // access.
    unsafe { glBindTexture(target, name) };
}

/// `glActiveTexture(GL_TEXTURE0)`.
pub(crate) fn first_texture_unit() {
    // SAFETY: GR-3.
    unsafe { glActiveTexture(GL_TEXTURE0) };
}

/// `glTexParameteri` on the texture bound at `target`.
pub(crate) fn texture_parameter(target: u32, name: u32, value: i32) {
    // SAFETY: GR-3; a wrong name is a GL error, not a memory access.
    unsafe { glTexParameteri(target, name, value) };
}

/// `glPixelStorei`.
fn pixel_store(name: u32, value: i32) {
    // SAFETY: GR-3.
    unsafe { glPixelStorei(name, value) };
}

/// The unpack state an upload of rows of `row_length` pixels is read by,
/// set whole: rows of whole pixels at four-byte alignment, none skipped
/// (GR-4). Whatever another upload left is overwritten.
fn unpack(row_length: u32) {
    pixel_store(GL_UNPACK_ALIGNMENT, 4);
    pixel_store(GL_UNPACK_ROW_LENGTH, signed(row_length));
    pixel_store(GL_UNPACK_SKIP_ROWS, 0);
    pixel_store(GL_UNPACK_SKIP_PIXELS, 0);
}

/// The bytes GL reads for `width` by `height` pixels at `row_length`
/// pixels a row (GR-4), or none where that does not fit a `usize`.
pub(crate) fn bytes_read(width: u32, height: u32, row_length: u32) -> Option<usize> {
    // At most (2^32 - 1)^2 + 2^32 - 1 < 2^64 pixels: only their bytes can
    // overflow.
    let pixels = u64::from(height.checked_sub(1)?) * u64::from(row_length) + u64::from(width);
    let bytes = pixels.checked_mul(u64::try_from(BYTES_PER_PIXEL).unwrap_or(u64::MAX))?;
    usize::try_from(bytes).ok()
}

/// Whether `pixels` holds every byte GL reads (GR-4).
fn covers(pixels: &[u8], width: u32, height: u32, row_length: u32) -> bool {
    row_length >= width
        && bytes_read(width, height, row_length).is_some_and(|needed| needed <= pixels.len())
}

/// A GL size as GL's signed integer.
fn signed(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// `glTexImage2D` of the bound texture, RGBA bytes, `row_length` pixels a
/// row; refused unless `pixels` covers what GL reads, by the unpack state
/// set just before (GR-4).
pub(crate) fn texture_image(width: u32, height: u32, row_length: u32, pixels: &[u8]) -> bool {
    if !covers(pixels, width, height, row_length) {
        return false;
    }
    unpack(row_length);
    // SAFETY: GR-3; GR-4, the slice covers every byte GL reads by the unpack
    // state just set.
    unsafe {
        glTexImage2D(
            GL_TEXTURE_2D,
            0,
            signed(GL_RGBA),
            signed(width),
            signed(height),
            0,
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            pixels.as_ptr().cast(),
        );
    }
    true
}

/// `glTexSubImage2D` of the bound texture, as [`texture_image`] (GR-4).
pub(crate) fn texture_sub_image(
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    row_length: u32,
    pixels: &[u8],
) -> bool {
    if !covers(pixels, width, height, row_length) {
        return false;
    }
    unpack(row_length);
    // SAFETY: GR-3; GR-4, the slice covers every byte GL reads by the unpack
    // state just set.
    unsafe {
        glTexSubImage2D(
            GL_TEXTURE_2D,
            0,
            signed(x),
            signed(y),
            signed(width),
            signed(height),
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            pixels.as_ptr().cast(),
        );
    }
    true
}

/// `glGenFramebuffers` of one framebuffer.
pub(crate) fn create_framebuffer() -> u32 {
    let mut name = 0;
    // SAFETY: GR-3; one name into one integer.
    unsafe { glGenFramebuffers(1, &raw mut name) };
    name
}

/// `glDeleteFramebuffers` of one framebuffer (GR-8).
pub(crate) fn delete_framebuffer(name: u32) {
    // SAFETY: GR-3, GR-8.
    unsafe { glDeleteFramebuffers(1, &raw const name) };
}

/// `glBindFramebuffer`; 0 is the surface's own.
pub(crate) fn bind_framebuffer(name: u32) {
    // SAFETY: GR-3.
    unsafe { glBindFramebuffer(GL_FRAMEBUFFER, name) };
}

/// `glFramebufferRenderbuffer`: `renderbuffer` as the bound framebuffer's
/// colour.
pub(crate) fn attach_renderbuffer(renderbuffer: u32) {
    // SAFETY: GR-3.
    unsafe {
        glFramebufferRenderbuffer(
            GL_FRAMEBUFFER,
            GL_COLOR_ATTACHMENT0,
            GL_RENDERBUFFER,
            renderbuffer,
        );
    };
}

/// `glCheckFramebufferStatus` of the bound framebuffer.
pub(crate) fn framebuffer_status() -> u32 {
    // SAFETY: GR-3.
    unsafe { glCheckFramebufferStatus(GL_FRAMEBUFFER) }
}

/// `glGenRenderbuffers` of one renderbuffer.
pub(crate) fn create_renderbuffer() -> u32 {
    let mut name = 0;
    // SAFETY: GR-3; one name into one integer.
    unsafe { glGenRenderbuffers(1, &raw mut name) };
    name
}

/// `glDeleteRenderbuffers` of one renderbuffer (GR-8).
pub(crate) fn delete_renderbuffer(name: u32) {
    // SAFETY: GR-3, GR-8.
    unsafe { glDeleteRenderbuffers(1, &raw const name) };
}

/// `glBindRenderbuffer`.
pub(crate) fn bind_renderbuffer(name: u32) {
    // SAFETY: GR-3.
    unsafe { glBindRenderbuffer(GL_RENDERBUFFER, name) };
}

/// `glRenderbufferStorage` of the bound renderbuffer, RGBA with eight bits
/// a channel (`GL_OES_rgb8_rgba8`).
pub(crate) fn renderbuffer_storage(width: u32, height: u32) {
    // SAFETY: GR-3.
    unsafe { glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, signed(width), signed(height)) };
}

/// `glViewport`.
pub(crate) fn viewport(width: u32, height: u32) {
    // SAFETY: GR-3.
    unsafe { glViewport(0, 0, signed(width), signed(height)) };
}

/// `glScissor`, in GL's coordinates.
pub(crate) fn scissor(x: i32, y: i32, width: i32, height: i32) {
    // SAFETY: GR-3; a negative size is a GL error, not a memory access.
    unsafe { glScissor(x, y, width, height) };
}

/// `glEnable`.
pub(crate) fn enable(capability: u32) {
    // SAFETY: GR-3.
    unsafe { glEnable(capability) };
}

/// `glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA)`: premultiplied alpha.
pub(crate) fn blend_premultiplied() {
    // SAFETY: GR-3.
    unsafe { glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA) };
}

/// `glClearColor`.
pub(crate) fn clear_colour(red: f32, green: f32, blue: f32, alpha: f32) {
    // SAFETY: GR-3.
    unsafe { glClearColor(red, green, blue, alpha) };
}

/// `glClear` of the colour buffer.
pub(crate) fn clear() {
    // SAFETY: GR-3.
    unsafe { glClear(GL_COLOR_BUFFER_BIT) };
}

/// `glCreateShader`.
pub(crate) fn create_shader(kind: u32) -> u32 {
    // SAFETY: GR-3.
    unsafe { glCreateShader(kind) }
}

/// `glShaderSource` of one source, with its length (GR-6).
pub(crate) fn shader_source(shader: u32, source: &str) {
    let (text, length) = (
        source.as_ptr().cast::<c_char>(),
        signed(u32::try_from(source.len()).unwrap_or(u32::MAX)),
    );
    // SAFETY: GR-3; GR-6, the source goes with its length, and both arrays
    // of one live on this frame for the call.
    unsafe { glShaderSource(shader, 1, &raw const text, &raw const length) };
}

/// `glCompileShader`.
pub(crate) fn compile_shader(shader: u32) {
    // SAFETY: GR-3.
    unsafe { glCompileShader(shader) };
}

/// `glGetShaderiv(GL_COMPILE_STATUS)`.
pub(crate) fn shader_compiled(shader: u32) -> bool {
    let mut value = 0;
    // SAFETY: GR-3; one value into one integer.
    unsafe { glGetShaderiv(shader, GL_COMPILE_STATUS, &raw mut value) };
    value != 0
}

/// `glGetShaderInfoLog`, the whole of it (GR-5, GR-6).
pub(crate) fn shader_log(shader: u32) -> String {
    let mut length = 0;
    // SAFETY: GR-3; one value into one integer.
    unsafe { glGetShaderiv(shader, GL_INFO_LOG_LENGTH, &raw mut length) };
    let mut log = vec![0_u8; usize::try_from(length).unwrap_or(0)];
    let mut written = 0;
    // SAFETY: GR-3; GR-5, the buffer is zero-filled at the size GL is told,
    // and the length it writes is clamped to it.
    unsafe {
        glGetShaderInfoLog(
            shader,
            signed(u32::try_from(log.len()).unwrap_or(0)),
            &raw mut written,
            log.as_mut_ptr().cast(),
        );
    };
    log.truncate(usize::try_from(written).unwrap_or(0));
    String::from_utf8_lossy(&log).into_owned()
}

/// `glDeleteShader` (GR-8).
pub(crate) fn delete_shader(shader: u32) {
    // SAFETY: GR-3, GR-8.
    unsafe { glDeleteShader(shader) };
}

/// `glCreateProgram`.
pub(crate) fn create_program() -> u32 {
    // SAFETY: GR-3.
    unsafe { glCreateProgram() }
}

/// `glAttachShader`.
pub(crate) fn attach_shader(program: u32, shader: u32) {
    // SAFETY: GR-3.
    unsafe { glAttachShader(program, shader) };
}

/// `glBindAttribLocation` (GR-6).
pub(crate) fn bind_attribute(program: u32, index: u32, name: &CStr) {
    // SAFETY: GR-3; GR-6, the name is a CStr.
    unsafe { glBindAttribLocation(program, index, name.as_ptr()) };
}

/// `glLinkProgram`.
pub(crate) fn link_program(program: u32) {
    // SAFETY: GR-3.
    unsafe { glLinkProgram(program) };
}

/// `glGetProgramiv(GL_LINK_STATUS)`.
pub(crate) fn program_linked(program: u32) -> bool {
    let mut value = 0;
    // SAFETY: GR-3; one value into one integer.
    unsafe { glGetProgramiv(program, GL_LINK_STATUS, &raw mut value) };
    value != 0
}

/// `glGetProgramInfoLog`, the whole of it (GR-5, GR-6).
pub(crate) fn program_log(program: u32) -> String {
    let mut length = 0;
    // SAFETY: GR-3; one value into one integer.
    unsafe { glGetProgramiv(program, GL_INFO_LOG_LENGTH, &raw mut length) };
    let mut log = vec![0_u8; usize::try_from(length).unwrap_or(0)];
    let mut written = 0;
    // SAFETY: GR-3; GR-5, the buffer is zero-filled at the size GL is told,
    // and the length it writes is clamped to it.
    unsafe {
        glGetProgramInfoLog(
            program,
            signed(u32::try_from(log.len()).unwrap_or(0)),
            &raw mut written,
            log.as_mut_ptr().cast(),
        );
    };
    log.truncate(usize::try_from(written).unwrap_or(0));
    String::from_utf8_lossy(&log).into_owned()
}

/// `glDeleteProgram` (GR-8).
pub(crate) fn delete_program(program: u32) {
    // SAFETY: GR-3, GR-8.
    unsafe { glDeleteProgram(program) };
}

/// `glUseProgram`.
pub(crate) fn use_program(program: u32) {
    // SAFETY: GR-3.
    unsafe { glUseProgram(program) };
}

/// `glGetUniformLocation` (GR-6).
pub(crate) fn uniform_location(program: u32, name: &CStr) -> i32 {
    // SAFETY: GR-3; GR-6, the name is a CStr.
    unsafe { glGetUniformLocation(program, name.as_ptr()) }
}

/// `glUniform1i`.
pub(crate) fn uniform_integer(location: i32, value: i32) {
    // SAFETY: GR-3.
    unsafe { glUniform1i(location, value) };
}

/// `glUniform1f`.
pub(crate) fn uniform_float(location: i32, value: f32) {
    // SAFETY: GR-3.
    unsafe { glUniform1f(location, value) };
}

/// `glUniform2f`.
pub(crate) fn uniform_pair(location: i32, first: f32, second: f32) {
    // SAFETY: GR-3.
    unsafe { glUniform2f(location, first, second) };
}

/// `glUniform4f`.
pub(crate) fn uniform_quadruple(location: i32, value: [f32; 4]) {
    // SAFETY: GR-3.
    unsafe { glUniform4f(location, value[0], value[1], value[2], value[3]) };
}

/// `glGenBuffers` of one buffer.
pub(crate) fn create_buffer() -> u32 {
    let mut name = 0;
    // SAFETY: GR-3; one name into one integer.
    unsafe { glGenBuffers(1, &raw mut name) };
    name
}

/// `glDeleteBuffers` of one buffer (GR-8).
pub(crate) fn delete_buffer(name: u32) {
    // SAFETY: GR-3, GR-8.
    unsafe { glDeleteBuffers(1, &raw const name) };
}

/// `glBindBuffer(GL_ARRAY_BUFFER)`.
pub(crate) fn bind_array_buffer(name: u32) {
    // SAFETY: GR-3.
    unsafe { glBindBuffer(GL_ARRAY_BUFFER, name) };
}

/// `glBufferData` of the bound array buffer: `data`, copied by GL.
pub(crate) fn array_buffer_data(data: &[f32]) {
    let size = isize::try_from(std::mem::size_of_val(data)).unwrap_or(0);
    // SAFETY: GR-3; GL copies `size` bytes, which are the slice's own.
    unsafe { glBufferData(GL_ARRAY_BUFFER, size, data.as_ptr().cast(), GL_STATIC_DRAW) };
}

/// `glVertexAttribPointer` of `index`: pairs of floats from the start of the
/// bound array buffer (GR-9), and `glEnableVertexAttribArray`.
pub(crate) fn vertex_pairs(index: u32) {
    // SAFETY: GR-3; GR-9, an array buffer is bound, so the pointer is an
    // offset into it, nought.
    unsafe { glVertexAttribPointer(index, 2, GL_FLOAT, GL_FALSE, 0, ptr::null()) };
}

/// `glEnableVertexAttribArray`.
pub(crate) fn enable_vertex_array(index: u32) {
    // SAFETY: GR-3, GR-9.
    unsafe { glEnableVertexAttribArray(index) };
}

/// `glDrawArrays` of the four vertices of a quad, as a strip (GR-9).
pub(crate) fn draw_quad() {
    // SAFETY: GR-3; GR-9, the four vertices are in the bound vertex buffer.
    unsafe { glDrawArrays(GL_TRIANGLE_STRIP, 0, 4) };
}

/// `glDisable`.
pub(crate) fn disable(capability: u32) {
    // SAFETY: GR-3.
    unsafe { glDisable(capability) };
}

/// `glGenVertexArrays` of one array (GR-22).
pub(crate) fn create_vertex_array() -> u32 {
    let mut name = 0;
    // SAFETY: GR-3; GR-22, a context of OpenGL ES 3.0; one name into one
    // integer.
    unsafe { glGenVertexArrays(1, &raw mut name) };
    name
}

/// `glDeleteVertexArrays` of one array (GR-8, GR-22).
pub(crate) fn delete_vertex_array(name: u32) {
    // SAFETY: GR-3, GR-8, GR-22.
    unsafe { glDeleteVertexArrays(1, &raw const name) };
}

/// `glBindVertexArray` (GR-22): nought binds none.
pub(crate) fn bind_vertex_array(name: u32) {
    // SAFETY: GR-3, GR-22.
    unsafe { glBindVertexArray(name) };
}

/// The bytes of one component of an attribute: a float's four, or one
/// byte read as a number from nought to one.
pub(crate) const fn component_bytes(float: bool) -> usize {
    if float { 4 } else { 1 }
}

/// `glVertexAttribPointer` of `index` for the bound vertex array:
/// `components` floats, or bytes read as numbers from nought to one,
/// `offset` bytes into each `stride` of the bound array buffer (GR-23).
/// Refused, and nothing called, where the attribute does not lie within
/// one stride or has no component, or more than four.
pub(crate) fn instance_pointer(
    index: u32,
    components: usize,
    float: bool,
    stride: usize,
    offset: usize,
) -> bool {
    let within = components
        .checked_mul(component_bytes(float))
        .and_then(|bytes| bytes.checked_add(offset))
        .is_some_and(|end| end <= stride);
    let (Ok(size), Ok(stride_numbers), true) = (
        i32::try_from(components),
        i32::try_from(stride),
        within && (1..=4).contains(&components),
    ) else {
        return false;
    };
    let (kind, normalised) = if float {
        (GL_FLOAT, GL_FALSE)
    } else {
        (GL_UNSIGNED_BYTE, GL_TRUE)
    };
    let offset = ptr::without_provenance(offset);
    // SAFETY: GR-3; GR-22; GR-23, an array buffer is bound, so the pointer
    // is an offset into it, which lies with the attribute's bytes within one
    // stride, checked above.
    unsafe { glVertexAttribPointer(index, size, kind, normalised, stride_numbers, offset) };
    true
}

/// `glVertexAttribDivisor(index, 1)`: the attribute read once an instance.
pub(crate) fn per_instance(index: u32) {
    // SAFETY: GR-3, GR-22.
    unsafe { glVertexAttribDivisor(index, 1) };
}

/// `glBufferData` of the bound array buffer: `data`, a stream of instances
/// for the next draw, copied by GL (GR-23).
pub(crate) fn stream_instances(data: &[u8]) {
    let size = isize::try_from(data.len()).unwrap_or(0);
    // SAFETY: GR-3; GL copies `size` bytes, which are the slice's own.
    unsafe { glBufferData(GL_ARRAY_BUFFER, size, data.as_ptr().cast(), GL_STREAM_DRAW) };
}

/// `glDrawArraysInstanced` of `count` instances, each a quad of four
/// vertices in a strip, from the bound vertex array (GR-23). Refused, and
/// nothing called, where `count` is nought or beyond what GL counts.
pub(crate) fn draw_instances(count: usize) -> bool {
    let Ok(instances @ 1..) = i32::try_from(count) else {
        return false;
    };
    // SAFETY: GR-3; GR-22; GR-23, the bound array buffer holds `count`
    // whole strides of the bound array's, streamed just before.
    unsafe { glDrawArraysInstanced(GL_TRIANGLE_STRIP, 0, 4, instances) };
    true
}

/// `glTexStorage2D` of the texture bound at `GL_TEXTURE_2D`: one level of
/// RGBA8, `width` by `height` (GR-24). Refused, and nothing called, where a
/// side is nought or beyond `GL_MAX_TEXTURE_SIZE`.
pub(crate) fn texture_storage(width: u32, height: u32) -> bool {
    let maximum = u32::try_from(gl_integer(GL_MAX_TEXTURE_SIZE)).unwrap_or(0);
    let fits = |side: u32| (1..=maximum).contains(&side);
    let (Ok(across), Ok(down), true) = (
        i32::try_from(width),
        i32::try_from(height),
        fits(width) && fits(height),
    ) else {
        return false;
    };
    // SAFETY: GR-3; GR-22; GR-24, a texture bound, of one level and a size
    // GL takes; GL allocates the storage itself.
    unsafe { glTexStorage2D(GL_TEXTURE_2D, 1, GL_RGBA8, across, down) };
    true
}

/// `glFramebufferTexture2D`: the texture `name`'s first level the colour
/// attachment of the bound framebuffer.
pub(crate) fn attach_texture(name: u32) {
    // SAFETY: GR-3.
    unsafe {
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, name, 0);
    };
}

/// That a context of `version`, its `GL_VERSION`'s major and minor, may be
/// asked whether it was reset: OpenGL ES 3.2 or newer (GR-22).
pub(crate) fn reset_query((major, minor): (u32, u32)) -> Option<ResetQuery> {
    (major > 3 || (major == 3 && minor >= 2)).then_some(ResetQuery(()))
}

/// `glGetGraphicsResetStatus`: whether the graphics unit was reset since it
/// was last asked, and whose fault it was; `GL_NO_ERROR` where it was not.
pub(crate) fn reset_status(_: ResetQuery) -> u32 {
    // SAFETY: GR-3; GR-22, a context of OpenGL ES 3.2 or newer, as the
    // query's one maker read it.
    unsafe { glGetGraphicsResetStatus() }
}

/// `GL_KHR_parallel_shader_compile`'s entry point, where the context names
/// the extension and EGL has it (GR-7).
pub(crate) fn compiler_threads(extensions: &str) -> Option<CompilerThreads> {
    if !extensions
        .split_ascii_whitespace()
        .any(|name| name == "GL_KHR_parallel_shader_compile")
    {
        return None;
    }
    let limit = proc_address("glMaxShaderCompilerThreadsKHR")?;
    // SAFETY: GR-7, a non-null address given for exactly this name, on a
    // context that advertises the extension; the type is its
    // specification's signature.
    let limit = unsafe { std::mem::transmute::<*mut c_void, CompilerThreadsLimit>(limit) };
    Some(CompilerThreads { limit })
}

impl CompilerThreads {
    /// `glMaxShaderCompilerThreadsKHR(0xFFFFFFFF)`: the driver compiles and
    /// links on as many threads as it has, and a program's status asked
    /// waits only for that program.
    pub(crate) fn unlimited(self) {
        // SAFETY: GR-3; GR-7; a number alone.
        unsafe { (self.limit)(u32::MAX) };
    }
}

/// `glReadPixels` of the bound framebuffer, RGBA bytes, into a buffer of
/// its own (GR-5); none where the size does not fit memory.
pub(crate) fn read_pixels(x: i32, y: i32, width: u32, height: u32) -> Option<Vec<u8>> {
    let length = bytes_read(width, height, width)?;
    let mut pixels = vec![0_u8; length];
    // SAFETY: GR-3; GR-5, the buffer is zero-filled at width by height RGBA
    // pixels, rows of a multiple of four bytes, as GL_PACK_ALIGNMENT's 4
    // packs them.
    unsafe {
        glReadPixels(
            x,
            y,
            signed(width),
            signed(height),
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            pixels.as_mut_ptr().cast(),
        );
    };
    Some(pixels)
}

/// `glFinish`: every command done.
pub(crate) fn finish() {
    // SAFETY: GR-3.
    unsafe { glFinish() };
}

/// `glFlush`: every command so far sent to the GPU, none waited for.
pub(crate) fn flush() {
    // SAFETY: GR-3.
    unsafe { glFlush() };
}

/// `glBindBuffer(GL_PIXEL_PACK_BUFFER)`: `name` the buffer `glReadPixels`
/// writes into, or, for nought, the process's memory again (GR-20).
pub(crate) fn bind_pack_buffer(name: u32) {
    // SAFETY: GR-3.
    unsafe { glBindBuffer(GL_PIXEL_PACK_BUFFER, name) };
}

/// `glBufferData` of the bound pack buffer: storage of `length` bytes,
/// written by a read into it. A length past `GLsizeiptr` asks for its
/// largest, which GL refuses as out of memory.
pub(crate) fn pack_buffer_storage(length: usize) {
    let size = isize::try_from(length).unwrap_or(isize::MAX);
    // SAFETY: GR-3; no data is handed over, the pointer is null and GL
    // reads nothing through it.
    unsafe { glBufferData(GL_PIXEL_PACK_BUFFER, size, ptr::null(), GL_STREAM_READ) };
}

/// `glReadPixels` of the bound framebuffer, RGBA bytes, into the bound
/// pack buffer from its start (GR-20).
pub(crate) fn read_pixels_packed(x: i32, y: i32, width: u32, height: u32) {
    // SAFETY: GR-3; GR-20, a pack buffer is bound, so the pointer is an
    // offset into it, nought, and GL writes into its storage alone.
    unsafe {
        glReadPixels(
            x,
            y,
            signed(width),
            signed(height),
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            ptr::null_mut(),
        );
    };
}

/// The first `length` bytes of the bound pack buffer, mapped, copied into a
/// buffer of their own and unmapped (GR-20): `glMapBufferRange`, then
/// `glUnmapBuffer`; none where GL maps nothing.
pub(crate) fn read_pack_buffer(length: usize) -> Option<Vec<u8>> {
    let size = isize::try_from(length).ok()?;
    // SAFETY: GR-3; GR-20, the length is the one the storage was given;
    // GR-22, a context of OpenGL ES 3.0, which maps buffers.
    let mapped = unsafe { glMapBufferRange(GL_PIXEL_PACK_BUFFER, 0, size, GL_MAP_READ_BIT) };
    let mapped = NonNull::new(mapped.cast::<u8>())?;
    // SAFETY: GR-20, GL mapped `length` readable bytes at `mapped`, which
    // stay mapped until the unmap below; they are copied before it.
    let pixels = unsafe { std::slice::from_raw_parts(mapped.as_ptr(), length) }.to_vec();
    // SAFETY: GR-3; GR-20, nothing of the mapping is held past this. A
    // mapping GL says was corrupted -- a lost GPU -- reads as false, and
    // its pixels are then the renderer's error to report.
    let whole = unsafe { glUnmapBuffer(GL_PIXEL_PACK_BUFFER) } != GL_FALSE;
    whole.then_some(pixels)
}

/// `eglCreateSync` of a fence on `display`, behind every command the
/// current context sent (GR-19).
pub(crate) fn create_fence(display: &DisplayHandle) -> Result<FenceHandle, Error> {
    let attributes: [EglAttribute; 1] = [EGL_NONE as EglAttribute];
    // SAFETY: GR-1; GR-2; GR-19, the calling thread's context is current.
    let sync = unsafe { eglCreateSync(display.0, EGL_SYNC_FENCE, attributes.as_ptr()) };
    Ok(FenceHandle {
        display: display.0,
        sync: made(sync, |code| Error::Fence { code })?,
    })
}

/// `eglClientWaitSync` of `fence` for at most `timeout`: whether it
/// signalled, or the time ran out first (`EGL_TIMEOUT_EXPIRED`).
pub(crate) fn wait_fence(fence: &FenceHandle, timeout: std::time::Duration) -> Result<bool, Error> {
    let nanoseconds = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
    // SAFETY: GR-1; GR-19, a fence of an initialised display, waited for on
    // any thread; no flag, so no context is asked of this thread.
    let waited = unsafe { eglClientWaitSync(fence.display, fence.sync, 0, nanoseconds) };
    // Its failure is EGL_FALSE, nought; either of its answers is not.
    succeeded(waited.unsigned_abs(), |code| Error::Fence { code })?;
    Ok(waited == EGL_CONDITION_SATISFIED)
}

/// `glIsProgram`: whether `name` is a program of the current context.
#[cfg(test)]
pub(crate) fn is_program(name: u32) -> bool {
    // SAFETY: GR-3; any name is asked about, none is touched.
    unsafe { glIsProgram(name) != 0 }
}

/// `glIsShader`: whether `name` is a shader of the current context.
#[cfg(test)]
pub(crate) fn is_shader(name: u32) -> bool {
    // SAFETY: GR-3; any name is asked about, none is touched.
    unsafe { glIsShader(name) != 0 }
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::os::fd::{AsFd as _, AsRawFd as _};

    use atomos_testkit::timeout::Timeout;

    use super::{
        EGL_BAD_ATTRIBUTE, GbmImportFdModifierData, ImageAttributes, ImportPlane, NativeDisplay,
        OBJECT_FORMAT, bind_pack_buffer, bytes_read, choose_configs, client_extensions,
        config_attribute, config_count, covers, create_buffer, create_context, create_fence,
        delete_buffer, device_queries, display, dmabuf_queries, flush, image_targets,
        import_request, mapped_bytes, pack_buffer_storage, pixel_store, proc_address, query_string,
        query_surface, read_pack_buffer, read_pixels_packed, terminated, texture_image,
        texture_sub_image, wait_fence, with_dmabuf_image,
    };
    use crate::khronos::{
        EGL_BUFFER_AGE_EXT, EGL_DRM_RENDER_NODE_FILE_EXT, EGL_EXTENSIONS, EGL_NONE,
        EGL_PLATFORM_SURFACELESS_MESA, EGL_RENDERABLE_TYPE, EGL_SURFACE_TYPE, GL_UNPACK_ALIGNMENT,
        GL_UNPACK_ROW_LENGTH, GL_UNPACK_SKIP_PIXELS, GL_UNPACK_SKIP_ROWS,
    };
    use crate::{Colour, Display, Error, Format, Rect, Renderer, Size};

    /// The system's allocator, counting what each thread allocates (GR-12):
    /// a test counts its own thread's allocations while others run beside it.
    struct Counting;

    thread_local! {
        /// The allocations this thread has made.
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    }

    // SAFETY: GR-12, every call is handed on to the system's allocator
    // unchanged.
    unsafe impl GlobalAlloc for Counting {
        // SAFETY: GR-12, the trait's contract, met by the system's allocator.
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // A cell of a const initialiser and no destructor is never torn
            // down, so this neither fails nor allocates.
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
            // SAFETY: GR-12, the caller's layout, handed on.
            unsafe { System.alloc(layout) }
        }

        // SAFETY: GR-12, the trait's contract, met by the system's allocator.
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            // SAFETY: GR-12, a pointer the system's allocator gave, with its
            // layout.
            unsafe { System.dealloc(pointer, layout) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    /// The allocations this thread has made so far.
    fn allocations() -> usize {
        ALLOCATIONS.with(Cell::get)
    }

    /// The surfaceless platform's display, initialised as the crate
    /// initialises it ([`Display::surfaceless`]), which learns its device
    /// at the process's first initialisation.
    fn surfaceless() -> super::DisplayHandle {
        Display::surfaceless()
            .expect("the surfaceless display")
            .inner
            .handle
            .clone()
    }

    /// No display handle is made unless EGL returned and initialised one.
    ///
    /// Verifies: GR-1
    #[test]
    fn a_platform_egl_does_not_know_gives_no_display_gr_1() {
        // GR-1: no display is made for what is no native display of a
        // platform EGL has; EGL says why, and no handle exists to misuse.
        let native = NativeDisplay {
            platform: 0x1234,
            pointer: std::ptr::null_mut(),
        };
        // EGL_BAD_PARAMETER.
        assert!(matches!(
            display(native),
            Err(Error::Display { code: 0x300C })
        ));
    }

    /// Configs are read into an array of the size EGL is told, the count it
    /// returns clamped, and an unterminated list never reaches EGL.
    ///
    /// Verifies: GR-2, GR-5
    #[test]
    fn a_surface_egl_does_not_know_is_refused_when_asked_gr_1() {
        // GR-1: EGL is asked of its own display; `EGL_NO_SURFACE` is no
        // surface, and EGL says so rather than reading one.
        let handle = surfaceless();
        // EGL_BAD_SURFACE.
        assert!(matches!(
            query_surface(&handle, None, EGL_BUFFER_AGE_EXT),
            Err(Error::Query { code: 0x300D })
        ));
    }

    #[test]
    fn a_display_s_configs_and_their_attributes_are_asked_gr_5() {
        // GR-5: the configs are read into a zero-filled array of the size
        // EGL is told, and the count clamps it.
        let handle = surfaceless();
        // Of any surface type: the surfaceless platform has no window configs,
        // and EGL asks for window ones unless told otherwise.
        let attributes = [EGL_RENDERABLE_TYPE, 4, EGL_SURFACE_TYPE, -1, EGL_NONE];
        let count = config_count(&handle, &attributes).expect("the count");
        assert!(count > 0);
        // Fewer than there are: the count EGL returns is clamped to the array.
        let configs = choose_configs(&handle, &attributes, 1).expect("the configs");
        assert_eq!(configs.len(), 1);
        let renderable = config_attribute(&handle, configs[0], EGL_RENDERABLE_TYPE);
        assert_eq!(renderable.expect("the renderable types") & 4, 4);
        // An attribute EGL has no such name for is its failure, said.
        assert!(matches!(
            config_attribute(&handle, configs[0], 0x7FFF),
            Err(Error::Config {
                code: EGL_BAD_ATTRIBUTE
            })
        ));
        assert!(matches!(
            config_count(&handle, &[EGL_RENDERABLE_TYPE, 4]),
            Err(Error::Config {
                code: EGL_BAD_ATTRIBUTE
            })
        ));
        assert!(matches!(
            choose_configs(&handle, &[EGL_RENDERABLE_TYPE, 4], 1),
            Err(Error::Config {
                code: EGL_BAD_ATTRIBUTE
            })
        ));
    }

    /// An extension's entry points are looked up only where it is advertised.
    ///
    /// Verifies: GR-7
    #[test]
    fn the_dmabuf_queries_are_looked_for_only_where_the_display_names_them_gr_7() {
        // GR-7: a display that does not advertise the extension gets no
        // entry point, whatever EGL would hand out for the name.
        assert!(dmabuf_queries("EGL_KHR_surfaceless_context").is_none());
        assert!(dmabuf_queries("EGL_EXT_image_dma_buf_import_modifiers").is_some());
    }

    /// The entry points found by name are called as their specification's
    /// signatures, and what they refuse comes back as EGL's failure.
    ///
    /// Verifies: GR-7
    #[test]
    fn a_string_egl_does_not_know_is_its_failure_with_the_code_read_back() {
        // Requirement: a failed eglQueryString is said as the failure it is,
        // never read as an empty string (an empty extension list would say
        // "lacks EGL_..." for a query that failed). Technique: partition of
        // the names into one EGL knows and one it does not. Oracle: the EGL
        // 1.5 specification, 3.3: an unknown name is EGL_BAD_PARAMETER
        // (0x300C), and EGL_EXTENSIONS of an initialised display is a list.
        let handle = surfaceless();
        assert!(matches!(
            query_string(&handle, EGL_NONE),
            Err(Error::StringQuery {
                name: EGL_NONE,
                code: 0x300C
            })
        ));
        let extensions = query_string(&handle, EGL_EXTENSIONS).expect("the extensions");
        assert!(
            extensions
                .split_ascii_whitespace()
                .any(|extension| extension == "EGL_KHR_surfaceless_context"),
            "{extensions}"
        );
    }

    #[test]
    fn a_format_the_display_does_not_import_has_its_modifiers_refused_gr_7() {
        // GR-7: the entry point is called only on a display that advertises
        // it, and what it refuses comes back as EGL's failure, said: fourcc 0
        // is no format (EGL_BAD_PARAMETER).
        let handle = surfaceless();
        let extensions = query_string(&handle, EGL_EXTENSIONS).expect("the extensions");
        let queries = dmabuf_queries(&extensions).expect("the dmabuf queries");
        assert!(matches!(
            queries.modifier_count(&handle, 0),
            Err(Error::Dmabuf { code: 0x300C })
        ));
        assert!(matches!(
            queries.modifiers(&handle, 0, 1),
            Err(Error::Dmabuf { code: 0x300C })
        ));
    }

    /// An image's attribute list without `EGL_NONE` is refused before EGL is
    /// called, what EGL refuses comes back as its code, and nothing is bound
    /// to an image that was not made.
    ///
    /// Verifies: GR-2, GR-15
    #[test]
    fn an_image_list_unterminated_or_refused_by_egl_makes_no_image_gr_2_gr_15() {
        // GR-2: a list without EGL_NONE is refused before the call; GR-15:
        // what EGL refuses -- an image of no size, of no format, of no plane
        // (EGL_BAD_PARAMETER) -- comes back as its code, and nothing is
        // bound to an image that was not made.
        let handle = surfaceless();
        let mut bound = false;
        // A pair whose value is EGL_NONE's number ends no list.
        for unterminated in [vec![0x3057, 1], vec![0x3057, EGL_NONE as isize]] {
            let unterminated = ImageAttributes {
                numbers: unterminated,
                described: std::marker::PhantomData,
            };
            assert!(matches!(
                with_dmabuf_image(&handle, &unterminated, |_| bound = true),
                Err(Error::Import {
                    code: EGL_BAD_ATTRIBUTE
                })
            ));
        }
        let empty = ImageAttributes {
            numbers: vec![EGL_NONE as isize],
            described: std::marker::PhantomData,
        };
        assert!(matches!(
            with_dmabuf_image(&handle, &empty, |_| bound = true),
            Err(Error::Import { code: 0x300C })
        ));
        assert!(!bound);
        // GR-7: GL_OES_EGL_image's entry point only where it is named.
        assert!(image_targets("GL_OES_EGL_image_external").is_none());
        assert!(image_targets("GL_OES_EGL_image").is_some());
    }

    /// Technique: boundary values of the stride against a row of four
    /// bytes a pixel, and of the counts' arithmetic. Oracle: GR-18 -- the
    /// slice a mapping is handed on as ends at the last row's last byte,
    /// at the stride GBM gave; none is handed on where the stride is
    /// shorter than a row, the mapping has no row, or the count overflows.
    ///
    /// Verifies: GR-18
    #[test]
    fn an_object_is_made_in_the_one_format_its_mapping_counts_gr_18() {
        // GR-18: ARGB8888 alone, four bytes a pixel -- a pixel of one row
        // is a mapping of four bytes, at any stride that holds it.
        assert_eq!(OBJECT_FORMAT, Format::Argb8888);
        assert_eq!(OBJECT_FORMAT.fourcc(), u32::from_le_bytes(*b"AR24"));
        assert_eq!(OBJECT_FORMAT.bytes_per_pixel(), 4);
        assert_eq!(mapped_bytes(1, 1, 4).ok(), Some(4));
        assert_eq!(mapped_bytes(1, 2, 4).ok(), Some(8));
        assert!(mapped_bytes(1, 2, 3).is_err(), "a stride short of a pixel");
    }

    /// Technique: boundary values of the stride against a row of four
    /// bytes a pixel, and of the counts' arithmetic. Oracle: GR-18 -- the
    /// slice a mapping is handed on as ends at the last row's last byte,
    /// at the stride GBM gave; none is handed on where the stride is
    /// shorter than a row, the mapping has no row, or the count overflows.
    ///
    /// Verifies: GR-18
    #[test]
    fn a_mapping_is_handed_on_as_exactly_its_rows_at_their_stride_gr_18() {
        let bytes = |width, height, stride| mapped_bytes(width, height, stride).ok();
        // 64 by 64 at the plane's own stride, and at a wider one: the last
        // row's padding is not the mapping's.
        assert_eq!(bytes(64, 64, 256), Some(64 * 256));
        assert_eq!(bytes(64, 64, 512), Some(63 * 512 + 256));
        assert_eq!(bytes(64, 1, 4096), Some(256));
        assert_eq!(bytes(0, 1, 0), Some(0), "an empty row is a row");
        // A stride a byte short of a row hands on nothing, nor does a
        // mapping of no row, nor a row of u32::MAX pixels, which no stride
        // of u32 holds.
        assert_eq!(bytes(64, 64, 255), None);
        assert_eq!(bytes(64, 0, 256), None);
        assert_eq!(bytes(u32::MAX, 2, u32::MAX), None);
        let refused = mapped_bytes(64, 64, 255).expect_err("short of a row");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            refused.to_string(),
            "GBM mapped 64 rows of 64 pixels 255 bytes apart, which no slice of them covers"
        );
    }

    /// Technique: equivalence partitions of a buffer's planes -- none,
    /// one, four, five -- and boundary values of a stride and an offset
    /// against C's `int`. Oracle: GR-21 -- the request names as many
    /// descriptors as it carries, each plane's numbers in its place, the
    /// slots past them nought, and none is made of a buffer GBM's
    /// structure cannot describe.
    ///
    /// Verifies: GR-21
    #[test]
    fn an_import_request_names_each_plane_and_no_other_gr_21() {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        let plane = |stride, offset| ImportPlane {
            fd: null.as_fd(),
            stride,
            offset,
        };
        let described = (1920, 1080, u32::from_le_bytes(*b"NV12"), 7);
        let request =
            import_request(described, &[plane(2048, 0), plane(2048, 2048 * 1088)]).expect("two");
        let fd = null.as_raw_fd();
        assert_eq!(
            request,
            GbmImportFdModifierData {
                width: 1920,
                height: 1080,
                format: u32::from_le_bytes(*b"NV12"),
                num_fds: 2,
                fds: [fd, fd, 0, 0],
                strides: [2048, 2048, 0, 0],
                offsets: [0, 2048 * 1088, 0, 0],
                modifier: 7,
            }
        );
        assert_eq!(
            import_request(described, &[plane(1, 0); 4])
                .expect("four")
                .num_fds,
            4
        );
        for refused in [
            import_request(described, &[]),
            import_request(described, &[plane(1, 0); 5]),
            import_request(described, &[plane(u32::MAX, 0)]),
            import_request(described, &[plane(4, 1 << 31)]),
        ] {
            let refused = refused.expect_err("no request");
            assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        }
        assert!(import_request(described, &[plane(i32::MAX.cast_unsigned(), 0)]).is_ok());
    }

    /// A slice shorter than what GL reads is refused before the call.
    ///
    /// Verifies: GR-4
    #[test]
    fn short_pixels_never_reach_gl_gr_4() {
        // GR-4: refused before the call, so no context is even needed.
        assert!(!texture_image(2, 2, 2, &[0; 15]));
        assert!(!texture_sub_image(0, 0, 2, 2, 3, &[0; 19]));
    }

    /// A list that does not end with `EGL_NONE` is refused before EGL is
    /// called.
    ///
    /// Verifies: GR-2
    #[test]
    fn an_attribute_list_without_its_end_is_refused_gr_2() {
        // GR-2: the list that does not end with EGL_NONE never reaches EGL.
        let failed = |code| Error::Context { code };
        for unterminated in [&[][..], &[0x3040, 4]] {
            assert!(matches!(
                terminated(unterminated, failed),
                Err(Error::Context {
                    code: EGL_BAD_ATTRIBUTE
                })
            ));
            assert!(matches!(
                create_context(&surfaceless(), None, unterminated),
                Err(Error::Context {
                    code: EGL_BAD_ATTRIBUTE
                })
            ));
        }
        assert!(terminated(&[0x3040, 4, EGL_NONE], failed).is_ok());
    }

    /// The bytes GL reads are counted with checked arithmetic, and a slice
    /// one byte short of them is refused.
    ///
    /// Verifies: GR-4
    #[test]
    fn pixels_short_of_what_gl_reads_are_refused_gr_4() {
        // GR-4: two rows of two pixels, at a row length of three pixels: GL
        // reads one whole row and the second's first two pixels.
        assert_eq!(bytes_read(2, 2, 3), Some(12 + 8));
        assert!(covers(&[0; 20], 2, 2, 3));
        assert!(!covers(&[0; 19], 2, 2, 3));
        // A row length shorter than the width would make rows overlap.
        assert!(!covers(&[0; 64], 4, 1, 3));
        // No rows, and a size that does not fit, are no reads at all.
        assert_eq!(bytes_read(1, 0, 1), None);
        assert_eq!(bytes_read(u32::MAX, u32::MAX, u32::MAX), None);
    }

    /// A null address is no function, and a name that is no C string never
    /// reaches EGL.
    ///
    /// Verifies: GR-6, GR-7
    #[test]
    fn an_entry_point_egl_does_not_have_is_none_gr_7() {
        // GR-7: no address, no function.
        assert!(proc_address("eglAtomosHasNoSuchEntryPoint").is_none());
        // GR-6: a name with a NUL inside it never reaches EGL.
        assert!(proc_address("eglQueryString\0").is_none());
        assert!(proc_address("eglQueryString").is_some());
    }

    /// EGL answers through the foreign declarations as egl.h gives them.
    ///
    /// Verifies: GR-11
    #[test]
    fn egl_s_strings_are_read_through_the_declared_signatures_gr_11() {
        // GR-11: a declaration that differed from egl.h would hand EGL the
        // wrong arguments, and no extension string would come back.
        let extensions = query_string(&surfaceless(), EGL_EXTENSIONS).expect("the extensions");
        assert!(
            extensions.contains("EGL_KHR_surfaceless_context"),
            "{extensions}"
        );
    }

    /// Set in the run of its own a test that needs the surfaceless
    /// display's first initialisation in its process makes of itself.
    const FIRST_INITIALISATION: &str = "ATOMOS_GRAPHICS_FIRST_INITIALISATION";

    /// Verifies: GR-6, GR-7, GR-11, GR-21. Technique: partition. Oracle: specification.
    ///
    /// A display's device is asked through `EGL_EXT_device_query`'s two
    /// entry points, found only where the client extensions advertise
    /// them, and its strings are copied or refused with EGL's code. The
    /// partitions: extensions that advertise the query and ones that do
    /// not; a string the device has, one it does not know, and the render
    /// node's. The specification: `EGL_EXT_device_query` (Khronos), a name
    /// the device does not know being `EGL_BAD_PARAMETER` and null, and
    /// GR-11's declarations as eglext.h gives them, without which no string
    /// would come back.
    ///
    /// The questions are asked in a run of this test binary of its own,
    /// of the surfaceless display's first initialisation there: Mesa
    /// (25.0.7) forgets the display's device when it is had and initialised
    /// again in a process, as every other test of this binary does.
    #[test]
    fn a_display_s_device_is_asked_only_through_advertised_entry_points_gr_21() {
        if std::env::var_os(FIRST_INITIALISATION).is_none() {
            let run = atomos_testkit::run::Run::new(std::env::current_exe().expect("this test"))
                .args([
                    "--exact",
                    "raw::tests::a_display_s_device_is_asked_only_through_advertised_entry_points_gr_21",
                    "--test-threads=1",
                ])
                .env(FIRST_INITIALISATION, "1")
                .timeout(Timeout::Start)
                .output()
                .expect("the run of its own");
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            );
            assert!(run.status.success(), "{said}");
            assert!(said.contains("test result: ok. 1 passed"), "{said}");
            return;
        }
        let client = client_extensions().expect("EGL 1.5's client extensions");
        // GR-7: no entry point where nothing advertises it.
        assert!(device_queries("EGL_EXT_platform_base EGL_EXT_device_queries").is_none());
        let queries = device_queries(&client).expect("Mesa's EGL_EXT_device_query");
        let handle = surfaceless();
        let device = queries.device(&handle).expect("the display's device");
        let extensions = queries
            .string(device, EGL_EXTENSIONS)
            .expect("the device's extensions");
        let extensions = String::from_utf8(extensions).expect("ASCII");
        // Mesa's software device, or a DRM device.
        assert!(
            extensions.contains("EGL_MESA_device_software")
                || extensions.contains("EGL_EXT_device_drm"),
            "{extensions}"
        );
        // EGL_BAD_PARAMETER: no string of that name.
        assert_eq!(queries.string(device, 0x1234), Err(0x300C));
        // A render node's file, or -- Mesa's software device -- none, and
        // no error.
        let node = queries.string(device, EGL_DRM_RENDER_NODE_FILE_EXT);
        assert!(
            node.as_ref()
                .is_ok_and(|node| node.starts_with(b"/dev/dri/renderD"))
                || (node == Err(0x3000) && extensions.contains("EGL_MESA_device_software")),
            "{node:?} {extensions}"
        );
    }

    /// An upload reads its slice by the unpack state it set itself, whatever
    /// another left.
    ///
    /// Verifies: GR-4
    #[test]
    fn an_upload_sets_the_unpack_state_it_is_read_by_gr_4() {
        // GR-4: whatever unpack state the context was left in -- a row
        // length, skipped rows and pixels, an alignment of eight -- the
        // upload sets its own, so GL reads the slice it was handed and no
        // byte past it. Two rows of a stride of three pixels, the third of
        // each never read.
        let mut renderer =
            Renderer::new(&Display::surfaceless().expect("the display")).expect("a renderer");
        let size = Size {
            width: 2,
            height: 2,
        };
        let mut output = renderer.offscreen(size).expect("an output");
        let red = [255, 0, 0, 255];
        let pixels: Vec<u8> = [red, red, [9; 4], red, red, [9; 4]].concat();
        renderer.context.current(None).expect("current");
        let unpacked = || {
            pixel_store(GL_UNPACK_ROW_LENGTH, 1000);
            pixel_store(GL_UNPACK_SKIP_ROWS, 5);
            pixel_store(GL_UNPACK_SKIP_PIXELS, 7);
            pixel_store(GL_UNPACK_ALIGNMENT, 8);
        };
        unpacked();
        let texture = renderer
            .upload(Format::Abgr8888, size, 12, &pixels)
            .expect("the texture");
        unpacked();
        renderer
            .update(&texture, Rect::of(size), 12, &pixels)
            .expect("the update");
        let mut frame = renderer.frame(&mut output).expect("a frame");
        frame.draw(
            &texture,
            Rect::of(size),
            Rect::of(size),
            1.0,
            &[Rect::of(size)],
        );
        frame.finish().expect("the frame");
        let drawn = renderer.read(&output, Rect::of(size)).expect("the pixels");
        assert_eq!(drawn, red.repeat(4));
    }

    /// A fence of the renderer's context signals for a thread that has no
    /// context, and goes there.
    ///
    /// Verifies: GR-19
    #[test]
    fn a_fence_made_on_the_renderer_s_thread_is_waited_for_on_another_gr_19() {
        let display = Display::surfaceless().expect("the display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let size = Size {
            width: 8,
            height: 8,
        };
        let mut output = renderer.offscreen(size).expect("an output");
        let mut frame = renderer.frame(&mut output).expect("a frame");
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        frame.finish().expect("the frame");
        // The renderer's context is current on this thread.
        let fence = create_fence(&display.inner.handle).expect("a fence");
        flush();
        let waited = std::thread::spawn(move || {
            let waited = wait_fence(&fence, Timeout::Answer.duration());
            // Destroyed on this thread, its wait ended.
            drop(fence);
            waited
        })
        .join()
        .expect("the waiting thread");
        assert!(matches!(waited, Ok(true)), "{waited:?}");
    }

    /// Verifies: GR-20
    #[test]
    fn a_pack_buffer_is_read_whole_and_holds_what_the_frame_drew_gr_20() {
        let display = Display::surfaceless().expect("the display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let size = Size {
            width: 3,
            height: 2,
        };
        let mut output = renderer.offscreen(size).expect("an output");
        let mut frame = renderer.frame(&mut output).expect("a frame");
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        let red = Colour {
            red: 1.0,
            green: 0.0,
            blue: 0.0,
            alpha: 1.0,
        };
        let corner = Rect {
            x: 2,
            y: 1,
            width: 1,
            height: 1,
        };
        frame.fill(corner, red, &[Rect::of(size)]);
        frame.finish().expect("the frame");
        let drawn = renderer.read(&output, Rect::of(size)).expect("the pixels");
        let length = bytes_read(3, 2, 3).expect("a length");
        let buffer = create_buffer();
        bind_pack_buffer(buffer);
        pack_buffer_storage(length);
        read_pixels_packed(0, 0, 3, 2);
        assert_eq!(read_pack_buffer(length).as_deref(), Some(drawn.as_slice()));
        assert_eq!(&drawn[5 * 4..], [255, 0, 0, 255]);
        // Read twice: each mapping is its own, and unmapped again.
        assert_eq!(read_pack_buffer(length), Some(drawn));
        bind_pack_buffer(0);
        delete_buffer(buffer);
        assert_eq!(super::gl_error(), crate::khronos::GL_NO_ERROR);
    }

    /// The counting allocator hands an allocation on and counts it once.
    ///
    /// Verifies: GR-12
    #[test]
    fn a_warm_frame_allocates_nothing_gr_12() {
        // Desktop quality FL-11. GR-12: the counting allocator hands every
        // call on, and counts: one box is one allocation.
        let before = allocations();
        drop(std::hint::black_box(Box::new(1_u8)));
        assert_eq!(allocations() - before, 1);
        let mut renderer =
            Renderer::new(&Display::surfaceless().expect("the display")).expect("a renderer");
        let size = Size {
            width: 64,
            height: 64,
        };
        let mut output = renderer.offscreen(size).expect("an output");
        let texture = renderer
            .upload(
                Format::Argb8888,
                Size {
                    width: 16,
                    height: 16,
                },
                64,
                &[128; 1024],
            )
            .expect("a texture");
        let damage = [Rect::of(size)];
        let mut draw = |renderer: &mut Renderer| {
            let mut frame = renderer.frame(&mut output).expect("a frame");
            frame.clear(Colour::BLACK, &damage);
            for corner in 0..4 {
                let at = Rect {
                    x: corner * 16,
                    y: corner * 8,
                    width: 16,
                    height: 16,
                };
                frame.draw(&texture, Rect::of(texture.size()), at, 1.0, &damage);
                frame.fill(at, Colour::TRANSPARENT, &damage);
            }
            frame.finish().expect("the frame");
        };
        for _ in 0..20 {
            draw(&mut renderer);
        }
        let before = allocations();
        for _ in 0..100 {
            draw(&mut renderer);
        }
        assert_eq!(allocations() - before, 0, "allocations in 100 warm frames");
    }
}
