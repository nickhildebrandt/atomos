// SPDX-License-Identifier: Apache-2.0

//! The numbers of the Khronos headers this crate uses -- EGL's, OpenGL
//! ES's and GBM's -- each as its header defines it, for the foreign calls
//! of [`raw`](crate::raw) and the safe code that hands them over. Numbers
//! alone: nothing here calls into Mesa.

/// `EGL_NONE`, the end of an attribute list.
pub(crate) const EGL_NONE: i32 = 0x3038;
/// `EGL_EXTENSIONS`, for [`query_string`].
pub(crate) const EGL_EXTENSIONS: i32 = 0x3055;
/// `EGL_PLATFORM_SURFACELESS_MESA`.
pub(crate) const EGL_PLATFORM_SURFACELESS_MESA: u32 = 0x31DD;
/// `EGL_DEVICE_EXT`, the attribute of a display that is its device
/// (`EGL_EXT_device_query`).
pub(crate) const EGL_DEVICE_EXT: i32 = 0x322C;
/// `EGL_DRM_DEVICE_FILE_EXT`, a DRM device's primary node's file
/// (`EGL_EXT_device_drm`).
pub(crate) const EGL_DRM_DEVICE_FILE_EXT: i32 = 0x3233;
/// `EGL_DRM_RENDER_NODE_FILE_EXT`, a DRM device's render node's file
/// (`EGL_EXT_device_drm_render_node`).
pub(crate) const EGL_DRM_RENDER_NODE_FILE_EXT: i32 = 0x3377;
/// `EGL_PLATFORM_GBM_KHR`.
pub(crate) const EGL_PLATFORM_GBM_KHR: u32 = 0x31D7;
/// `EGL_RENDERABLE_TYPE`.
pub(crate) const EGL_RENDERABLE_TYPE: i32 = 0x3040;
/// `EGL_SURFACE_TYPE`.
pub(crate) const EGL_SURFACE_TYPE: i32 = 0x3033;
/// `EGL_WINDOW_BIT`.
pub(crate) const EGL_WINDOW_BIT: i32 = 0x0004;
/// `EGL_RED_SIZE`.
pub(crate) const EGL_RED_SIZE: i32 = 0x3024;
/// `EGL_GREEN_SIZE`.
pub(crate) const EGL_GREEN_SIZE: i32 = 0x3023;
/// `EGL_BLUE_SIZE`.
pub(crate) const EGL_BLUE_SIZE: i32 = 0x3022;
/// `EGL_NATIVE_VISUAL_ID`: for a GBM display, the GBM format of a config.
pub(crate) const EGL_NATIVE_VISUAL_ID: i32 = 0x302E;
/// `EGL_CONTEXT_MAJOR_VERSION`.
pub(crate) const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
/// `EGL_OPENGL_ES_API`.
pub(crate) const EGL_OPENGL_ES_API: u32 = 0x30A0;
/// `EGL_LINUX_DMA_BUF_EXT`, the target an image of DMA-BUFs is made for.
pub(crate) const EGL_LINUX_DMA_BUF_EXT: u32 = 0x3270;
/// `EGL_WIDTH`.
pub(crate) const EGL_WIDTH: i32 = 0x3057;
/// `EGL_HEIGHT`.
pub(crate) const EGL_HEIGHT: i32 = 0x3056;
/// `EGL_LINUX_DRM_FOURCC_EXT`.
pub(crate) const EGL_LINUX_DRM_FOURCC_EXT: i32 = 0x3271;
/// Each plane's descriptor, offset, pitch and modifier's low and high
/// halves: `EGL_DMA_BUF_PLANE<n>_FD_EXT`, `_OFFSET_EXT` and `_PITCH_EXT`
/// (`EGL_EXT_image_dma_buf_import`, the fourth plane's from
/// `EGL_EXT_image_dma_buf_import_modifiers`), `_MODIFIER_LO_EXT` and
/// `_MODIFIER_HI_EXT` (`EGL_EXT_image_dma_buf_import_modifiers`).
pub(crate) const DMABUF_PLANE_ATTRIBUTES: [[i32; 5]; 4] = [
    [0x3272, 0x3273, 0x3274, 0x3443, 0x3444],
    [0x3275, 0x3276, 0x3277, 0x3445, 0x3446],
    [0x3278, 0x3279, 0x327A, 0x3447, 0x3448],
    [0x3440, 0x3441, 0x3442, 0x3449, 0x344A],
];
/// `EGL_BUFFER_AGE_EXT` (`EGL_EXT_buffer_age`), for [`query_surface`].
pub(crate) const EGL_BUFFER_AGE_EXT: i32 = 0x313D;

/// `GL_NO_ERROR`.
pub(crate) const GL_NO_ERROR: u32 = 0;
/// `GL_EXTENSIONS`, for [`gl_string`].
pub(crate) const GL_EXTENSIONS: u32 = 0x1F03;
/// `GL_RENDERER`, for [`gl_string`].
pub(crate) const GL_RENDERER: u32 = 0x1F01;
/// `GL_MAX_TEXTURE_SIZE`.
pub(crate) const GL_MAX_TEXTURE_SIZE: u32 = 0x0D33;
/// `GL_MAX_RENDERBUFFER_SIZE`.
pub(crate) const GL_MAX_RENDERBUFFER_SIZE: u32 = 0x84E8;
/// `GL_ARRAY_BUFFER_BINDING`, which a test asks (GR-9).
#[cfg(test)]
pub(crate) const GL_ARRAY_BUFFER_BINDING: u32 = 0x8894;
/// `GL_TEXTURE_MIN_FILTER`.
pub(crate) const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
/// `GL_TEXTURE_MAG_FILTER`.
pub(crate) const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
/// `GL_TEXTURE_WRAP_S`.
pub(crate) const GL_TEXTURE_WRAP_S: u32 = 0x2802;
/// `GL_TEXTURE_WRAP_T`.
pub(crate) const GL_TEXTURE_WRAP_T: u32 = 0x2803;
/// `GL_LINEAR`.
pub(crate) const GL_LINEAR: i32 = 0x2601;
/// `GL_CLAMP_TO_EDGE`.
pub(crate) const GL_CLAMP_TO_EDGE: i32 = 0x812F;
/// `GL_UNPACK_ROW_LENGTH_EXT` (`GL_EXT_unpack_subimage`).
pub(crate) const GL_UNPACK_ROW_LENGTH: u32 = 0x0CF2;
/// `GL_UNPACK_SKIP_ROWS_EXT` (`GL_EXT_unpack_subimage`).
pub(crate) const GL_UNPACK_SKIP_ROWS: u32 = 0x0CF3;
/// `GL_UNPACK_SKIP_PIXELS_EXT` (`GL_EXT_unpack_subimage`).
pub(crate) const GL_UNPACK_SKIP_PIXELS: u32 = 0x0CF4;
/// `GL_UNPACK_ALIGNMENT`.
pub(crate) const GL_UNPACK_ALIGNMENT: u32 = 0x0CF5;
/// `GL_FRAMEBUFFER_COMPLETE`.
pub(crate) const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8CD5;
/// `GL_SCISSOR_TEST`.
pub(crate) const GL_SCISSOR_TEST: u32 = 0x0C11;
/// `GL_BLEND`.
pub(crate) const GL_BLEND: u32 = 0x0BE2;
/// `GL_VERTEX_SHADER`.
pub(crate) const GL_VERTEX_SHADER: u32 = 0x8B31;
/// `GL_FRAGMENT_SHADER`.
pub(crate) const GL_FRAGMENT_SHADER: u32 = 0x8B30;

/// `GL_TEXTURE_2D`: a texture sampled by `sampler2D`.
pub(crate) const GL_TEXTURE_2D: u32 = 0x0DE1;
/// `GL_TEXTURE_EXTERNAL_OES` (`GL_OES_EGL_image_external`): a texture of an
/// image only the driver knows how to sample, by `samplerExternalOES`.
pub(crate) const GL_TEXTURE_EXTERNAL_OES: u32 = 0x8D65;
/// `GL_TEXTURE0`: the first texture unit, which every program samples from.
pub(crate) const GL_TEXTURE0: u32 = 0x84C0;
/// `GL_RGBA`: red, green, blue and alpha, the layout pixels are uploaded and read in.
pub(crate) const GL_RGBA: u32 = 0x1908;
/// `GL_RGBA8`: eight bits a channel of RGBA, a texture's and a renderbuffer's storage.
pub(crate) const GL_RGBA8: u32 = 0x8058;
/// `GL_UNSIGNED_BYTE`: a channel as one byte, of a pixel or an attribute.
pub(crate) const GL_UNSIGNED_BYTE: u32 = 0x1401;
/// `GL_FRAMEBUFFER`: the framebuffer bound to draw into and read from.
pub(crate) const GL_FRAMEBUFFER: u32 = 0x8D40;
/// `GL_RENDERBUFFER`: the renderbuffer an offscreen target stores its pixels in.
pub(crate) const GL_RENDERBUFFER: u32 = 0x8D41;
/// `GL_COLOR_ATTACHMENT0`: the first colour attachment of a framebuffer.
pub(crate) const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
/// `GL_COLOR_BUFFER_BIT`: the colour buffer, which a clear sets.
pub(crate) const GL_COLOR_BUFFER_BIT: u32 = 0x0000_4000;
/// `GL_ONE`: a blend factor of one: a source premultiplied.
pub(crate) const GL_ONE: u32 = 1;
/// `GL_ONE_MINUS_SRC_ALPHA`: a blend factor of one less the source's alpha: what shows through.
pub(crate) const GL_ONE_MINUS_SRC_ALPHA: u32 = 0x0303;
/// `GL_COMPILE_STATUS`: whether a shader compiled.
pub(crate) const GL_COMPILE_STATUS: u32 = 0x8B81;
/// `GL_LINK_STATUS`: whether a program linked.
pub(crate) const GL_LINK_STATUS: u32 = 0x8B82;
/// `GL_INFO_LOG_LENGTH`: the length of a shader's or a program's log.
pub(crate) const GL_INFO_LOG_LENGTH: u32 = 0x8B84;
/// `GL_ARRAY_BUFFER`: the buffer vertex attributes are read from.
pub(crate) const GL_ARRAY_BUFFER: u32 = 0x8892;
/// `GL_STATIC_DRAW`: a buffer written once and drawn from often.
pub(crate) const GL_STATIC_DRAW: u32 = 0x88E4;
/// `GL_FLOAT`: a component as a 32-bit float.
pub(crate) const GL_FLOAT: u32 = 0x1406;
/// `GL_TRIANGLE_STRIP`: a strip of triangles, four vertices a quad.
pub(crate) const GL_TRIANGLE_STRIP: u32 = 0x0005;
/// `GL_FALSE`: false, as GL's booleans say it.
pub(crate) const GL_FALSE: u8 = 0;

/// `EGL_OPENGL_ES3_BIT` (`EGL_KHR_create_context`, core in EGL 1.5): a
/// config that makes OpenGL ES 3 contexts.
pub(crate) const EGL_OPENGL_ES3_BIT: i32 = 0x0040;
/// `EGL_OPENGL_ES2_BIT`: a config that makes OpenGL ES 2 contexts, which
/// is asked only to say that a display has no 3.
pub(crate) const EGL_OPENGL_ES2_BIT: i32 = 0x0004;
/// `EGL_CONTEXT_OPENGL_RESET_NOTIFICATION_STRATEGY_EXT`
/// (`EGL_EXT_create_context_robustness`).
pub(crate) const EGL_CONTEXT_RESET_NOTIFICATION_STRATEGY: i32 = 0x3138;
/// `EGL_LOSE_CONTEXT_ON_RESET_EXT`: a reset of the graphics unit is told to
/// the context, which is lost with it.
pub(crate) const EGL_LOSE_CONTEXT_ON_RESET: i32 = 0x31BF;
/// `GL_STREAM_DRAW`: a buffer written once a draw and read once.
pub(crate) const GL_STREAM_DRAW: u32 = 0x88E0;
/// `GL_TRUE`: an attribute's bytes read as numbers from nought to one.
pub(crate) const GL_TRUE: u8 = 1;
/// A reset of the graphics unit this context caused
/// (`glGetGraphicsResetStatus`; `GL_NO_ERROR` where there was none).
pub(crate) const GL_GUILTY_CONTEXT_RESET: u32 = 0x8253;
/// A reset this context did not cause.
pub(crate) const GL_INNOCENT_CONTEXT_RESET: u32 = 0x8254;
/// A reset whose cause is not known.
pub(crate) const GL_UNKNOWN_CONTEXT_RESET: u32 = 0x8255;
/// `GL_MAX_VERTEX_ATTRIBS`: how many attributes a vertex shader reads.
pub(crate) const GL_MAX_VERTEX_ATTRIBS: u32 = 0x8869;

/// The bytes of one pixel of every format this crate uploads or reads.
pub(crate) const BYTES_PER_PIXEL: usize = 4;

/// `GL_PIXEL_PACK_BUFFER`: the buffer `glReadPixels` writes into while one
/// is bound (GR-20).
pub(crate) const GL_PIXEL_PACK_BUFFER: u32 = 0x88EB;
/// `GL_STREAM_READ`: storage written once by GL and read once back.
pub(crate) const GL_STREAM_READ: u32 = 0x88E1;
/// `GL_MAP_READ_BIT`: a mapping read, never written.
pub(crate) const GL_MAP_READ_BIT: u32 = 0x0001;
/// `GL_VERSION`: the context's version, as a string.
pub(crate) const GL_VERSION: u32 = 0x1F02;
/// `EGL_SYNC_FENCE`: a sync that signals once every command before it is
/// done.
pub(crate) const EGL_SYNC_FENCE: u32 = 0x30F9;
/// `EGL_CONDITION_SATISFIED`: a wait that ended with its fence signalled.
pub(crate) const EGL_CONDITION_SATISFIED: i32 = 0x30F6;
