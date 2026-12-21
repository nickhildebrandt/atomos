// SPDX-License-Identifier: Apache-2.0

//! The GLES 2 renderer: a context on a display, the textures client pixels
//! are uploaded into, the targets a frame is drawn into, and the frame.
//!
//! A frame draws only where it is damaged: every call takes the damage and
//! draws once per rectangle of it, cut by GL's scissor, so a frame in which
//! one pixel changed touches that pixel. Once the renderer is set up a
//! frame allocates nothing (desktop-quality FL-11): its programs, vertex
//! buffer and uniforms are made once, and a draw only sets numbers.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::display::{Display, Inner};
use crate::error::{Error, Operation};
use crate::format::Format;
use crate::gbm::Window;
use crate::geometry::{Colour, Rect, Size};
use crate::raw;
use crate::revision::{self, Changed, Revisions};
use crate::shader;
use crate::upload::check_upload;

/// The attribute index of the vertex shader's `corner`.
const CORNER: u32 = 0;

/// The corners of the unit square, as a triangle strip draws a quad.
const UNIT_SQUARE: [f32; 8] = [0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0, 1.0];

/// `DRM_FORMAT_MOD_INVALID`: a format imported with the modifier its
/// creator chose, not named.
pub const IMPLICIT_MODIFIER: u64 = 0x00ff_ffff_ffff_ffff;

/// A context on a display, current on this thread whenever a value that
/// holds it calls GL (GR-3), and destroyed with the last of them.
#[derive(Debug)]
pub(crate) struct Context {
    display: Rc<Inner>,
    handle: raw::ContextHandle,
    /// A kept context that could not be made current again -- bound to
    /// another thread, or lost with the GPU: it is neither kept again nor
    /// destroyed (GR-14), but left.
    poisoned: Cell<bool>,
}

impl Context {
    /// The context `handle` of `display`, for a renderer.
    fn of(display: &Display, handle: raw::ContextHandle) -> Self {
        Self {
            display: Rc::clone(&display.inner),
            handle,
            poisoned: Cell::new(false),
        }
    }

    /// A context of `display` made current: a kept one where one comes
    /// current again, each that does not left behind, else a new one.
    fn current_on(display: &Display) -> Result<Rc<Self>, Error> {
        while let Some(handle) = kept(&display.inner.handle) {
            let context = Self::of(display, handle);
            if context.current(None).is_ok() {
                return Ok(Rc::new(context));
            }
            context.poisoned.set(true);
        }
        let attributes = [raw::EGL_CONTEXT_MAJOR_VERSION, 2, raw::EGL_NONE];
        let config = display.inner.config;
        let context = Self::of(
            display,
            raw::create_context(&display.inner.handle, config, &attributes)?,
        );
        context.current(None)?;
        Ok(Rc::new(context))
    }

    /// Makes the context current on this thread, drawing into `surface`
    /// where there is one (GR-3).
    pub(crate) fn current(&self, surface: Option<&raw::SurfaceHandle>) -> Result<(), Error> {
        raw::make_current(&self.display.handle, surface, &self.handle)
    }

    /// The display the context is on.
    pub(crate) fn display(&self) -> &Inner {
        &self.display
    }

    /// Whether the context is the one current on this thread.
    pub(crate) fn is_current(&self) -> bool {
        raw::is_current_context(&self.handle)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // GR-1: released first, so that what becomes of it happens now
        // rather than once something else is made current -- by then its
        // display, and the GBM device under it, may be gone. Then kept for
        // the next renderer, or destroyed, as its display does (GR-14); a
        // poisoned one is left as it is.
        if self.poisoned.get() {
            return;
        }
        if self.is_current() {
            raw::release(&self.display.handle);
        }
        (self.display.retire)(&self.display.handle, &self.handle);
    }
}

/// Every error flag of the current context read and so cleared: a kept
/// context's, should its last renderer have left one unread, are not the
/// next renderer's. GL keeps a flag for each kind of error, a handful.
fn errors_cleared() {
    for _ in 0..16 {
        if raw::gl_error() == raw::GL_NO_ERROR {
            break;
        }
    }
}

/// The contexts no renderer holds, released, each kept for the next
/// renderer on its display (GR-14): never more than ever ran at once.
static SPARES: Mutex<Vec<raw::Spare>> = Mutex::new(Vec::new());

/// The spares; a thread that panicked holding them left the list whole.
fn spares() -> MutexGuard<'static, Vec<raw::Spare>> {
    SPARES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `context` of `display`, released, kept for the next renderer on it: what
/// becomes of the surfaceless display's contexts (GR-14).
pub(crate) fn keep(display: &raw::DisplayHandle, context: &raw::ContextHandle) {
    spares().push(raw::Spare::keep(display, context));
}

/// A context of `display` no renderer holds, if one was kept.
fn kept(display: &raw::DisplayHandle) -> Option<raw::ContextHandle> {
    let mut spares = spares();
    let index = spares.iter().position(|spare| spare.is_on(display))?;
    Some(spares.swap_remove(index).taken())
}

/// Whether GL says the last calls failed, as `operation`'s failure.
pub(crate) fn checked(operation: Operation) -> Result<(), Error> {
    match raw::gl_error() {
        raw::GL_NO_ERROR => Ok(()),
        code => Err(Error::Gl { operation, code }),
    }
}

/// A program and the locations of its uniforms.
#[derive(Debug)]
struct Program {
    name: u32,
    output_size: i32,
    destination: i32,
    source: i32,
    flip: i32,
    /// The textured program's sampler, its alpha, and its two switches; the
    /// solid one's colour in `alpha`'s place, -1 for the rest.
    image: i32,
    alpha: i32,
    blue_first: i32,
    opaque: i32,
}

/// A GLES 2 renderer, its context current on the thread that made it. It
/// is `!Send`: a GL context is current on one thread.
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<atomos_graphics::Renderer>(); // GR-3: a renderer stays on its thread.
/// ```
#[derive(Debug)]
pub struct Renderer {
    pub(crate) context: Rc<Context>,
    name: String,
    textured: Program,
    solid: Program,
    vertices: u32,
    maximum_texture: u32,
    maximum_renderbuffer: u32,
}

impl Renderer {
    /// A renderer on `display`: a GLES 2 context, made current, with its
    /// programs compiled and its state set.
    ///
    /// # Errors
    ///
    /// When OpenGL ES cannot be bound, the context cannot be made or made
    /// current, it lacks `GL_EXT_unpack_subimage` or `GL_OES_rgb8_rgba8`,
    /// or a program does not compile or link.
    pub fn new(display: &Display) -> Result<Self, Error> {
        raw::bind_gles()?;
        let context = Context::current_on(display)?;
        errors_cleared();
        let extensions = raw::gl_string(raw::GL_EXTENSIONS).unwrap_or_default();
        required(&extensions, "GL_EXT_unpack_subimage")?;
        required(&extensions, "GL_OES_rgb8_rgba8")?;
        let (textured, solid) = programs(shader::TEXTURED, shader::SOLID)?;
        let vertices = raw::create_buffer();
        raw::bind_array_buffer(vertices);
        raw::array_buffer_data(&UNIT_SQUARE);
        raw::vertex_pairs(CORNER);
        raw::enable_vertex_array(CORNER);
        raw::first_texture_unit();
        raw::use_program(textured.name);
        raw::uniform_integer(textured.image, 0);
        raw::enable(raw::GL_SCISSOR_TEST);
        raw::enable(raw::GL_BLEND);
        raw::blend_premultiplied();
        let renderer = Self {
            name: raw::gl_string(raw::GL_RENDERER).unwrap_or_default(),
            maximum_texture: positive(raw::gl_integer(raw::GL_MAX_TEXTURE_SIZE)),
            maximum_renderbuffer: positive(raw::gl_integer(raw::GL_MAX_RENDERBUFFER_SIZE)),
            context,
            textured,
            solid,
            vertices,
        };
        checked(Operation::Setup)?;
        Ok(renderer)
    }

    /// What GL said it renders with when the renderer was made:
    /// `llvmpipe (LLVM 19.1.7, 256 bits)`, `AMD Radeon 780M (radeonsi, ...)`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The largest side of a texture GL takes.
    #[must_use]
    pub fn maximum_texture(&self) -> u32 {
        self.maximum_texture
    }

    /// A texture of `size` pixels of `format` from `pixels`, a row every
    /// `stride` bytes.
    ///
    /// # Errors
    ///
    /// When the size is larger than GL takes, the pixels do not fit their
    /// geometry ([`check_upload`]) -- both before GL is called -- or GL
    /// fails.
    pub fn upload(
        &mut self,
        format: Format,
        size: Size,
        stride: usize,
        pixels: &[u8],
    ) -> Result<Texture, Error> {
        check_upload(format, size, stride, pixels.len())?;
        Self::fits(size, self.maximum_texture)?;
        self.context.current(None)?;
        let texture = Texture {
            context: Rc::clone(&self.context),
            name: raw::create_texture(),
            identity: revision::identity(),
            revisions: Cell::new(Revisions::new()),
            format,
            size,
        };
        raw::bind_texture(texture.name);
        raw::texture_parameter(raw::GL_TEXTURE_MIN_FILTER, raw::GL_LINEAR);
        raw::texture_parameter(raw::GL_TEXTURE_MAG_FILTER, raw::GL_LINEAR);
        raw::texture_parameter(raw::GL_TEXTURE_WRAP_S, raw::GL_CLAMP_TO_EDGE);
        raw::texture_parameter(raw::GL_TEXTURE_WRAP_T, raw::GL_CLAMP_TO_EDGE);
        let row_length = row_length(format, stride);
        let uploaded = raw::texture_image(size.width, size.height, row_length, pixels);
        refused_by_raw(uploaded, Operation::Upload)?;
        checked(Operation::Upload)?;
        Ok(texture)
    }

    /// `region` of `texture` uploaded again from `pixels`: what a client
    /// damaged, and nothing else. `pixels` is the band of the client's
    /// buffer the region's rows lie in -- it begins at the region's first
    /// row, at the texture's column 0, a row every `stride` bytes -- and
    /// holds at least `stride * (height - 1) + (x + width) * 4` bytes: the
    /// last row needs its pixels up to the region's right edge only. A
    /// compositor reads just that band of a `wl_shm` pool.
    ///
    /// # Errors
    ///
    /// When another renderer made the texture, the region does not lie
    /// inside it, the band does not hold the region's pixels -- each before
    /// GL is called -- or GL fails. Once it succeeded, the texture's
    /// revision counts it, and `region` is what changed with it
    /// ([`Texture::changed_since`]).
    pub fn update(
        &mut self,
        texture: &Texture,
        region: Rect,
        stride: usize,
        pixels: &[u8],
    ) -> Result<(), Error> {
        if !region.is_inside(texture.size) {
            return Err(Error::Outside {
                rect: region,
                size: texture.size,
            });
        }
        let x = region.x.unsigned_abs();
        // Inside the texture, so x + width cannot overflow.
        let band = Size {
            width: x + region.width,
            height: region.height,
        };
        check_upload(texture.format, band, stride, pixels.len())?;
        made_here(&self.context, &texture.context, "texture")?;
        self.context.current(None)?;
        let start = usize::try_from(x)
            .unwrap_or(usize::MAX)
            .saturating_mul(texture.format.bytes_per_pixel());
        let rest = pixels.get(start..).unwrap_or_default();
        raw::bind_texture(texture.name);
        let row_length = row_length(texture.format, stride);
        let y = region.y.unsigned_abs();
        let uploaded = raw::texture_sub_image(x, y, region.width, region.height, row_length, rest);
        refused_by_raw(uploaded, Operation::Update)?;
        checked(Operation::Update)?;
        let mut revisions = texture.revisions.get();
        revisions.record(region);
        texture.revisions.set(revisions);
        Ok(())
    }

    /// An offscreen framebuffer of `size`, RGBA with eight bits a channel,
    /// its rows stored top first: the headless compositor's output.
    ///
    /// # Errors
    ///
    /// When the size holds no pixel or is larger than GL takes, or the
    /// framebuffer is not complete.
    pub fn offscreen(&mut self, size: Size) -> Result<Offscreen, Error> {
        if size.is_empty() {
            return Err(Error::Empty { size });
        }
        Self::fits(size, self.maximum_renderbuffer)?;
        self.context.current(None)?;
        let offscreen = Offscreen {
            context: Rc::clone(&self.context),
            renderbuffer: raw::create_renderbuffer(),
            framebuffer: raw::create_framebuffer(),
            size,
        };
        raw::bind_renderbuffer(offscreen.renderbuffer);
        raw::renderbuffer_storage(size.width, size.height);
        raw::bind_framebuffer(offscreen.framebuffer);
        raw::attach_renderbuffer(offscreen.renderbuffer);
        complete(raw::framebuffer_status())?;
        checked(Operation::Offscreen)?;
        Ok(offscreen)
    }

    /// A frame drawn into `target`, from the top left, rows stored top
    /// first.
    ///
    /// # Errors
    ///
    /// When another renderer made the target, or the context cannot be made
    /// current.
    pub fn frame<'r>(&'r mut self, target: &mut Offscreen) -> Result<Frame<'r>, Error> {
        made_here(&self.context, &target.context, "offscreen target")?;
        Frame::begin(self, target.framebuffer, None, target.size, true)
    }

    /// `rect` of `target`, RGBA bytes, rows from the top: what a frame drew.
    ///
    /// # Errors
    ///
    /// When another renderer made the target, the rectangle does not lie
    /// inside it, or GL fails.
    pub fn read(&mut self, target: &Offscreen, rect: Rect) -> Result<Vec<u8>, Error> {
        made_here(&self.context, &target.context, "offscreen target")?;
        if !rect.is_inside(target.size) {
            return Err(Error::Outside {
                rect,
                size: target.size,
            });
        }
        self.context.current(None)?;
        raw::bind_framebuffer(target.framebuffer);
        let pixels =
            raw::read_pixels(rect.x, rect.y, rect.width, rect.height).ok_or(Error::Outside {
                rect,
                size: target.size,
            })?;
        checked(Operation::Read)?;
        Ok(pixels)
    }

    /// Waits until GL has done everything it was asked: what a headless
    /// output calls before its frame is read or counted done, and what a
    /// measurement of the time a frame takes waits for. A target whose
    /// frames a swap presents needs none.
    ///
    /// # Errors
    ///
    /// When the context cannot be made current.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.context.current(None)?;
        raw::finish();
        Ok(())
    }

    /// Every dmabuf format and modifier the display imports
    /// (`EGL_EXT_image_dma_buf_import_modifiers`); a format with no modifier
    /// of its own is imported with [`IMPLICIT_MODIFIER`].
    ///
    /// # Errors
    ///
    /// When the display lacks the extension, or EGL fails.
    pub fn dmabuf_formats(&self) -> Result<Vec<DmabufFormat>, Error> {
        let display = self.context.display();
        let queries = display.dmabuf.ok_or(Error::EglExtension {
            name: "EGL_EXT_image_dma_buf_import_modifiers",
        })?;
        let count = queries.format_count(&display.handle)?;
        let mut formats = Vec::new();
        for fourcc in queries.formats(&display.handle, count)? {
            let count = queries.modifier_count(&display.handle, fourcc)?;
            let modifiers = queries.modifiers(&display.handle, fourcc, count)?;
            formats.extend(with_implicit(fourcc, &modifiers));
        }
        Ok(formats)
    }

    /// Whether `size` fits GL's largest side, `maximum`.
    fn fits(size: Size, maximum: u32) -> Result<(), Error> {
        if size.width > maximum || size.height > maximum {
            return Err(Error::TooLarge { size, maximum });
        }
        Ok(())
    }
}

impl Drop for Renderer {
    fn drop(&mut self) {
        in_context(&self.context.current(None), || {
            raw::delete_program(self.textured.name);
            raw::delete_program(self.solid.name);
            raw::delete_buffer(self.vertices);
        });
    }
}

/// `delete` done where the context it deletes in was made current, and
/// left undone where it could not be: a name deleted in another context
/// would delete that context's object (GR-8). What is left undone goes
/// with the context.
fn in_context(current: &Result<(), Error>, delete: impl FnOnce()) {
    if current.is_ok() {
        delete();
    }
}

/// Whether `owner`, the context of an object handed to `context`'s
/// renderer, is that context: an object's names mean nothing in another
/// (GR-3), so one made by another renderer is refused as `what`.
pub(crate) fn made_here(
    context: &Rc<Context>,
    owner: &Rc<Context>,
    what: &'static str,
) -> Result<(), Error> {
    if Rc::ptr_eq(context, owner) {
        return Ok(());
    }
    Err(Error::Foreign { what })
}

/// The rows of a format's `DmabufFormat`s: one per modifier, or the
/// implicit one where EGL names none.
fn with_implicit(fourcc: u32, modifiers: &[(u64, bool)]) -> Vec<DmabufFormat> {
    let implicit = [(IMPLICIT_MODIFIER, false)];
    let named = if modifiers.is_empty() {
        &implicit[..]
    } else {
        modifiers
    };
    named
        .iter()
        .map(|&(modifier, external_only)| DmabufFormat {
            fourcc,
            modifier,
            external_only,
        })
        .collect()
}

/// A format and modifier a display imports dmabufs of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DmabufFormat {
    /// The DRM fourcc code.
    pub fourcc: u32,
    /// The DRM format modifier.
    pub modifier: u64,
    /// Whether it is sampled only as an external texture
    /// (`GL_TEXTURE_EXTERNAL_OES`).
    pub external_only: bool,
}

/// A row length in pixels, of `stride` bytes; the stride is a whole number
/// of pixels ([`check_upload`]).
fn row_length(format: Format, stride: usize) -> u32 {
    u32::try_from(stride / format.bytes_per_pixel()).unwrap_or(u32::MAX)
}

/// A GL integer that is a size, nought where GL gave a negative one.
fn positive(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// Whether `raw` refused pixels short of what GL would read (GR-4): only a
/// fault of this crate's arithmetic, since they were checked before.
fn refused_by_raw(uploaded: bool, operation: Operation) -> Result<(), Error> {
    if uploaded {
        return Ok(());
    }
    Err(Error::Gl {
        operation,
        code: GL_INVALID_VALUE,
    })
}

/// `GL_INVALID_VALUE`, what a refusal of GR-4 is said as.
const GL_INVALID_VALUE: u32 = 0x0501;

/// Whether a framebuffer's status is complete.
fn complete(status: u32) -> Result<(), Error> {
    if status == raw::GL_FRAMEBUFFER_COMPLETE {
        return Ok(());
    }
    Err(Error::Framebuffer { status })
}

/// Whether the space-separated `extensions` name `name`.
fn required(extensions: &str, name: &'static str) -> Result<(), Error> {
    if extensions
        .split_ascii_whitespace()
        .any(|extension| extension == name)
    {
        return Ok(());
    }
    Err(Error::GlExtension { name })
}

/// The textured and the solid program, of the two fragment shaders: both,
/// or neither -- the first deleted again where the second fails, since a
/// kept context outlives the renderer that failed (GR-14).
fn programs(textured: &str, solid: &str) -> Result<(Program, Program), Error> {
    let textured = program(textured)?;
    let solid = program(solid).inspect_err(|_| raw::delete_program(textured.name))?;
    Ok((textured, solid))
}

/// A program of the shared vertex shader and `fragment`, with its uniforms'
/// locations.
fn program(fragment: &str) -> Result<Program, Error> {
    let vertex = compiled(raw::GL_VERTEX_SHADER, shader::VERTEX)?;
    let fragment = compiled(raw::GL_FRAGMENT_SHADER, fragment);
    let fragment = fragment.inspect_err(|_| raw::delete_shader(vertex))?;
    let name = linked(vertex, fragment)?;
    let location = |uniform: &std::ffi::CStr| raw::uniform_location(name, uniform);
    Ok(Program {
        name,
        output_size: location(c"output_size"),
        destination: location(c"destination"),
        source: location(c"source"),
        flip: location(c"flip"),
        image: location(c"image"),
        alpha: location(c"alpha").max(location(c"colour")),
        blue_first: location(c"blue_first"),
        opaque: location(c"opaque"),
    })
}

/// A compiled shader of `kind` from `source`.
pub(crate) fn compiled(kind: u32, source: &str) -> Result<u32, Error> {
    let shader = raw::create_shader(kind);
    raw::shader_source(shader, source);
    raw::compile_shader(shader);
    if raw::shader_compiled(shader) {
        return Ok(shader);
    }
    let log = raw::shader_log(shader);
    raw::delete_shader(shader);
    Err(Error::Shader { log })
}

/// A program linked of two compiled shaders, which it takes: they are
/// deleted once linked, or once it failed.
pub(crate) fn linked(vertex: u32, fragment: u32) -> Result<u32, Error> {
    let program = raw::create_program();
    raw::attach_shader(program, vertex);
    raw::attach_shader(program, fragment);
    raw::bind_attribute(program, CORNER, c"corner");
    raw::link_program(program);
    raw::delete_shader(vertex);
    raw::delete_shader(fragment);
    if raw::program_linked(program) {
        return Ok(program);
    }
    let log = raw::program_log(program);
    raw::delete_program(program);
    Err(Error::Link { log })
}

/// Client pixels on the GPU: an RGBA texture of the client's bytes, as they
/// were, sampled as their format says, and what each update of them
/// changed.
#[derive(Debug)]
pub struct Texture {
    context: Rc<Context>,
    name: u32,
    identity: u64,
    revisions: Cell<Revisions>,
    format: Format,
    size: Size,
}

impl Texture {
    /// The texture's identity: no other texture of the process has had it
    /// or will, so that what a compositor recorded of a texture is never
    /// read as another's.
    #[must_use]
    pub fn identity(&self) -> u64 {
        self.identity
    }

    /// How many updates its pixels have had since it was made.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revisions.get().current()
    }

    /// The regions of the texture its updates since `revision` changed,
    /// oldest first; `None` where that revision is no longer remembered
    /// ([`crate::KEPT_REVISIONS`]) or was never this texture's: the whole
    /// texture is new.
    #[must_use]
    pub fn changed_since(&self, revision: u64) -> Option<Changed> {
        self.revisions.get().since(revision)
    }

    /// The texture's size.
    #[must_use]
    pub fn size(&self) -> Size {
        self.size
    }

    /// The format its pixels are sampled as.
    #[must_use]
    pub fn format(&self) -> Format {
        self.format
    }
}

impl Drop for Texture {
    fn drop(&mut self) {
        // GR-8: deleted in its own context, which the texture keeps alive.
        in_context(&self.context.current(None), || {
            raw::delete_texture(self.name);
        });
    }
}

/// An offscreen framebuffer: a renderbuffer GL draws into and pixels are
/// read back from, rows stored top first.
#[derive(Debug)]
pub struct Offscreen {
    context: Rc<Context>,
    renderbuffer: u32,
    framebuffer: u32,
    size: Size,
}

impl Offscreen {
    /// The framebuffer's size.
    #[must_use]
    pub fn size(&self) -> Size {
        self.size
    }
}

impl Drop for Offscreen {
    fn drop(&mut self) {
        // GR-8: deleted in their own context.
        in_context(&self.context.current(None), || {
            raw::delete_framebuffer(self.framebuffer);
            raw::delete_renderbuffer(self.renderbuffer);
        });
    }
}

/// A frame being drawn into a target. Each call makes the renderer's
/// context current again before it calls GL, so that whatever another
/// renderer, or a drop, made current in between gets none of it (GR-3), and
/// draws only inside its damage; the first failure stops the frame, and
/// [`Frame::finish`] says it, or whether GL failed any of it.
#[derive(Debug)]
pub struct Frame<'r> {
    renderer: &'r mut Renderer,
    window: Option<Rc<Window>>,
    size: Size,
    flip: f32,
    flipped: bool,
    failed: Option<Error>,
    layer_by_layer: bool,
}

impl<'r> Frame<'r> {
    /// A frame into `framebuffer` (0, the window's own, with `window`) of
    /// `size`, its rows stored top first where `flipped`.
    pub(crate) fn begin(
        renderer: &'r mut Renderer,
        framebuffer: u32,
        window: Option<Rc<Window>>,
        size: Size,
        flipped: bool,
    ) -> Result<Self, Error> {
        renderer
            .context
            .current(window.as_deref().map(Window::surface))?;
        raw::bind_framebuffer(framebuffer);
        raw::viewport(size.width, size.height);
        Ok(Self {
            renderer,
            window,
            size,
            flip: flip(flipped),
            flipped,
            failed: None,
            layer_by_layer: false,
        })
    }

    /// Whether each clear, texture and fill drawn from now on is in the
    /// target's own pixels before the next is blended over it: GL waits
    /// for it (`glFinish`). A frame drawn so blends every layer over the
    /// stored pixels, wherever its pieces lie. Mesa's software rasteriser
    /// softpipe keeps the colours it blends in its tile cache at more
    /// precision than the target's, and rounds a tile only when it writes
    /// it back, as the cache evicts it; the same layers drawn in other
    /// pieces then differ by a step at a translucent pixel, for no
    /// difference in what was drawn (measurement 0155). Off by default:
    /// it costs a wait for each layer.
    pub fn set_layer_by_layer(&mut self, on: bool) {
        self.layer_by_layer = on;
    }

    /// What was drawn last, in the target's pixels where the frame is
    /// drawn layer by layer ([`Frame::set_layer_by_layer`]).
    fn layered(&self) {
        if self.layer_by_layer {
            raw::finish();
        }
    }

    /// Whether the frame may call GL: nothing failed before, the object it
    /// is handed, made in `owner`, is the renderer's, and the context is
    /// current again (GR-3). What fails is kept for [`Frame::finish`].
    fn ready(&mut self, owner: Option<&Rc<Context>>, what: &'static str) -> bool {
        if self.failed.is_some() {
            return false;
        }
        let context = &self.renderer.context;
        let surface = self.window.as_deref().map(Window::surface);
        let ready = owner
            .map_or(Ok(()), |owner| made_here(context, owner, what))
            .and_then(|()| context.current(surface));
        if let Err(error) = ready {
            self.failed = Some(error);
            return false;
        }
        true
    }

    /// The damage cleared to `colour`.
    pub fn clear(&mut self, colour: Colour, damage: &[Rect]) {
        if !self.ready(None, "") {
            return;
        }
        let [red, green, blue, alpha] = colour.channels();
        raw::clear_colour(red, green, blue, alpha);
        for rect in damage {
            self.scissor(*rect);
            raw::clear();
        }
        self.layered();
    }

    /// `source` of `texture`, in its pixels, drawn at `destination`, scaled
    /// to it, with `alpha`, inside the damage. A texture another renderer
    /// made is not drawn, and fails the frame.
    pub fn draw(
        &mut self,
        texture: &Texture,
        source: Rect,
        destination: Rect,
        alpha: f32,
        damage: &[Rect],
    ) {
        if !self.ready(Some(&texture.context), "texture") {
            return;
        }
        let program = &self.renderer.textured;
        raw::use_program(program.name);
        self.place(program, destination);
        let (width, height) = (real(texture.size.width), real(texture.size.height));
        raw::uniform_quadruple(
            program.source,
            [
                coordinate(source.x) / width,
                coordinate(source.y) / height,
                real(source.width) / width,
                real(source.height) / height,
            ],
        );
        raw::uniform_float(program.alpha, alpha);
        raw::uniform_float(program.blue_first, switch(texture.format.is_blue_first()));
        raw::uniform_float(program.opaque, switch(texture.format.is_opaque()));
        raw::bind_texture(texture.name);
        self.quads(damage);
    }

    /// `rect` filled with `colour`, blended over what is there, inside the
    /// damage.
    pub fn fill(&mut self, rect: Rect, colour: Colour, damage: &[Rect]) {
        if !self.ready(None, "") {
            return;
        }
        let program = &self.renderer.solid;
        raw::use_program(program.name);
        self.place(program, rect);
        raw::uniform_quadruple(program.alpha, colour.channels());
        self.quads(damage);
    }

    /// Every pixel the frame holds so far, RGBA bytes, rows from the top,
    /// whichever way the target stores them: what was drawn into the
    /// buffer, and what it kept of the frames before -- what a check holds
    /// to the same frame drawn otherwise. Waits for GL to draw it.
    ///
    /// # Errors
    ///
    /// The frame's failure so far, which it then no longer keeps; GL's
    /// error, as [`Operation::Read`]'s.
    pub fn read(&mut self) -> Result<Vec<u8>, Error> {
        if !self.ready(None, "")
            && let Some(failed) = self.failed.take()
        {
            return Err(failed);
        }
        let pixels =
            raw::read_pixels(0, 0, self.size.width, self.size.height).ok_or(Error::Outside {
                rect: Rect::of(self.size),
                size: self.size,
            })?;
        checked(Operation::Read)?;
        Ok(rows_from_the_top(pixels, self.size, self.flipped))
    }

    /// Whether the frame failed, or GL failed any of it.
    ///
    /// # Errors
    ///
    /// The first failure: a texture of another renderer, the context not
    /// made current, or GL's error, as [`Operation::Draw`]'s.
    pub fn finish(mut self) -> Result<(), Error> {
        if self.ready(None, "") {
            return checked(Operation::Draw);
        }
        self.failed.take().map_or(Ok(()), Err)
    }

    /// The uniforms that place a quad at `destination`.
    fn place(&self, program: &Program, destination: Rect) {
        raw::uniform_pair(
            program.output_size,
            real(self.size.width),
            real(self.size.height),
        );
        raw::uniform_float(program.flip, self.flip);
        raw::uniform_quadruple(
            program.destination,
            [
                coordinate(destination.x),
                coordinate(destination.y),
                real(destination.width),
                real(destination.height),
            ],
        );
    }

    /// The quad drawn once inside each rectangle of the damage.
    fn quads(&self, damage: &[Rect]) {
        for rect in damage {
            self.scissor(*rect);
            raw::draw_quad();
        }
        self.layered();
    }

    /// GL's scissor set to `rect`.
    fn scissor(&self, rect: Rect) {
        let [x, y, width, height] = rect.in_gl(self.size.height, self.flipped);
        raw::scissor(x, y, width, height);
    }
}

/// `pixels` read from a target of `size`, RGBA rows from the top: as read
/// where the target stores its rows top first (`flipped`), turned over
/// where GL stores them bottom first, as it does a window's.
fn rows_from_the_top(mut pixels: Vec<u8>, size: Size, flipped: bool) -> Vec<u8> {
    let row = usize::try_from(size.width)
        .unwrap_or(usize::MAX)
        .saturating_mul(4);
    if !flipped && row > 0 {
        let rows: Vec<&[u8]> = pixels.chunks(row).rev().collect();
        pixels = rows.concat();
    }
    pixels
}

/// The vertex shader's `flip`: -1 for a target whose rows are stored top
/// first, 1 for one GL shows upright.
fn flip(flipped: bool) -> f32 {
    if flipped { -1.0 } else { 1.0 }
}

/// A size as a shader's float: exact up to 2^24 pixels, far beyond any
/// output or texture GL takes.
#[expect(
    clippy::cast_precision_loss,
    reason = "sizes GL takes are far below 2^24, where f32 is exact"
)]
fn real(value: u32) -> f32 {
    value as f32
}

/// A coordinate as a shader's float, exact as [`real`] is.
#[expect(
    clippy::cast_precision_loss,
    reason = "coordinates GL draws at are far below 2^24, where f32 is exact"
)]
fn coordinate(value: i32) -> f32 {
    value as f32
}

/// A shader's switch: 1 on, 0 off.
fn switch(on: bool) -> f32 {
    if on { 1.0 } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::mpsc;
    use std::thread;

    use atomos_testkit::timeout::Timeout;

    use super::{
        Context, IMPLICIT_MODIFIER, Renderer, checked, compiled, complete, errors_cleared, flip,
        in_context, linked, program, programs, refused_by_raw, required, rows_from_the_top, spares,
        with_implicit,
    };
    use crate::display::Display;
    use crate::error::{Error, Operation};
    use crate::format::Format;
    use crate::geometry::{Colour, Rect, Size};
    use crate::raw;
    use crate::shader;

    fn renderer() -> Renderer {
        Renderer::new(&Display::surfaceless().expect("the surfaceless display"))
            .expect("a renderer")
    }

    #[test]
    fn a_context_is_released_before_it_is_destroyed_and_the_thread_draws_on_gr_1() {
        // GR-1: once the last of a renderer and what it made is gone,
        // nothing of its display is current on the thread, and the next
        // renderer draws and reads back.
        let display = Display::surfaceless().expect("the surfaceless display");
        let handle = display.inner.handle.clone();
        let size = Size {
            width: 4,
            height: 2,
        };
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let texture = renderer
            .upload(Format::Abgr8888, size, 16, &[255; 32])
            .expect("a texture");
        let mut output = renderer.offscreen(size).expect("an output");
        assert!(raw::is_current_display(&handle));
        drop(renderer);
        drop(output);
        assert!(raw::is_current_display(&handle), "the texture holds it");
        drop(texture);
        assert!(!raw::is_current_display(&handle));
        let mut next = Renderer::new(&display).expect("the next renderer");
        output = next.offscreen(size).expect("its output");
        let mut frame = next.frame(&mut output).expect("its frame");
        frame.fill(Rect::of(size), Colour::BLACK, &[Rect::of(size)]);
        frame.finish().expect("its frame");
        let pixels = next.read(&output, Rect::of(size)).expect("its pixels");
        assert_eq!(pixels, [0, 0, 0, 255].repeat(8));
    }

    #[test]
    fn a_context_dropped_while_another_is_current_leaves_that_one_current_gr_1() {
        // GR-1: a context releases only itself; one current on the thread
        // stays current when another goes.
        let display = Display::surfaceless().expect("the surfaceless display");
        let first = Renderer::new(&display).expect("a renderer");
        let attributes = [raw::EGL_CONTEXT_MAJOR_VERSION, 2, raw::EGL_NONE];
        let handle = raw::create_context(&display.inner.handle, display.inner.config, &attributes)
            .expect("a second context");
        let second = Context::of(&display, handle);
        first.context.current(None).expect("current");
        assert!(!second.is_current());
        drop(second);
        assert!(first.context.is_current());
    }

    #[test]
    fn a_kept_context_s_unread_errors_are_cleared_for_its_next_renderer_gr_14() {
        let renderer = renderer();
        renderer.context.current(None).expect("current");
        // An error left unread: no such capability (GL_INVALID_ENUM).
        raw::enable(0);
        errors_cleared();
        assert_eq!(raw::gl_error(), raw::GL_NO_ERROR);
    }

    #[test]
    fn a_kept_context_bound_to_another_thread_is_left_and_a_new_one_made_gr_14() {
        // GR-14: a spare current on another thread cannot be made current
        // here (EGL_BAD_ACCESS). The renderer that takes it leaves it --
        // never kept again, never destroyed -- and goes on with another.
        let (sent, received) = mpsc::channel();
        let (finished, done) = mpsc::channel::<()>();
        let holder = thread::spawn(move || {
            let native = raw::NativeDisplay {
                platform: raw::EGL_PLATFORM_SURFACELESS_MESA,
                pointer: std::ptr::null_mut(),
            };
            let (display, _) = raw::display(native).expect("the display");
            raw::bind_gles().expect("GLES");
            let attributes = [raw::EGL_CONTEXT_MAJOR_VERSION, 2, raw::EGL_NONE];
            let handle = raw::create_context(&display, None, &attributes).expect("a context");
            raw::make_current(&display, None, &handle).expect("current here");
            sent.send((
                raw::Spare::keep(&display, &handle),
                raw::Spare::keep(&display, &handle),
            ))
            .expect("the test is waiting");
            // Held current until the test is done with it.
            done.recv_timeout(Timeout::Answer.duration()).ok();
            raw::release(&display);
        });
        let (spare, token) = received
            .recv_timeout(Timeout::Answer.duration())
            .expect("the other thread's context");
        spares().push(spare);
        let display = Display::surfaceless().expect("the surfaceless display");
        let mut renderers = Vec::new();
        // Each new renderer takes a spare, so the bad one is reached within
        // as many renderers as there are spares, whichever test kept them;
        // a test running alongside may take it first, as a renderer too.
        let reached = (0..256).any(|_| {
            renderers.push(Renderer::new(&display).expect("a renderer, all the same"));
            !spares().iter().any(|spare| spare.is(&token))
        });
        assert!(reached, "the bad spare was never taken");
        drop(renderers);
        assert!(!spares().iter().any(|spare| spare.is(&token)));
        finished.send(()).expect("the other thread waits");
        holder.join().expect("the other thread");
    }

    #[test]
    fn a_renderer_that_fails_its_second_program_deletes_its_first_gr_14() {
        // GR-14: a kept context outlives the renderer that failed, so what
        // it made before it failed is deleted, not left in it.
        let renderer = renderer();
        renderer.context.current(None).expect("current");
        let live = || {
            (1..512)
                .filter(|&name| raw::is_program(name) || raw::is_shader(name))
                .collect::<Vec<u32>>()
        };
        let before = live();
        let failed = programs(
            shader::TEXTURED,
            "#version 100\nvoid main() { nonsense; }\n",
        );
        assert!(matches!(failed, Err(Error::Shader { .. })));
        assert_eq!(live(), before);
    }

    #[test]
    fn a_gl_error_is_said_with_what_was_being_done() {
        let renderer = renderer();
        renderer.context.current(None).expect("current");
        // A texture parameter GL has no such name for.
        raw::texture_parameter(0xFFFF, 0);
        assert!(matches!(
            checked(Operation::Upload),
            Err(Error::Gl {
                operation: Operation::Upload,
                code: 0x0500
            })
        ));
        assert!(
            checked(Operation::Upload).is_ok(),
            "reading the error clears it"
        );
    }

    #[test]
    fn a_program_whose_fragment_shader_does_not_compile_says_gl_s_log() {
        // The vertex shader compiled first is deleted again (GR-8).
        let renderer = renderer();
        renderer.context.current(None).expect("current");
        let error = program("#version 100\nvoid main() { nonsense; }\n");
        let said = error.expect_err("the shader compiled").to_string();
        assert!(
            said.starts_with("a shader did not compile: ") && said.contains("nonsense"),
            "{said}"
        );
    }

    #[test]
    fn a_program_that_does_not_link_says_gl_s_log() {
        let renderer = renderer();
        renderer.context.current(None).expect("current");
        // The fragment shader reads a varying the vertex shader never writes.
        let vertex = compiled(raw::GL_VERTEX_SHADER, shader::VERTEX).expect("the vertex shader");
        let fragment = compiled(
            raw::GL_FRAGMENT_SHADER,
            "#version 100\nprecision mediump float;\nvarying vec4 missing;\nvoid main() { gl_FragColor = missing; }\n",
        )
        .expect("the fragment shader");
        let said = linked(vertex, fragment)
            .expect_err("the program linked")
            .to_string();
        assert!(
            said.len() > "a program did not link: ".len()
                && said.starts_with("a program did not link: "),
            "{said}"
        );
    }

    #[test]
    fn rows_read_bottom_first_are_turned_over_and_those_top_first_kept() {
        let size = Size {
            width: 1,
            height: 3,
        };
        let read: Vec<u8> = [[1; 4], [2; 4], [3; 4]].concat();
        assert_eq!(rows_from_the_top(read.clone(), size, true), read);
        assert_eq!(
            rows_from_the_top(read, size, false),
            [[3; 4], [2; 4], [1; 4]].concat()
        );
        // A target of no width has no rows to turn.
        let empty = Size {
            width: 0,
            height: 3,
        };
        assert_eq!(
            rows_from_the_top(Vec::new(), empty, false),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn refusals_of_what_gl_would_have_been_given_are_errors() {
        assert!(refused_by_raw(true, Operation::Upload).is_ok());
        assert!(matches!(
            refused_by_raw(false, Operation::Update),
            Err(Error::Gl {
                operation: Operation::Update,
                code: 0x0501
            })
        ));
        assert!(complete(raw::GL_FRAMEBUFFER_COMPLETE).is_ok());
        assert!(matches!(
            complete(0x8CD6),
            Err(Error::Framebuffer { status: 0x8CD6 })
        ));
        assert!(matches!(
            required("GL_A", "GL_B"),
            Err(Error::GlExtension { name: "GL_B" })
        ));
        assert_eq!(flip(true), -1.0);
        assert_eq!(flip(false), 1.0);
    }

    #[test]
    fn nothing_is_deleted_where_its_context_could_not_be_made_current_gr_8() {
        // GR-8: a name deleted in another context than its own would delete
        // that context's object.
        let deleted = Cell::new(0);
        let delete = || deleted.set(deleted.get() + 1);
        in_context(&Ok(()), delete);
        in_context(&Err(Error::Current { code: 0x3009 }), delete);
        assert_eq!(deleted.get(), 1);
    }

    #[test]
    fn a_format_without_modifiers_of_its_own_is_imported_implicitly() {
        let implicit = with_implicit(7, &[]);
        assert_eq!(implicit.len(), 1);
        assert_eq!(
            (
                implicit[0].fourcc,
                implicit[0].modifier,
                implicit[0].external_only
            ),
            (7, IMPLICIT_MODIFIER, false)
        );
        let named = with_implicit(7, &[(1, false), (2, true)]);
        assert_eq!(
            named
                .iter()
                .map(|format| (format.modifier, format.external_only))
                .collect::<Vec<_>>(),
            [(1, false), (2, true)]
        );
    }

    #[test]
    fn the_vertex_array_reads_from_the_renderer_s_buffer_gr_9() {
        // GR-9: the attribute's pointer is an offset into the vertex
        // buffer, which is the array buffer bound.
        let renderer = renderer();
        renderer.context.current(None).expect("current");
        let bound =
            u32::try_from(raw::gl_integer(raw::GL_ARRAY_BUFFER_BINDING)).expect("a buffer name");
        assert_eq!(bound, renderer.vertices);
        assert_ne!(
            bound, 0,
            "no buffer bound would make the pointer an address"
        );
    }
}
