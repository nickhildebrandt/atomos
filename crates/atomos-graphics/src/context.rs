// SPDX-License-Identifier: Apache-2.0

//! An OpenGL ES 3 context for the programs a caller brings: what the user
//! interface's renderer (`atomos-renderer`, decision 0393) draws a scene
//! through, beside the compositor's [`Renderer`](crate::Renderer), whose
//! programs are its own (the owner, 2026-12-26, D-20261226-1651: this
//! crate's exception serves the applications too).
//!
//! It links nothing of its own: a program is linked when its caller asks
//! for it, and its link is waited for only when a draw first needs it
//! ([`Context::program`], [`Context::link`]), so that every program a first
//! frame names is compiled at once, on as many of the driver's threads as
//! it has (`GL_KHR_parallel_shader_compile`), while the caller prepares the
//! rest of its frame. A draw is one instanced draw of quads
//! ([`Pass::draw`]): each instance one stride of the bytes it is handed,
//! read by the attributes of an [`Instances`] array, inside one scissor
//! rectangle, blended over what is there or replacing it.
//!
//! A program is written in GLSL ES 3.00 to the contract every draw keeps:
//! it may read `uniform vec4 target;` -- the target's width and height in
//! pixels, its turn (-1 where its rows are stored top first, as every
//! target of a pass is, 1 where GL shows it upright) and nought -- and a
//! textured program samples `image`, on the first texture unit, which its
//! link sets. Its vertex shader draws each instance as a quad of four
//! vertices in a strip, `gl_VertexID` from nought to three.

use std::cell::Cell;
use std::fmt;
use std::rc::Rc;

use crate::display::{Display, Inner};
use crate::error::{Error, Operation};
use crate::format::Format;
use crate::geometry::{Colour, Rect, Size};
use crate::khronos;
use crate::raw;
use crate::renderer::{
    self, EglContext, Offscreen, Sampling, Texture, checked, complete, errors_cleared, flip,
    made_here, real,
};

/// The oldest OpenGL ES whose context this crate makes: 3.0
/// (D-20261224-1343, GR-22).
pub const GLES_FLOOR: (u32, u32) = (3, 0);

/// An OpenGL ES 3 context on a display, current on the thread that made it,
/// with the textures, targets, programs and instance arrays made in it. It
/// is `!Send`: a GL context is current on one thread.
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<atomos_graphics::Context>(); // GR-3: a context stays on its thread.
/// ```
#[derive(Debug)]
pub struct Context {
    pub(crate) egl: Rc<EglContext>,
    name: String,
    version: String,
    gles: (u32, u32),
    reset: Option<raw::ResetQuery>,
    parallel: bool,
    floor: Floor,
    maximum_texture: u32,
    maximum_renderbuffer: u32,
    maximum_attributes: u32,
}

impl Context {
    /// A context on `display`, made current, with nothing linked: blending
    /// premultiplied, the scissor on, and the driver let compile on all
    /// its threads where it can.
    ///
    /// # Errors
    ///
    /// When OpenGL ES cannot be bound, a context of OpenGL ES 3.0 cannot be
    /// made -- [`Error::BelowFloor`] where the driver has none -- or made
    /// current, or its version cannot be read.
    pub fn new(display: &Display) -> Result<Self, Error> {
        raw::bind_gles()?;
        let context = EglContext::current_on(display)?;
        errors_cleared();
        let version = raw::gl_string(khronos::GL_VERSION).unwrap_or_default();
        // Every context made is of 3.0 or newer (GR-22): a version string
        // not of OpenGL ES's form is read as that floor, which asks no more
        // of the context than it was made with.
        let gles = gles_version(&version).unwrap_or(GLES_FLOOR);
        let extensions = raw::gl_string(khronos::GL_EXTENSIONS).unwrap_or_default();
        let parallel = raw::compiler_threads(&extensions)
            .map(raw::CompilerThreads::unlimited)
            .is_some();
        raw::first_texture_unit();
        raw::enable(khronos::GL_SCISSOR_TEST);
        raw::enable(khronos::GL_BLEND);
        raw::blend_premultiplied();
        let inner = context.display();
        let floor = Floor::of(inner);
        let reset = inner.robustness.then_some(gles).and_then(raw::reset_query);
        let made = Self {
            name: raw::gl_string(khronos::GL_RENDERER).unwrap_or_default(),
            maximum_texture: positive(raw::gl_integer(khronos::GL_MAX_TEXTURE_SIZE)),
            maximum_renderbuffer: positive(raw::gl_integer(khronos::GL_MAX_RENDERBUFFER_SIZE)),
            maximum_attributes: positive(raw::gl_integer(khronos::GL_MAX_VERTEX_ATTRIBS)),
            parallel,
            egl: context,
            version,
            gles,
            reset,
            floor,
        };
        checked(Operation::Setup)?;
        Ok(made)
    }

    /// What GL said it renders with: `llvmpipe (LLVM 19.1.7, 256 bits)`,
    /// `Mesa Intel(R) Graphics (RPL-U)`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What GL said its version is: `OpenGL ES 3.2 Mesa 25.0.7`.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The OpenGL ES version of the context, major and minor: 3.0 or newer.
    #[must_use]
    pub fn gles(&self) -> (u32, u32) {
        self.gles
    }

    /// Whether it renders with one of Mesa's software rasterisers, not a
    /// graphics unit's own driver: what atomos's own tests draw on, and
    /// nothing a person is shown (D-20261224-1343).
    #[must_use]
    pub fn is_software(&self) -> bool {
        crate::gbm::is_software(&self.name)
    }

    /// Whether the driver compiles and links programs on threads of its
    /// own, so that a program is waited for only when it is needed
    /// (`GL_KHR_parallel_shader_compile`).
    #[must_use]
    pub fn compiles_in_parallel(&self) -> bool {
        self.parallel
    }

    /// What of atomos's floor of a graphics unit the display offers beside
    /// OpenGL ES 3.0, which every context made has.
    #[must_use]
    pub fn floor(&self) -> Floor {
        self.floor
    }

    /// The largest side of a texture GL takes.
    #[must_use]
    pub fn maximum_texture(&self) -> u32 {
        self.maximum_texture
    }

    /// Whether the graphics unit was reset since it was last asked, as GL
    /// says it (`glGetGraphicsResetStatus`): [`Reset::Unwatched`] where the
    /// context is not told of resets -- its display lacks
    /// `EGL_EXT_create_context_robustness`, or its OpenGL ES is older than
    /// 3.2. A context that was reset is lost: what it made is gone, and a
    /// renderer is made again from its scene (design §2.8).
    ///
    /// # Errors
    ///
    /// When the context cannot be made current.
    pub fn reset(&mut self) -> Result<Reset, Error> {
        self.reset.map_or(Ok(Reset::Unwatched), |query| {
            self.egl.current(None)?;
            Ok(Reset::of(raw::reset_status(query)))
        })
    }

    /// A texture of `size` pixels of `format` from `pixels`, a row every
    /// `stride` bytes.
    ///
    /// # Errors
    ///
    /// As [`Renderer::upload`](crate::Renderer::upload).
    pub fn upload(
        &mut self,
        format: Format,
        size: Size,
        stride: usize,
        pixels: &[u8],
    ) -> Result<Texture, Error> {
        renderer::uploaded(
            &self.egl,
            self.maximum_texture,
            format,
            size,
            stride,
            pixels,
        )
    }

    /// An offscreen framebuffer of `size`, RGBA with eight bits a channel,
    /// its rows stored top first: what a test draws into and reads back.
    ///
    /// # Errors
    ///
    /// As [`Renderer::offscreen`](crate::Renderer::offscreen).
    pub fn offscreen(&mut self, size: Size) -> Result<Offscreen, Error> {
        renderer::offscreen(&self.egl, self.maximum_renderbuffer, size)
    }

    /// A texture of `size` that a pass draws into ([`Context::pass_into`])
    /// and a later draw samples: its rows stored top first, premultiplied
    /// RGBA with eight bits a channel, in immutable storage (GR-24). What
    /// a group drawn apart and laid over at one opacity is drawn into.
    ///
    /// # Errors
    ///
    /// When the size holds no pixel or is larger than GL takes, or the
    /// framebuffer is not complete.
    pub fn texture_target(&mut self, size: Size) -> Result<TextureTarget, Error> {
        if size.is_empty() {
            return Err(Error::Empty { size });
        }
        renderer::fits(size, self.maximum_texture)?;
        self.egl.current(None)?;
        let texture = Texture::bound(&self.egl, Sampling::Upload(Format::Abgr8888), size);
        let target = TextureTarget {
            framebuffer: raw::create_framebuffer(),
            texture,
        };
        let stored = raw::texture_storage(size.width, size.height);
        renderer::refused_by_raw(stored, Operation::Offscreen)?;
        raw::bind_framebuffer(target.framebuffer);
        raw::attach_texture(target.texture.name);
        complete(raw::framebuffer_status())?;
        checked(Operation::Offscreen)?;
        Ok(target)
    }

    /// `rect` of `target`, RGBA bytes, rows from the top, waiting for GL to
    /// draw it.
    ///
    /// # Errors
    ///
    /// As [`Renderer::read`](crate::Renderer::read).
    pub fn read(&mut self, target: &Offscreen, rect: Rect) -> Result<Vec<u8>, Error> {
        renderer::read(&self.egl, target, rect)
    }

    /// Waits until GL has done everything it was asked.
    ///
    /// # Errors
    ///
    /// When the context cannot be made current.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.egl.current(None)?;
        raw::finish();
        Ok(())
    }

    /// The program of `vertex` and `fragment`, two shaders in GLSL ES 3.00,
    /// given to the driver to compile and link: its link is waited for when
    /// a draw first needs it, or [`Context::link`] asks, so that programs
    /// asked for together are compiled together.
    ///
    /// # Errors
    ///
    /// When the context cannot be made current.
    pub fn program(&mut self, vertex: &str, fragment: &str) -> Result<Program, Error> {
        self.egl.current(None)?;
        let vertex = issued(khronos::GL_VERTEX_SHADER, vertex);
        let fragment = issued(khronos::GL_FRAGMENT_SHADER, fragment);
        let name = raw::create_program();
        raw::attach_shader(name, vertex);
        raw::attach_shader(name, fragment);
        raw::link_program(name);
        Ok(Program {
            context: Rc::clone(&self.egl),
            name,
            linkage: Cell::new(Linkage::Issued { vertex, fragment }),
        })
    }

    /// Waits for `program`'s link, where it was not yet waited for: what a
    /// draw does with a program it is the first to need.
    ///
    /// # Errors
    ///
    /// When another context made the program, the context cannot be made
    /// current, a shader did not compile ([`Error::Shader`], its log) or
    /// the program did not link ([`Error::Link`]).
    pub fn link(&mut self, program: &Program) -> Result<(), Error> {
        made_here(&self.egl, &program.context, "program")?;
        self.egl.current(None)?;
        program.linked().map(|_| ())
    }

    /// An array of instances `stride` bytes apart, each read by
    /// `attributes`, with a buffer of its own that every draw of it fills.
    ///
    /// # Errors
    ///
    /// [`Error::Attribute`] where an attribute's location is beyond what a
    /// vertex shader reads, it has no component or more than four, or it
    /// does not lie within one stride -- each before GL is told of it; GL's
    /// error, as [`Operation::Setup`]'s.
    pub fn instances(
        &mut self,
        stride: usize,
        attributes: &[Attribute],
    ) -> Result<Instances, Error> {
        self.egl.current(None)?;
        let instances = Instances {
            context: Rc::clone(&self.egl),
            array: raw::create_vertex_array(),
            buffer: raw::create_buffer(),
            stride,
        };
        raw::bind_vertex_array(instances.array);
        raw::bind_array_buffer(instances.buffer);
        let mut refused = None;
        for attribute in attributes {
            let float = matches!(attribute.component, Component::Float);
            let read = attribute.location < self.maximum_attributes
                && raw::instance_pointer(
                    attribute.location,
                    attribute.components,
                    float,
                    stride,
                    attribute.offset,
                );
            if !read {
                refused = Some(Error::Attribute {
                    location: attribute.location,
                });
                break;
            }
            raw::enable_vertex_array(attribute.location);
            raw::per_instance(attribute.location);
        }
        raw::bind_vertex_array(0);
        if let Some(refused) = refused {
            return Err(refused);
        }
        checked(Operation::Setup)?;
        Ok(instances)
    }

    /// A pass drawing into `target`, from the top left, rows stored top
    /// first.
    ///
    /// # Errors
    ///
    /// When another context made the target, or the context cannot be made
    /// current.
    pub fn pass<'c>(&'c mut self, target: &mut Offscreen) -> Result<Pass<'c>, Error> {
        made_here(&self.egl, &target.context, "offscreen target")?;
        Pass::begin(self, target.framebuffer, target.size)
    }

    /// A pass drawing into `target`'s texture, from the top left, rows
    /// stored top first, so that a draw samples it upright.
    ///
    /// # Errors
    ///
    /// When another context made the target, or the context cannot be made
    /// current.
    pub fn pass_into<'c>(&'c mut self, target: &mut TextureTarget) -> Result<Pass<'c>, Error> {
        made_here(&self.egl, &target.texture.context, "texture target")?;
        Pass::begin(self, target.framebuffer, target.texture.size)
    }
}

/// What of atomos's floor of a graphics unit a display offers beside
/// OpenGL ES 3.0, which every context made has (GR-22): what the compositor
/// and every application ask once at their start, so that the compositor
/// knows whether applications can draw and says so where they cannot
/// (D-20261224-1343; design §2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// Fences of the kernel's own, a descriptor another process waits for
    /// (`EGL_ANDROID_native_fence_sync`): how an application hands the
    /// compositor a buffer it is still drawing into.
    pub native_fences: bool,
    /// Buffers of GBM with format modifiers, which a display imports
    /// (`EGL_EXT_image_dma_buf_import_modifiers` on a DRM render node, the
    /// display's own whether it is made on GBM or surfaceless): how an
    /// application draws into buffers the compositor scans out or samples.
    pub modifiers: bool,
}

impl Floor {
    /// What of the floor `display` offers.
    pub(crate) fn of(display: &Inner) -> Self {
        Self {
            native_fences: display.native_fences,
            modifiers: offers_modifiers(display.node.as_ref().ok(), display.dmabuf.is_some()),
        }
    }

    /// The first thing of the floor the display lacks, or none where it
    /// offers the whole of it.
    #[must_use]
    pub fn shortfall(self) -> Option<Shortfall> {
        if !self.native_fences {
            return Some(Shortfall::NativeFences);
        }
        if !self.modifiers {
            return Some(Shortfall::Modifiers);
        }
        None
    }
}

/// A part of atomos's floor of a graphics unit that a machine lacks, said
/// as the question it answers no to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortfall {
    /// No context of OpenGL ES 3.0.
    Gles,
    /// No fences of the kernel's own.
    NativeFences,
    /// No GBM buffers with format modifiers.
    Modifiers,
}

impl fmt::Display for Shortfall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Gles => "the graphics unit offers OpenGL ES 3.0? no",
            Self::NativeFences => {
                "the graphics unit offers fences of the kernel's own (EGL_ANDROID_native_fence_sync)? no"
            }
            Self::Modifiers => "the graphics unit offers GBM buffers with format modifiers? no",
        })
    }
}

/// Whether a display offers buffers with format modifiers: it draws on a
/// DRM node, `node`, that GBM allocates them on, and it imports them
/// (`dmabuf`, its modifier queries) -- whether the display was made on GBM
/// or is the surfaceless one a headless compositor draws on.
fn offers_modifiers(node: Option<&u64>, dmabuf: bool) -> bool {
    node.is_some() && dmabuf
}

/// Whether the graphics unit was reset, as a robust context is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    /// It was not.
    None,
    /// It was, and this context caused it.
    Guilty,
    /// It was, and another caused it.
    Innocent,
    /// It was, for a cause GL does not know.
    Unknown,
    /// The context is not told of resets.
    Unwatched,
}

impl Reset {
    /// The reset `status` says, as `glGetGraphicsResetStatus` returns it.
    fn of(status: u32) -> Self {
        match status {
            khronos::GL_GUILTY_CONTEXT_RESET => Self::Guilty,
            khronos::GL_INNOCENT_CONTEXT_RESET => Self::Innocent,
            khronos::GL_UNKNOWN_CONTEXT_RESET => Self::Unknown,
            _ => Self::None,
        }
    }
}

/// What EGL's refusal of a context, `error`, says: `EGL_BAD_MATCH` where
/// the driver has no OpenGL ES 3.0 (`__DRI_CTX_ERROR_BAD_VERSION`, as
/// Mesa's EGL says it), so the graphics unit lacks atomos's floor;
/// anything else as it is.
pub(crate) fn refused_context(error: Error) -> Error {
    match error {
        Error::Context {
            code: EGL_BAD_MATCH,
        } => Error::BelowFloor(Shortfall::Gles),
        other => other,
    }
}

/// `EGL_BAD_MATCH`.
const EGL_BAD_MATCH: i32 = 0x3009;

/// The major and minor version of OpenGL ES a `GL_VERSION` string names:
/// `OpenGL ES 3.2 Mesa 25.0.7` is 3.2; a string not of that form names
/// none.
pub(crate) fn gles_version(version: &str) -> Option<(u32, u32)> {
    let (major, rest) = version.strip_prefix("OpenGL ES ")?.split_once('.')?;
    let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// A GL integer that is a count, nought where GL gave a negative one.
fn positive(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// A shader of `kind` from `source`, given to the driver to compile: its
/// status is asked only once the program it is linked into is waited for.
fn issued(kind: u32, source: &str) -> u32 {
    let shader = raw::create_shader(kind);
    raw::shader_source(shader, source);
    raw::compile_shader(shader);
    shader
}

/// A program of two shaders, linked in its context; the context deletes it
/// when it goes.
#[derive(Debug)]
pub struct Program {
    context: Rc<EglContext>,
    name: u32,
    linkage: Cell<Linkage>,
}

/// How far a program's link is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Linkage {
    /// Given to the driver: the shaders are kept, so that a failed link
    /// can say why a shader failed.
    Issued {
        /// The vertex shader.
        vertex: u32,
        /// The fragment shader.
        fragment: u32,
    },
    /// Linked, with where its `target` uniform is.
    Linked {
        /// The location of `uniform vec4 target`, -1 where it has none.
        target: i32,
    },
    /// The link failed: the program draws nothing.
    Failed,
}

impl Program {
    /// Whether its link was waited for and succeeded.
    #[must_use]
    pub fn is_linked(&self) -> bool {
        matches!(self.linkage.get(), Linkage::Linked { .. })
    }

    /// The location of its `target` uniform once linked, the link waited
    /// for here where it was not yet; the context is current (GR-3).
    fn linked(&self) -> Result<i32, Error> {
        match self.linkage.get() {
            Linkage::Linked { target } => Ok(target),
            Linkage::Failed => Err(Error::Link {
                log: String::from("the program failed to link before"),
            }),
            Linkage::Issued { vertex, fragment } => {
                let outcome = if raw::program_linked(self.name) {
                    raw::use_program(self.name);
                    raw::uniform_integer(raw::uniform_location(self.name, c"image"), 0);
                    let target = raw::uniform_location(self.name, c"target");
                    Ok(target)
                } else if !raw::shader_compiled(vertex) {
                    Err(Error::Shader {
                        log: raw::shader_log(vertex),
                    })
                } else if !raw::shader_compiled(fragment) {
                    Err(Error::Shader {
                        log: raw::shader_log(fragment),
                    })
                } else {
                    Err(Error::Link {
                        log: raw::program_log(self.name),
                    })
                };
                raw::delete_shader(vertex);
                raw::delete_shader(fragment);
                self.linkage.set(match outcome {
                    Ok(target) => Linkage::Linked { target },
                    Err(_) => Linkage::Failed,
                });
                outcome
            }
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        // GR-8: deleted in its own context, which the program keeps alive,
        // and its shaders with it where its link was never waited for.
        renderer::in_context(&self.context.current(None), || {
            if let Linkage::Issued { vertex, fragment } = self.linkage.get() {
                raw::delete_shader(vertex);
                raw::delete_shader(fragment);
            }
            raw::delete_program(self.name);
        });
    }
}

/// How one component of an attribute is held in an instance's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// A 32-bit float, in the machine's byte order.
    Float,
    /// A byte, read as a number from nought (0) to one (255): a colour's
    /// channel.
    Byte,
}

/// An attribute of a vertex shader read once per instance: `components`
/// of one kind, `offset` bytes into each instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute {
    /// Its `layout(location = ...)` in the vertex shader.
    pub location: u32,
    /// How many components, one to four.
    pub components: usize,
    /// How each is held.
    pub component: Component,
    /// Where its first component begins in an instance's bytes.
    pub offset: usize,
}

/// An array of instances, each `stride` bytes read by its attributes, and
/// the buffer its draws fill (GR-23).
#[derive(Debug)]
pub struct Instances {
    context: Rc<EglContext>,
    array: u32,
    buffer: u32,
    stride: usize,
}

impl Instances {
    /// The bytes of one instance.
    #[must_use]
    pub fn stride(&self) -> usize {
        self.stride
    }
}

impl Drop for Instances {
    fn drop(&mut self) {
        // GR-8: deleted in their own context.
        renderer::in_context(&self.context.current(None), || {
            raw::delete_vertex_array(self.array);
            raw::delete_buffer(self.buffer);
        });
    }
}

/// A texture a pass draws into, and a later draw samples.
#[derive(Debug)]
pub struct TextureTarget {
    // Declared before the texture, so the framebuffer goes first.
    framebuffer: u32,
    texture: Texture,
}

impl TextureTarget {
    /// The texture, to be drawn from once a pass drew into it.
    #[must_use]
    pub fn texture(&self) -> &Texture {
        &self.texture
    }
}

impl Drop for TextureTarget {
    fn drop(&mut self) {
        // GR-8: deleted in its own context, which its texture keeps alive.
        renderer::in_context(&self.texture.context.current(None), || {
            raw::delete_framebuffer(self.framebuffer);
        });
    }
}

/// How a draw lays its pixels over what the target holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blend {
    /// Premultiplied source over what is there: what anything translucent,
    /// or with an edge, is drawn with.
    Over,
    /// In place of what is there: an opaque interior, which needs no
    /// blending.
    Replace,
}

/// One instanced draw: the instances of `data`, each a quad, drawn by
/// `program` inside `scissor`.
#[derive(Debug, Clone, Copy)]
pub struct Draw<'a> {
    /// The program.
    pub program: &'a Program,
    /// The array whose attributes read the instances.
    pub instances: &'a Instances,
    /// Whole strides of instances.
    pub data: &'a [u8],
    /// The texture the program samples as `image`, where it samples one.
    pub texture: Option<&'a Texture>,
    /// How its pixels are laid over the target's.
    pub blend: Blend,
    /// The only part of the target it may change.
    pub scissor: Rect,
}

/// A pass of draws into one target. Each call makes the context current
/// again before it calls GL (GR-3); the first failure stops the pass, and
/// [`Pass::finish`] says it, or whether GL failed any of it.
#[derive(Debug)]
pub struct Pass<'c> {
    context: &'c mut Context,
    size: Size,
    failed: Option<Error>,
}

impl<'c> Pass<'c> {
    /// A pass into `framebuffer` of `size`, its rows stored top first.
    fn begin(context: &'c mut Context, framebuffer: u32, size: Size) -> Result<Self, Error> {
        context.egl.current(None)?;
        raw::bind_framebuffer(framebuffer);
        raw::viewport(size.width, size.height);
        Ok(Self {
            context,
            size,
            failed: None,
        })
    }

    /// The target's size.
    #[must_use]
    pub fn size(&self) -> Size {
        self.size
    }

    /// Whether the pass may call GL: nothing failed before, and the context
    /// is current again (GR-3).
    fn ready(&mut self) -> bool {
        if self.failed.is_none() {
            self.failed = self.context.egl.current(None).err();
        }
        self.failed.is_none()
    }

    /// `rect` of the target set to `colour`, whatever it held.
    pub fn clear(&mut self, colour: Colour, rect: Rect) {
        if !self.ready() {
            return;
        }
        let [red, green, blue, alpha] = colour.channels();
        raw::clear_colour(red, green, blue, alpha);
        self.scissor(rect);
        raw::clear();
    }

    /// `draw`'s instances drawn. Objects of another context, data that is
    /// not whole strides of its array, a program that does not link or a
    /// rectangle outside the target are not drawn, and fail the pass; no
    /// instance draws nothing.
    pub fn draw(&mut self, draw: Draw<'_>) {
        if !self.ready() || draw.data.is_empty() {
            return;
        }
        if let Err(error) = self.drawn(draw) {
            self.failed = Some(error);
        }
    }

    /// [`Pass::draw`]'s work, its first failure returned.
    fn drawn(&self, draw: Draw<'_>) -> Result<(), Error> {
        let context = &self.context.egl;
        made_here(context, &draw.program.context, "program")?;
        made_here(context, &draw.instances.context, "instance array")?;
        if let Some(texture) = draw.texture {
            made_here(context, &texture.context, "texture")?;
        }
        if !draw.scissor.is_inside(self.size) {
            return Err(Error::Outside {
                rect: draw.scissor,
                size: self.size,
            });
        }
        // GR-23: the bytes are whole strides of the array's, so that the
        // draw reads no attribute past them.
        let stride = draw.instances.stride;
        let refused = Error::Instances {
            length: draw.data.len(),
            stride,
        };
        let count = draw
            .data
            .len()
            .checked_div(stride)
            .filter(|_| draw.data.len().is_multiple_of(stride))
            .ok_or(refused)?;
        let target = draw.program.linked()?;
        raw::use_program(draw.program.name);
        raw::uniform_quadruple(
            target,
            [
                real(self.size.width),
                real(self.size.height),
                flip(true),
                0.0,
            ],
        );
        if let Some(texture) = draw.texture {
            raw::bind_texture(texture.sampling.target(), texture.name);
        }
        match draw.blend {
            Blend::Over => raw::enable(khronos::GL_BLEND),
            Blend::Replace => raw::disable(khronos::GL_BLEND),
        }
        self.scissor(draw.scissor);
        raw::bind_vertex_array(draw.instances.array);
        raw::bind_array_buffer(draw.instances.buffer);
        raw::stream_instances(draw.data);
        let drawn = raw::draw_instances(count);
        raw::bind_vertex_array(0);
        drawn.then_some(()).ok_or(Error::Instances {
            length: draw.data.len(),
            stride,
        })
    }

    /// GL's scissor set to `rect`, rows from the top.
    fn scissor(&self, rect: Rect) {
        let [x, y, width, height] = rect.in_gl(self.size.height, true);
        raw::scissor(x, y, width, height);
    }

    /// Whether the pass failed, or GL failed any of it.
    ///
    /// # Errors
    ///
    /// The first failure, or GL's error, as [`Operation::Draw`]'s.
    pub fn finish(mut self) -> Result<(), Error> {
        if self.ready() {
            return checked(Operation::Draw);
        }
        self.failed.take().map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Context, Floor, Reset, Shortfall, gles_version, offers_modifiers, refused_context,
    };
    use crate::renderer::context_attributes;
    use crate::{Display, Error, khronos, raw};

    /// Verifies: REQ-RENDERER-1. Technique: partition. Oracle: specification (Mesa's EGL).
    #[test]
    fn a_context_refused_for_its_version_is_below_the_floor() {
        assert!(matches!(
            refused_context(Error::Context { code: 0x3009 }),
            Error::BelowFloor(Shortfall::Gles)
        ));
        assert!(matches!(
            refused_context(Error::Context { code: 0x3006 }),
            Error::Context { code: 0x3006 }
        ));
    }

    /// Verifies: GR-22. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_version_string_names_its_opengl_es() {
        assert_eq!(gles_version("OpenGL ES 3.2 Mesa 25.0.7"), Some((3, 2)));
        assert_eq!(gles_version("OpenGL ES 3.0"), Some((3, 0)));
        assert_eq!(gles_version("OpenGL ES 2.0 Mesa 10.1"), Some((2, 0)));
        assert_eq!(gles_version("OpenGL ES 3.10 V@0"), Some((3, 10)));
        for unnamed in [
            "",
            "4.6 Mesa",
            "OpenGL ES 3",
            "OpenGL ES x.2",
            "OpenGL ES 3.x",
        ] {
            assert_eq!(gles_version(unnamed), None, "{unnamed:?}");
        }
        // GR-22: only 3.2 and newer is asked whether it was reset.
        assert!(raw::reset_query((3, 2)).is_some());
        assert!(raw::reset_query((4, 0)).is_some());
        assert!(raw::reset_query((3, 1)).is_none());
        assert!(raw::reset_query((2, 9)).is_none());
    }

    /// Technique: partition. Oracle: specification.
    #[test]
    fn the_floor_names_the_first_thing_a_display_lacks() {
        let whole = Floor {
            native_fences: true,
            modifiers: true,
        };
        assert_eq!(whole.shortfall(), None);
        let unfenced = Floor {
            native_fences: false,
            ..whole
        };
        assert_eq!(unfenced.shortfall(), Some(Shortfall::NativeFences));
        let unmodified = Floor {
            modifiers: false,
            ..whole
        };
        assert_eq!(unmodified.shortfall(), Some(Shortfall::Modifiers));
        assert_eq!(
            Floor {
                native_fences: false,
                modifiers: false
            }
            .shortfall(),
            Some(Shortfall::NativeFences)
        );
        assert_eq!(
            Shortfall::Gles.to_string(),
            "the graphics unit offers OpenGL ES 3.0? no"
        );
        assert_eq!(
            Shortfall::NativeFences.to_string(),
            "the graphics unit offers fences of the kernel's own (EGL_ANDROID_native_fence_sync)? no"
        );
        assert_eq!(
            Shortfall::Modifiers.to_string(),
            "the graphics unit offers GBM buffers with format modifiers? no"
        );
    }

    /// A surfaceless display on a GPU's render node that imports buffers
    /// with modifiers offers them as a GBM display does: the headless
    /// compositor draws on it. Mesa's software device names no node.
    /// Technique: decision-table. Oracle: specification
    /// (`EGL_EXT_image_dma_buf_import_modifiers`, D-20261224-1343).
    #[test]
    fn modifiers_are_offered_by_a_display_on_a_node_that_imports_them() {
        let render_node = 226 << 8 | 128;
        assert!(offers_modifiers(Some(&render_node), true));
        assert!(!offers_modifiers(Some(&render_node), false));
        assert!(!offers_modifiers(None, true));
        assert!(!offers_modifiers(None, false));
    }

    /// Technique: partition. Oracle: specification (`gl2ext.h`'s values).
    #[test]
    fn a_reset_status_is_read_by_its_value() {
        assert_eq!(Reset::of(0), Reset::None);
        assert_eq!(Reset::of(0x8253), Reset::Guilty);
        assert_eq!(Reset::of(0x8254), Reset::Innocent);
        assert_eq!(Reset::of(0x8255), Reset::Unknown);
    }

    /// A context of a display with `EGL_EXT_create_context_robustness` is
    /// asked to lose itself on a reset; one without asks nothing of it.
    /// Technique: partition. Oracle: specification
    /// (`EGL_EXT_create_context_robustness`).
    #[test]
    fn a_context_is_made_robust_where_its_display_offers_it() {
        const GL_RESET_NOTIFICATION_STRATEGY: u32 = 0x8256;
        const GL_LOSE_CONTEXT_ON_RESET: i32 = 0x8252;
        assert_eq!(
            context_attributes(true),
            [
                khronos::EGL_CONTEXT_MAJOR_VERSION,
                3,
                khronos::EGL_CONTEXT_RESET_NOTIFICATION_STRATEGY,
                khronos::EGL_LOSE_CONTEXT_ON_RESET,
                khronos::EGL_NONE,
            ]
        );
        assert_eq!(
            context_attributes(false),
            [khronos::EGL_CONTEXT_MAJOR_VERSION, 3, khronos::EGL_NONE]
        );
        // A context that is asked whether it was reset loses itself on one,
        // as GL says (`GL_RESET_NOTIFICATION_STRATEGY`): llvmpipe's display
        // offers robustness, and its context is of 3.2 (measured on the
        // build machines, strategy 0x8252).
        let display = Display::surfaceless().expect("the surfaceless display");
        let context = Context::new(&display).expect("a context");
        context.egl.current(None).expect("current");
        let strategy = raw::gl_integer(GL_RESET_NOTIFICATION_STRATEGY);
        println!(
            "robust display {}, reset watched {}, strategy {strategy:#x}",
            display.inner.robustness,
            context.reset.is_some()
        );
        if context.reset.is_some() {
            assert_eq!(strategy, GL_LOSE_CONTEXT_ON_RESET);
        }
    }

    /// Verifies: GR-24. Technique: boundary. Oracle: specification.
    #[test]
    fn texture_storage_is_refused_a_side_gl_does_not_take_before_gl_is_called() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let context = Context::new(&display).expect("a context");
        context.egl.current(None).expect("current");
        let maximum = context.maximum_texture();
        assert!(!raw::texture_storage(0, 1));
        assert!(!raw::texture_storage(1, 0));
        assert!(!raw::texture_storage(maximum + 1, 1));
        assert!(!raw::texture_storage(1, u32::MAX));
    }

    /// Verifies: GR-23. Technique: boundary. Oracle: specification.
    #[test]
    fn a_draw_of_no_instance_or_more_than_gl_counts_is_refused() {
        // Each refused before GL is called, so no context is needed.
        assert!(!raw::draw_instances(0));
        assert!(!raw::draw_instances(usize::MAX));
        assert!(!raw::draw_instances(1 << 31));
    }

    /// Verifies: GR-7. Technique: partition. Oracle: specification.
    #[test]
    fn parallel_compiling_is_asked_only_of_a_context_that_names_it() {
        // Refused before EGL is asked, so no context is needed.
        assert!(raw::compiler_threads("").is_none());
        assert!(raw::compiler_threads("GL_KHR_parallel_shader_compiles GL_OES_x").is_none());
    }
}
