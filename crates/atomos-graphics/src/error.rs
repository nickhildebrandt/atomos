// SPDX-License-Identifier: Apache-2.0

//! What can go wrong talking to Mesa, each failure with the code EGL or GL
//! gave for it and what was being done.

use std::fmt;

use crate::geometry::{Rect, Size};
use crate::layout::Misplaced;
use crate::upload::Misfit;

/// What the renderer was doing when GL said it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Making its programs, buffers and state.
    Setup,
    /// Uploading a texture.
    Upload,
    /// Uploading a part of a texture.
    Update,
    /// Making an offscreen framebuffer.
    Offscreen,
    /// Drawing a frame.
    Draw,
    /// Reading pixels back.
    Read,
    /// Binding a texture to a client's buffer imported.
    Import,
}

impl fmt::Display for Operation {
    /// What was being done, as a sentence continues it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Setup => "setting the renderer up",
            Self::Upload => "uploading a texture",
            Self::Update => "uploading a part of a texture",
            Self::Offscreen => "making an offscreen framebuffer",
            Self::Draw => "drawing a frame",
            Self::Read => "reading pixels back",
            Self::Import => "binding a texture to a client's buffer",
        })
    }
}

atomos_error::error! {
    /// A failure of EGL, GL or GBM, or of what was asked of them.
    #[derive(Debug)]
    pub enum Error {
        /// No EGL display could be had or initialised for the platform.
        #[error("no EGL display could be had for the platform (EGL error {code:#x})")]
        Display {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// EGL lacks a client extension (one of EGL itself, not of a display)
        /// that choosing a device needs.
        #[error("EGL lacks the client extension {name}")]
        EglClientExtension {
            /// The extension.
            name: &'static str,
        },
        /// EGL names an extension but gives no entry point for one of its
        /// calls (`eglGetProcAddress`).
        #[error("EGL gives no entry point for {name}")]
        EntryPoint {
            /// The call's name.
            name: &'static str,
        },
        /// The machine's EGL devices could not be asked (`eglQueryDevicesEXT`).
        #[error("the machine's EGL devices could not be asked (EGL error {code:#x})")]
        Devices {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// None of the machine's EGL devices gave a display that initialised.
        #[error("none of the machine's {devices} EGL devices gave a display")]
        NoDevice {
            /// How many devices EGL named.
            devices: usize,
        },
        /// The driver Mesa draws an EGL display with could not be asked
        /// (`eglGetDisplayDriverName`).
        #[error("the driver of the EGL display could not be asked (EGL error {code:#x})")]
        DriverName {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The display speaks an EGL older than 1.5.
        #[error("the EGL display speaks EGL {major}.{minor}, and 1.5 is needed")]
        Version {
            /// The major version.
            major: i32,
            /// The minor version.
            minor: i32,
        },
        /// The display lacks an extension the renderer needs.
        #[error("the EGL display lacks {name}")]
        EglExtension {
            /// The extension.
            name: &'static str,
        },
        /// The context lacks an extension the renderer needs.
        #[error("the GL context lacks {name}")]
        GlExtension {
            /// The extension.
            name: &'static str,
        },
        /// OpenGL ES could not be made the thread's API.
        #[error("OpenGL ES could not be bound (EGL error {code:#x})")]
        Api {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The display's configs could not be asked.
        #[error("the display's configs could not be asked (EGL error {code:#x})")]
        Config {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// No config of the display draws OpenGL ES, of 3 or of 2, into a GBM
        /// surface of XRGB8888; one with 2 alone is [`Error::BelowFloor`].
        #[error("no config of the display draws OpenGL ES into a GBM surface of XRGB8888")]
        NoConfig,
        /// The GLES context could not be made.
        #[error("the GLES context could not be made (EGL error {code:#x})")]
        Context {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The context could not be made current on this thread.
        #[error("the GLES context could not be made current (EGL error {code:#x})")]
        Current {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The file a GBM display was to be made on is no DRM node: GBM makes
        /// a device of any descriptor, and one of another file fails at its
        /// first surface (GR-16).
        #[error("the file a GBM device was to be made on is no DRM node")]
        NoDrmNode,
        /// The GBM device could not be made on the DRM node.
        #[error("no GBM device could be made on the DRM node")]
        Device(#[source] std::io::Error),
        /// A GBM surface could not be made.
        #[error("a GBM surface of {size} could not be made")]
        GbmSurface {
            /// The size asked.
            size: Size,
            /// What GBM said.
            #[source]
            source: std::io::Error,
        },
        /// A client's buffer could not be imported on the GBM device for
        /// scanout.
        #[error("a client's buffer of {size} could not be imported for scanout")]
        GbmImport {
            /// Its size.
            size: Size,
            /// What GBM said.
            #[source]
            source: std::io::Error,
        },
        /// The EGL surface on a GBM surface could not be made.
        #[error("the EGL surface on the GBM surface could not be made (EGL error {code:#x})")]
        Surface {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// A GBM surface has no buffer free to draw into: every one is still
        /// held for scanout.
        #[error("the GBM surface has no buffer free to draw into")]
        NoFreeBuffer,
        /// A surface's attribute could not be asked.
        #[error("a surface's attribute could not be asked (EGL error {code:#x})")]
        Query {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// A string of EGL or of a display could not be asked
        /// (`eglQueryString`).
        #[error("the EGL string {name:#x} could not be asked (EGL error {code:#x})")]
        StringQuery {
            /// The name of the string asked, such as `EGL_EXTENSIONS`.
            name: i32,
            /// `eglGetError`'s code.
            code: i32,
        },
        /// A fence could not be made, or EGL failed a wait for it.
        #[error("a fence could not be made or waited for (EGL error {code:#x})")]
        Fence {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The graphics unit lacks a part of atomos's floor (D-20261224-1343).
        #[error("{0}")]
        BelowFloor(crate::Shortfall),
        /// An attribute of an instance array was refused before GL was told of
        /// it: its location is beyond what a vertex shader reads, it has no
        /// component or more than four, or it does not lie within one stride.
        #[error("the instance attribute at location {location} lies beyond what GL reads")]
        Attribute {
            /// Its location.
            location: u32,
        },
        /// The bytes handed to a draw are no whole number of instances.
        #[error("{length} bytes are no whole number of instances of {stride} bytes")]
        Instances {
            /// How many bytes.
            length: usize,
            /// The bytes of one instance.
            stride: usize,
        },
        /// The thread that waits for the read backs' fences, or the descriptor
        /// it tells by, could not be made.
        #[error("the read backs' waiting thread could not be started")]
        Waiter(#[source] std::io::Error),
        /// The read backs' waiting thread ended: it panicked.
        #[error("the read backs' waiting thread has ended")]
        WaiterGone,
        /// The GPU did not finish a read back in time.
        #[error("the GPU did not finish a read back within {} s", within.as_secs())]
        Late {
            /// How long it was waited for.
            within: std::time::Duration,
        },
        /// The pixels of a read back could not be mapped: GL said the mapping
        /// failed or its contents were lost.
        #[error("the pixels read back could not be mapped")]
        Unmapped,
        /// The frame could not be swapped to the front.
        #[error("the frame could not be swapped to the front (EGL error {code:#x})")]
        Swap {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// `LIBGL_ALWAYS_SOFTWARE` puts EGL on the software rasteriser while
        /// `GBM_ALWAYS_SOFTWARE` leaves the GBM device on the hardware driver:
        /// Mesa (25.0.7) then calls a null pointer at the first swap.
        #[error(
            "LIBGL_ALWAYS_SOFTWARE is set without GBM_ALWAYS_SOFTWARE, which would put EGL and GBM on two drivers"
        )]
        SoftwareForEglOnly,
        /// An object another renderer made was handed to this one: its names
        /// mean nothing in this renderer's context (GR-3).
        #[error("the {what} was made by another renderer")]
        Foreign {
            /// What was handed over.
            what: &'static str,
        },
        /// The GBM surface's front buffer could not be locked for scanout.
        #[error("the GBM surface's front buffer could not be locked for scanout")]
        FrontBuffer,
        /// A buffer locked for scanout could not be shared as a DMA-BUF.
        #[error("a buffer locked for scanout could not be shared as a DMA-BUF")]
        Share,
        /// A client's DMA-BUFs could not be made an image of.
        #[error("a client's buffer could not be imported (EGL error {code:#x})")]
        Import {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// A client's buffer of no plane, or of more than a buffer has.
        #[error("a buffer of {count} planes, where one to four are imported")]
        Planes {
            /// The planes it has.
            count: usize,
        },
        /// A client's buffer of a format and modifier the display does not
        /// import.
        #[error(
            "the format {fourcc:#010x} with the modifier {modifier:#x} is not one the display imports"
        )]
        Unimported {
            /// Its DRM format.
            fourcc: u32,
            /// Its DRM format modifier.
            modifier: u64,
        },
        /// A plane's descriptor is no DMA-BUF.
        #[error("plane {plane}'s descriptor is no DMA-BUF")]
        NotDmabuf {
            /// The plane.
            plane: usize,
        },
        /// A client's planes do not lie inside their DMA-BUFs.
        #[error(transparent)]
        Misplaced(#[from] Misplaced),
        /// Pixels were to be uploaded into a texture that is a client's buffer
        /// imported, which is sampled where it lies and holds no pixels of its
        /// own.
        #[error("the texture is a client's buffer imported, which holds no pixels to upload into")]
        Imported,
        /// A buffer for a cursor plane could not be made or written.
        #[error("a cursor buffer of {size} could not be made or written")]
        CursorBuffer {
            /// Its size.
            size: Size,
            /// What GBM said.
            #[source]
            source: std::io::Error,
        },
        /// The pixels written into a cursor buffer are not its size.
        #[error("{bytes} bytes are no picture of {size} in ARGB8888")]
        CursorPixels {
            /// The buffer's size.
            size: Size,
            /// The bytes handed over.
            bytes: usize,
        },
        /// The dmabuf formats could not be asked.
        #[error("the dmabuf formats could not be asked (EGL error {code:#x})")]
        Dmabuf {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The size holds no pixel.
        #[error("the size {size} holds no pixel")]
        Empty {
            /// The size.
            size: Size,
        },
        /// The size is larger than GL takes.
        #[error("the size {size} is larger than GL's {maximum} pixels a side")]
        TooLarge {
            /// The size asked.
            size: Size,
            /// GL's largest side.
            maximum: u32,
        },
        /// A rectangle does not lie whole inside what it is of.
        #[error("the rectangle {rect} does not lie whole inside {size}")]
        Outside {
            /// The rectangle.
            rect: Rect,
            /// What it should lie inside.
            size: Size,
        },
        /// The pixels do not fit their geometry.
        #[error("the pixels do not fit their geometry")]
        Upload(#[from] Misfit),
        /// A shader did not compile.
        #[error("a shader did not compile: {log}")]
        Shader {
            /// GL's log.
            log: String,
        },
        /// A program did not link.
        #[error("a program did not link: {log}")]
        Link {
            /// GL's log.
            log: String,
        },
        /// An offscreen framebuffer is not complete.
        #[error("the offscreen framebuffer is not complete (status {status:#x})")]
        Framebuffer {
            /// `glCheckFramebufferStatus`'s value.
            status: u32,
        },
        /// GL said an operation failed.
        #[error("GL failed {operation} (GL error {code:#x})")]
        Gl {
            /// What was being done.
            operation: Operation,
            /// `glGetError`'s code.
            code: u32,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Operation};
    use crate::geometry::{Rect, Size};
    use crate::layout::Misplaced;
    use crate::upload::Misfit;

    #[test]
    fn each_failure_of_a_read_back_says_what_failed() {
        let said: Vec<String> = [
            Error::Fence { code: 0x300c },
            Error::Waiter(std::io::Error::from_raw_os_error(11)),
            Error::WaiterGone,
            Error::Late {
                within: crate::FINISHED_WITHIN,
            },
            Error::Unmapped,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "a fence could not be made or waited for (EGL error 0x300c)",
                "the read backs' waiting thread could not be started",
                "the read backs' waiting thread has ended",
                "the GPU did not finish a read back within 10 s",
                "the pixels read back could not be mapped",
            ]
        );
    }

    #[test]
    fn each_failure_says_what_failed_and_its_code() {
        let size = Size {
            width: 2,
            height: 3,
        };
        let said: Vec<String> = [
            Error::Display { code: 0x3001 },
            Error::Version { major: 1, minor: 4 },
            Error::EglExtension {
                name: "EGL_KHR_no_config_context",
            },
            Error::GlExtension {
                name: "GL_EXT_unpack_subimage",
            },
            Error::Api { code: 0x300c },
            Error::Config { code: 0x3005 },
            Error::NoConfig,
            Error::Context { code: 0x3006 },
            Error::Current { code: 0x3009 },
            Error::NoDrmNode,
            Error::Device(std::io::Error::from_raw_os_error(19)),
            Error::GbmSurface {
                size,
                source: std::io::Error::from_raw_os_error(12),
            },
            Error::GbmImport {
                size,
                source: std::io::Error::from_raw_os_error(22),
            },
            Error::Surface { code: 0x300b },
            Error::NoFreeBuffer,
            Error::SoftwareForEglOnly,
            Error::Swap { code: 0x300d },
            Error::Query { code: 0x300d },
            Error::StringQuery {
                name: 0x3055,
                code: 0x3001,
            },
            Error::Foreign { what: "texture" },
            Error::FrontBuffer,
            Error::Share,
            Error::CursorBuffer {
                size,
                source: std::io::Error::from_raw_os_error(12),
            },
            Error::CursorPixels { size, bytes: 5 },
            Error::Dmabuf { code: 0x300c },
            Error::BelowFloor(crate::Shortfall::Gles),
            Error::Attribute { location: 16 },
            Error::Instances {
                length: 5,
                stride: 4,
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "no EGL display could be had for the platform (EGL error 0x3001)",
                "the EGL display speaks EGL 1.4, and 1.5 is needed",
                "the EGL display lacks EGL_KHR_no_config_context",
                "the GL context lacks GL_EXT_unpack_subimage",
                "OpenGL ES could not be bound (EGL error 0x300c)",
                "the display's configs could not be asked (EGL error 0x3005)",
                "no config of the display draws OpenGL ES into a GBM surface of XRGB8888",
                "the GLES context could not be made (EGL error 0x3006)",
                "the GLES context could not be made current (EGL error 0x3009)",
                "the file a GBM device was to be made on is no DRM node",
                "no GBM device could be made on the DRM node",
                "a GBM surface of 2x3 could not be made",
                "a client's buffer of 2x3 could not be imported for scanout",
                "the EGL surface on the GBM surface could not be made (EGL error 0x300b)",
                "the GBM surface has no buffer free to draw into",
                "LIBGL_ALWAYS_SOFTWARE is set without GBM_ALWAYS_SOFTWARE, which would put EGL and GBM on two drivers",
                "the frame could not be swapped to the front (EGL error 0x300d)",
                "a surface's attribute could not be asked (EGL error 0x300d)",
                "the EGL string 0x3055 could not be asked (EGL error 0x3001)",
                "the texture was made by another renderer",
                "the GBM surface's front buffer could not be locked for scanout",
                "a buffer locked for scanout could not be shared as a DMA-BUF",
                "a cursor buffer of 2x3 could not be made or written",
                "5 bytes are no picture of 2x3 in ARGB8888",
                "the dmabuf formats could not be asked (EGL error 0x300c)",
                "the graphics unit offers OpenGL ES 3.0? no",
                "the instance attribute at location 16 lies beyond what GL reads",
                "5 bytes are no whole number of instances of 4 bytes",
            ]
        );
    }

    #[test]
    fn each_failure_to_choose_a_device_says_what_failed_and_its_code() {
        let said: Vec<String> = [
            Error::EglClientExtension {
                name: "EGL_EXT_platform_device",
            },
            Error::EntryPoint {
                name: "eglQueryDevicesEXT",
            },
            Error::Devices { code: 0x3001 },
            Error::NoDevice { devices: 2 },
            Error::DriverName { code: 0x3001 },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "EGL lacks the client extension EGL_EXT_platform_device",
                "EGL gives no entry point for eglQueryDevicesEXT",
                "the machine's EGL devices could not be asked (EGL error 0x3001)",
                "none of the machine's 2 EGL devices gave a display",
                "the driver of the EGL display could not be asked (EGL error 0x3001)",
            ]
        );
    }

    #[test]
    fn each_failure_to_draw_says_what_failed_and_its_code() {
        let size = Size {
            width: 2,
            height: 3,
        };
        let said: Vec<String> = [
            Error::Empty { size },
            Error::TooLarge { size, maximum: 1 },
            Error::Outside {
                rect: Rect::of(size),
                size,
            },
            Error::Upload(Misfit::Overflow),
            Error::Shader {
                log: "0:1(1): error".to_owned(),
            },
            Error::Link {
                log: "unresolved".to_owned(),
            },
            Error::Framebuffer { status: 0x8cd6 },
            Error::Gl {
                operation: Operation::Draw,
                code: 0x502,
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the size 2x3 holds no pixel",
                "the size 2x3 is larger than GL's 1 pixels a side",
                "the rectangle 2x3 at 0,0 does not lie whole inside 2x3",
                "the pixels do not fit their geometry",
                "a shader did not compile: 0:1(1): error",
                "a program did not link: unresolved",
                "the offscreen framebuffer is not complete (status 0x8cd6)",
                "GL failed drawing a frame (GL error 0x502)",
            ]
        );
    }

    #[test]
    fn each_refused_import_says_why() {
        let said: Vec<String> = [
            Error::Import { code: 0x3003 },
            Error::Planes { count: 5 },
            Error::Unimported {
                fourcc: 0x3432_5241,
                modifier: 0x0100_0000_0000_0002,
            },
            Error::NotDmabuf { plane: 1 },
            Error::Misplaced(Misplaced::Planes {
                given: 1,
                planes: 2,
            }),
            Error::Imported,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "a client's buffer could not be imported (EGL error 0x3003)",
                "a buffer of 5 planes, where one to four are imported",
                "the format 0x34325241 with the modifier 0x100000000000002 is not one the display imports",
                "plane 1's descriptor is no DMA-BUF",
                "1 planes, where the format has 2",
                "the texture is a client's buffer imported, which holds no pixels to upload into",
            ]
        );
    }

    #[test]
    fn each_operation_continues_a_sentence() {
        let said: Vec<String> = [
            Operation::Setup,
            Operation::Upload,
            Operation::Update,
            Operation::Offscreen,
            Operation::Draw,
            Operation::Read,
            Operation::Import,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "setting the renderer up",
                "uploading a texture",
                "uploading a part of a texture",
                "making an offscreen framebuffer",
                "drawing a frame",
                "reading pixels back",
                "binding a texture to a client's buffer",
            ]
        );
    }
}
