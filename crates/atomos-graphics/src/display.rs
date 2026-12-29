// SPDX-License-Identifier: Apache-2.0

//! An EGL display: the surfaceless platform's, which draws without any
//! output and is what the headless compositor and every test draw on, or a
//! GBM device's (the `gbm` module).
//!
//! A display knows the DRM node it draws on, which a compositor tells its
//! clients as their main device (`zwp_linux_dmabuf_v1`'s feedback): Mesa's
//! Wayland clients draw on the GPU only on a device they are told. A GBM
//! display is made on its node. The surfaceless platform chooses its device
//! itself -- the first render node Mesa has a driver for, else its software
//! device -- and is asked which (`EGL_EXT_device_query`): the device's
//! render node (`EGL_EXT_device_drm_render_node`), held to be a DRM render
//! node by its file. A render node a software rasteriser draws on -- Mesa
//! can load its software rasteriser on a DRM device (`kms_swrast`) -- is
//! told to no client ([`Renderer::node`](crate::Renderer::node)): Mesa's
//! clients would take the node for a GPU they draw on. On a machine
//! without a DRM device the surfaceless display is Mesa's software device,
//! which names no render node.

use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::gbm::{is_render_number, is_software};
use crate::khronos;
use crate::raw;

/// An initialised EGL display, and what it can do. It is `!Send`: EGL's
/// current context is a thread's, and everything made on a display is
/// used on the thread that made it.
#[derive(Debug, Clone)]
pub struct Display {
    pub(crate) inner: Rc<Inner>,
}

/// What a display holds, shared by every context made on it.
#[derive(Debug)]
pub(crate) struct Inner {
    /// The display (GR-1).
    pub(crate) handle: raw::DisplayHandle,
    /// The config every context and surface of the display is made with,
    /// where it needs one: none on the surfaceless platform, which makes
    /// contexts without (`EGL_KHR_no_config_context`).
    pub(crate) config: Option<raw::ConfigHandle>,
    /// The EGL version the display speaks, major and minor.
    pub(crate) version: (i32, i32),
    /// The dmabuf queries, where the display has them (GR-7).
    pub(crate) dmabuf: Option<raw::DmabufQueries>,
    /// Whether the display makes contexts told of a reset of the graphics
    /// unit (`EGL_EXT_create_context_robustness`).
    pub(crate) robustness: bool,
    /// Whether the display makes fences of the kernel's own, a descriptor
    /// another process waits for (`EGL_ANDROID_native_fence_sync`).
    pub(crate) native_fences: bool,
    /// The GBM device of a GBM display, which the EGL display is made on and
    /// must outlive it (GR-1); it terminates the display when it goes.
    pub(crate) device: Option<crate::gbm::Device>,
    /// The device number of the DRM node the display's clients are told to
    /// draw on: for a GBM display, the render node of the GPU whose card it
    /// is made on, or the card itself where the GPU has none; for a
    /// surfaceless display, the render node its EGL device names; or why it
    /// names none.
    pub(crate) node: Result<u64, Nodeless>,
    /// The files of the DRM device a surfaceless display draws on, where
    /// its EGL device names a render node.
    pub(crate) files: Option<DeviceFiles>,
    /// What becomes of a context of the display no renderer holds, once
    /// released: kept for the next renderer on the surfaceless display
    /// (GR-14), destroyed on a GBM display, whose device goes with it.
    pub(crate) retire: fn(&raw::DisplayHandle, &raw::ContextHandle),
}

impl Display {
    /// The surfaceless platform's display (`EGL_MESA_platform_surfaceless`):
    /// Mesa's GPU driver where the machine has a render node it may open, its
    /// software renderer where it has none; and the render node it draws
    /// on, as its EGL device names it.
    ///
    /// # Errors
    ///
    /// When the platform has no display, its EGL is older than 1.5, or it
    /// lacks `EGL_KHR_no_config_context` or `EGL_KHR_surfaceless_context`.
    pub fn surfaceless() -> Result<Self, Error> {
        let native = raw::NativeDisplay {
            platform: khronos::EGL_PLATFORM_SURFACELESS_MESA,
            pointer: std::ptr::null_mut(),
        };
        let mut learned = SURFACELESS_NODE
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (handle, version) = raw::display(native)?;
        let located = learned
            .get_or_insert_with(|| device_files(&handle).and_then(located))
            .clone();
        drop(learned);
        let node = located.clone().map(|(number, _)| number);
        let files = located.ok().map(|(_, files)| files);
        let extensions = checked(&handle, version)?;
        required(&extensions, "EGL_KHR_no_config_context")?;
        Ok(Self {
            inner: Rc::new(Inner {
                dmabuf: raw::dmabuf_queries(&extensions),
                robustness: has(&extensions, ROBUSTNESS),
                native_fences: has(&extensions, NATIVE_FENCES),
                node,
                files,
                handle,
                version,
                config: None,
                device: None,
                retire: crate::renderer::keep,
            }),
        })
    }

    /// The EGL version the display speaks, major and minor.
    #[must_use]
    pub fn version(&self) -> (i32, i32) {
        self.inner.version
    }
}

/// The extension of a display whose contexts are told of a reset of the
/// graphics unit.
pub(crate) const ROBUSTNESS: &str = "EGL_EXT_create_context_robustness";

/// The extension of a display whose fences are the kernel's own.
pub(crate) const NATIVE_FENCES: &str = "EGL_ANDROID_native_fence_sync";

/// Whether the space-separated `extensions` name `name`.
pub(crate) fn has(extensions: &str, name: &str) -> bool {
    extensions
        .split_ascii_whitespace()
        .any(|extension| extension == name)
}

/// The render node of the process's surfaceless display, or why it names
/// none, learned once, as the display is first had and initialised. Mesa
/// (25.0.7, measured on the build machines) forgets the display's device
/// when it is had and initialised again in the process --
/// `eglQueryDisplayAttribEXT` then answers with no device and no error --
/// and EGL keeps one surfaceless display a process, never terminated
/// (GR-1), so what its first initialisation learned holds for every later
/// one. The lock is held from the initialisation to the answer, so that no
/// other thread's initialisation comes between them.
static SURFACELESS_NODE: Mutex<Option<Result<(u64, DeviceFiles), Nodeless>>> = Mutex::new(None);

/// The files of the DRM device a surfaceless display draws on, as its EGL
/// device names them: its render node, and its primary node -- the card --
/// where EGL names one (`EGL_DRM_DEVICE_FILE_EXT`). Only their names: the
/// compositor opens neither (decision 0293).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFiles {
    /// The render node's file, `/dev/dri/renderD128`.
    pub render: PathBuf,
    /// The primary node's file, `/dev/dri/card0`, where EGL names it.
    pub primary: Option<PathBuf>,
}

/// Why a display tells its clients of no DRM node: they then draw in
/// software, into shared memory.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Nodeless {
    /// EGL cannot say which device a display is made on: it advertises no
    /// `EGL_EXT_device_query` among its client extensions.
    #[error("EGL cannot say which device the display is made on (no EGL_EXT_device_query)")]
    Unqueried,
    /// EGL named no device of the display.
    #[error("EGL named no device of the display (EGL error {code:#x})")]
    NoDevice {
        /// `eglGetError`'s code.
        code: i32,
    },
    /// The display's device names no render node: Mesa's software device,
    /// which answers with none and `EGL_SUCCESS` (Mesa 25.0.7, measured), a
    /// DRM device without one, or a device that has no such string
    /// (`EGL_BAD_PARAMETER`).
    #[error("the display's device names no DRM render node (EGL said {code:#x})")]
    NoRenderNode {
        /// `eglGetError`'s code.
        code: i32,
    },
    /// The file the display's device names as its render node could not be
    /// asked what it is.
    #[error("the render node {path:?} the display's device names could not be asked: {kind}")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        kind: io::ErrorKind,
    },
    /// The file the display's device names as its render node is no DRM
    /// render node: not a character device of DRM's major number and a
    /// render node's minor.
    #[error("the file {path:?} the display's device names is no DRM render node")]
    NotRenderNode {
        /// The file.
        path: PathBuf,
    },
    /// The render node is drawn on by a software rasteriser, which Mesa
    /// loads on a node it has no driver for: a client told it would take it
    /// for a GPU.
    #[error("the display's render node is drawn on by {renderer}, a software rasteriser")]
    Software {
        /// What GL said it renders with.
        renderer: String,
    },
}

/// The files the surfaceless display `handle`'s EGL device names (GR-21):
/// its render node's, or why there is none, and its primary node's where it
/// names one -- Mesa's software device names none and says
/// `EGL_BAD_PARAMETER` (Mesa 25.0.7, measured).
fn device_files(handle: &raw::DisplayHandle) -> Result<(Vec<u8>, Option<Vec<u8>>), Nodeless> {
    let queries = raw::client_extensions()
        .as_deref()
        .and_then(raw::device_queries)
        .ok_or(Nodeless::Unqueried)?;
    let device = queries.device(handle);
    let device = device.map_err(|code| Nodeless::NoDevice { code })?;
    let primary = queries
        .string(device, khronos::EGL_DRM_DEVICE_FILE_EXT)
        .ok();
    let render = queries
        .string(device, khronos::EGL_DRM_RENDER_NODE_FILE_EXT)
        .map_err(|code| Nodeless::NoRenderNode { code });
    render.map(|render| (render, primary))
}

/// The device number of the render node `render` names, with the device's
/// files -- their names as EGL gave their bytes, never read lossily --,
/// once the file is a DRM render node's.
fn located((render, primary): (Vec<u8>, Option<Vec<u8>>)) -> Result<(u64, DeviceFiles), Nodeless> {
    let render = PathBuf::from(OsString::from_vec(render));
    let primary = primary.map(|primary| PathBuf::from(OsString::from_vec(primary)));
    render_node_number(render.clone()).map(|number| (number, DeviceFiles { render, primary }))
}

/// The device number of the render node `path` names, once its file is a
/// DRM render node's.
fn render_node_number(path: PathBuf) -> Result<u64, Nodeless> {
    match std::fs::metadata(&path) {
        Ok(metadata) => render_number(path, metadata.file_type().is_char_device(), metadata.rdev()),
        Err(error) => Err(Nodeless::Unreadable {
            path,
            kind: error.kind(),
        }),
    }
}

/// `number`, the device number of the file `path`, where the file is a
/// character device (`character`) of a DRM render node's number.
fn render_number(path: PathBuf, character: bool, number: u64) -> Result<u64, Nodeless> {
    if character && is_render_number(number) {
        return Ok(number);
    }
    Err(Nodeless::NotRenderNode { path })
}

/// What a display's clients are told is the node they draw on, of the
/// display's `node` and `renderer`, what GL renders with: a surfaceless
/// display's only where a GPU's driver draws on it, since Mesa's clients
/// take a node they are told for a GPU they draw on; a GBM display's
/// (`scanned`) node whatever draws on it, the compositor scanning out
/// from it -- the desktop machine's software drawing on its card tells
/// clients the card (decision 0113's amendment of 2026-12-26 names the
/// question).
pub(crate) fn advertised_node(
    node: &Result<u64, Nodeless>,
    scanned: bool,
    renderer: &str,
) -> Result<u64, Nodeless> {
    let number = node.clone()?;
    if !scanned && is_software(renderer) {
        return Err(Nodeless::Software {
            renderer: renderer.to_owned(),
        });
    }
    Ok(number)
}

/// The display's extensions, once its version is checked to be 1.5 or
/// newer and it has `EGL_KHR_surfaceless_context`, which every context of
/// this crate is first made current with.
pub(crate) fn checked(
    handle: &raw::DisplayHandle,
    (major, minor): (i32, i32),
) -> Result<String, Error> {
    if (major, minor) < (1, 5) {
        return Err(Error::Version { major, minor });
    }
    let extensions = raw::query_string(handle, khronos::EGL_EXTENSIONS)?;
    required(&extensions, "EGL_KHR_surfaceless_context")?;
    Ok(extensions)
}

/// Whether the space-separated `extensions` name `name`.
pub(crate) fn required(extensions: &str, name: &'static str) -> Result<(), Error> {
    if has(extensions, name) {
        return Ok(());
    }
    Err(Error::EglExtension { name })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::{
        Display, Nodeless, advertised_node, checked, located, render_node_number, render_number,
        required,
    };
    use crate::error::Error;
    use crate::gbm::is_render_number;
    use crate::renderer::Renderer;

    /// `makedev(226, 128)`, the first render node's device number.
    const RENDER_D128: u64 = (226 << 8) | 128;

    /// `makedev(226, 0)`, the first primary node's.
    const CARD0: u64 = 226 << 8;

    /// Technique: equivalence partitioning over the machines a surfaceless
    /// display is made on -- a GPU Mesa drives, a render node only its
    /// software rasteriser draws on, no DRM device at all (every build
    /// machine). Oracle: `EGL_EXT_device_query` and
    /// `EGL_EXT_device_drm_render_node` (Khronos), a device without a render
    /// node answering with none -- Mesa's software device, which advertises
    /// the extension, with `EGL_SUCCESS` (Mesa 25.0.7, measured) -- and the
    /// rule that a node is told only where a GPU's driver draws on it.
    #[test]
    fn the_surfaceless_display_tells_the_render_node_a_gpu_draws_on_and_otherwise_why_not() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let renderer = Renderer::new(&display).expect("a renderer");
        match renderer.node() {
            Ok(number) => {
                assert!(is_render_number(number), "{number:#x}");
                let files = renderer.device_files().expect("the device's files");
                assert!(files.render.starts_with("/dev/dri/"), "{files:?}");
                assert!(!renderer.is_software(), "{}", renderer.name());
            }
            Err(Nodeless::Software { renderer: name }) => {
                assert!(renderer.is_software(), "{name}");
                assert!(
                    display
                        .inner
                        .node
                        .as_ref()
                        .is_ok_and(|n| is_render_number(*n))
                );
            }
            Err(Nodeless::NoRenderNode { code }) => {
                // EGL_SUCCESS: Mesa's software device, which every build
                // machine's surfaceless display is, names none, and no
                // file of a device.
                assert_eq!(code, 0x3000);
                assert_eq!(renderer.device_files(), None);
                assert!(renderer.is_software(), "{}", renderer.name());
            }
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
        // The importer tells clients the same.
        let importer = renderer.importer().expect("an importer");
        assert_eq!(importer.device(), renderer.node().ok());
    }

    /// Technique: state transition -- the process's surfaceless display had
    /// and initialised again. Oracle: GR-1, one surfaceless display a
    /// process: what its first initialisation learned of its device holds,
    /// although Mesa (25.0.7) then answers `eglQueryDisplayAttribEXT` with
    /// no device.
    #[test]
    fn the_surfaceless_display_had_again_names_what_it_named_first() {
        let first = Display::surfaceless().expect("the surfaceless display");
        let again = Display::surfaceless().expect("the surfaceless display, again");
        assert_eq!(again.inner.node, first.inner.node);
        // The device's answer: its render node, or none it names (every
        // build machine's software device).
        assert!(
            matches!(again.inner.node, Ok(_) | Err(Nodeless::NoRenderNode { .. })),
            "{:?}",
            again.inner.node
        );
    }

    /// Technique: equivalence partitioning of the file a device names --
    /// a DRM render node, a primary node, a character device of another
    /// major, no character device, no file. Oracle: DRM's numbering
    /// (`<drm/drm.h>`'s minors: render nodes from 128) and `stat(2)`.
    #[test]
    fn only_a_drm_render_node_s_file_is_told() {
        let path = PathBuf::from("/dev/dri/renderD128");
        assert_eq!(
            render_number(path.clone(), true, RENDER_D128),
            Ok(RENDER_D128)
        );
        let not = Err(Nodeless::NotRenderNode { path: path.clone() });
        assert_eq!(render_number(path.clone(), true, CARD0), not);
        assert_eq!(render_number(path.clone(), false, RENDER_D128), not);
        // A regular file: this crate's manifest.
        let manifest = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        assert_eq!(
            render_node_number(manifest.clone()),
            Err(Nodeless::NotRenderNode { path: manifest })
        );
        // A device's files, its render node's no render node: refused, the
        // primary node's name with it.
        assert_eq!(
            located((b"/dev/null".to_vec(), Some(b"/dev/dri/card0".to_vec()))),
            Err(Nodeless::NotRenderNode {
                path: PathBuf::from("/dev/null")
            })
        );
        // /dev/null: a character device, of the memory devices' major 1.
        assert_eq!(
            render_node_number(PathBuf::from("/dev/null")),
            Err(Nodeless::NotRenderNode {
                path: PathBuf::from("/dev/null")
            })
        );
        assert_eq!(
            render_node_number(PathBuf::from("/dev/dri/atomos-no-such-node")),
            Err(Nodeless::Unreadable {
                path: PathBuf::from("/dev/dri/atomos-no-such-node"),
                kind: io::ErrorKind::NotFound,
            })
        );
    }

    /// Technique: decision table over a node named or not, the display a
    /// GBM one or surfaceless, and the renderer a GPU's driver or a
    /// software rasteriser. Oracle: the rule of `advertised_node` -- a GBM
    /// display's node is told whatever draws, the compositor scanning out
    /// from it; a surfaceless display's only where a GPU's driver draws on
    /// it.
    #[test]
    fn a_node_is_told_where_a_gpu_draws_on_it_or_the_compositor_scans_out_from_it() {
        let llvmpipe = "llvmpipe (LLVM 19.1.7, 256 bits)";
        let iris = "Mesa Intel(R) Graphics (ADL GT2)";
        assert_eq!(
            advertised_node(&Ok(RENDER_D128), false, iris),
            Ok(RENDER_D128)
        );
        assert_eq!(
            advertised_node(&Ok(RENDER_D128), false, llvmpipe),
            Err(Nodeless::Software {
                renderer: llvmpipe.to_owned()
            })
        );
        assert_eq!(advertised_node(&Ok(CARD0), true, llvmpipe), Ok(CARD0));
        assert_eq!(
            advertised_node(&Ok(RENDER_D128), true, iris),
            Ok(RENDER_D128)
        );
        let none = Err(Nodeless::NoRenderNode { code: 0x300C });
        assert_eq!(advertised_node(&none, false, iris), none);
        assert_eq!(
            advertised_node(&Err(Nodeless::Unqueried), true, iris),
            Err(Nodeless::Unqueried)
        );
    }

    /// Technique: one case per reason. Oracle: each says what is missing
    /// and, where there is one, the file or EGL's code.
    #[test]
    fn each_reason_for_no_node_says_itself() {
        let said = [
            Nodeless::Unqueried,
            Nodeless::NoDevice { code: 0x3008 },
            Nodeless::NoRenderNode { code: 0x300C },
            Nodeless::Unreadable {
                path: PathBuf::from("/dev/dri/renderD128"),
                kind: io::ErrorKind::PermissionDenied,
            },
            Nodeless::NotRenderNode {
                path: PathBuf::from("/dev/null"),
            },
            Nodeless::Software {
                renderer: String::from("softpipe"),
            },
        ]
        .map(|why| why.to_string());
        assert_eq!(
            said,
            [
                "EGL cannot say which device the display is made on (no EGL_EXT_device_query)",
                "EGL named no device of the display (EGL error 0x3008)",
                "the display's device names no DRM render node (EGL said 0x300c)",
                "the render node \"/dev/dri/renderD128\" the display's device names could not be asked: permission denied",
                "the file \"/dev/null\" the display's device names is no DRM render node",
                "the display's render node is drawn on by softpipe, a software rasteriser",
            ]
        );
    }

    #[test]
    fn the_surfaceless_display_speaks_egl_1_5_at_least() {
        let display = Display::surfaceless().expect("the surfaceless display");
        assert!(display.version() >= (1, 5), "{:?}", display.version());
        // A second display of the same platform is the same EGL display,
        // initialised again, which nothing terminates (GR-1).
        let again = Display::surfaceless().expect("the surfaceless display, again");
        assert_eq!(again.version(), display.version());
    }

    #[test]
    fn an_old_egl_or_a_missing_extension_is_refused() {
        let display = Display::surfaceless().expect("the surfaceless display");
        assert!(matches!(
            checked(&display.inner.handle, (1, 4)),
            Err(Error::Version { major: 1, minor: 4 })
        ));
        assert!(required("EGL_A EGL_B", "EGL_B").is_ok());
        assert!(matches!(
            required("EGL_A EGL_BB", "EGL_B"),
            Err(Error::EglExtension { name: "EGL_B" })
        ));
    }
}
