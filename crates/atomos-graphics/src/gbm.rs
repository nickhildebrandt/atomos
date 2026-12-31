// SPDX-License-Identifier: Apache-2.0

//! A display on a GBM device and the window surfaces made on it, whose
//! buffers the compositor's KMS backend scans out: everything of this crate
//! that needs a DRM node, which no build machine has, kept in this one file,
//! the GBM calls of the pointer's buffers ([`crate::CursorBuffer`]) among
//! them -- a renderer's [`crate::CursorDevice`] --, whose cursor plane
//! scans them out.
//!
//! A frame is drawn into the surface's back buffer through GL's own
//! framebuffer, upright, and [`GbmTarget::present`] swaps it to the front
//! and locks that buffer for scanout in the one order GBM allows (GR-10).
//! The buffer goes back to the surface when the returned
//! [`ScanoutBuffer`] is dropped -- after the flip that replaces it on
//! the screen.
//!
//! A pairing Mesa (25.0.7) gets wrong is refused before it fails: the
//! software rasteriser forced on EGL alone (`LIBGL_ALWAYS_SOFTWARE` without
//! `GBM_ALWAYS_SOFTWARE`) puts EGL and GBM on two drivers and calls a null
//! pointer at the first swap.

use std::env;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;
use std::rc::Rc;

use crate::age;
use crate::context::Shortfall;
use crate::cursor::{CursorDevice, Granted};
use crate::display::{self, Display, Inner};
use crate::error::Error;
use crate::format::Format;
use crate::geometry::Size;
use crate::khronos;
use crate::raw;
use crate::renderer::{EglContext, Frame, Renderer, made_here};

/// The format of every surface's buffers: XRGB8888, which every scanout
/// plane takes.
const SCANOUT: Format = Format::Xrgb8888;

/// The device major number of DRM nodes.
const DRM_MAJOR: u32 = 226;

/// Whether the device number `device` is a DRM node's.
fn is_drm_number(device: u64) -> bool {
    atomos_syscall::fs::major(device) == DRM_MAJOR
}

/// The first minor number of DRM render nodes (`DRM_MINOR_RENDER`'s base);
/// primary nodes are numbered from 0.
const RENDER_MINOR: u32 = 128;

/// Whether the device number `device` is a DRM render node's: what a
/// surfaceless display's EGL device must name before its clients are told
/// it ([`crate::display`]).
pub(crate) fn is_render_number(device: u64) -> bool {
    is_drm_number(device) && atomos_syscall::fs::minor(device) >= RENDER_MINOR
}

/// Where the kernel lists every character device by its numbers in sysfs.
const SYSFS_CHARACTER_DEVICES: &str = "/sys/dev/char";

/// The device number of the render node of the GPU whose DRM node is
/// `number`, as libdrm's `drmGetRenderDeviceNameFromFd` finds it: the
/// `renderD` entry, the first by name, among the nodes sysfs lists beside
/// the node (`<sysfs>/<major>:<minor>/device/drm`), by the numbers its
/// `dev` file says. `number` itself where the GPU has none -- a virtual
/// machine's card without 3D -- or sysfs says none.
fn render_node_of(sysfs: &Path, number: u64) -> u64 {
    let nodes = sysfs.join(format!(
        "{}:{}/device/drm",
        atomos_syscall::fs::major(number),
        atomos_syscall::fs::minor(number)
    ));
    let Ok(entries) = std::fs::read_dir(&nodes) else {
        return number;
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix("renderD").is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
        .min()
        .and_then(|name| std::fs::read_to_string(nodes.join(name).join("dev")).ok())
        .and_then(|said| {
            let (major, minor) = said.trim_end().split_once(':')?;
            Some(atomos_syscall::fs::device_number(
                major.parse().ok()?,
                minor.parse().ok()?,
            ))
        })
        .unwrap_or(number)
}

/// The device number of `node` where it is a DRM node -- a character device
/// of DRM's major number, the only file GBM may be handed (GR-16) -- and
/// none where it is any other file or cannot be asked.
pub(crate) fn drm_number(node: &OwnedFd) -> Option<u64> {
    node.try_clone()
        .and_then(|node| File::from(node).metadata())
        .ok()
        .filter(|metadata| metadata.file_type().is_char_device() && is_drm_number(metadata.rdev()))
        .map(|metadata| metadata.rdev())
}

/// Whether Mesa reads a variable's value as true, as its
/// `debug_parse_bool_option` does with false as the default.
pub(crate) fn is_true(value: Option<&OsStr>) -> bool {
    value.and_then(OsStr::to_str).is_some_and(|value| {
        ["1", "y", "yes", "t", "true"]
            .iter()
            .any(|truth| value.eq_ignore_ascii_case(truth))
    })
}

/// Whether the software rasteriser is forced on EGL but not on GBM.
fn is_software_for_egl_only(egl: Option<&OsStr>, gbm: Option<&OsStr>) -> bool {
    is_true(egl) && !is_true(gbm)
}

/// Whether `name`, what GL renders with, is one of Mesa's software
/// rasterisers.
pub(crate) fn is_software(name: &str) -> bool {
    name.starts_with("llvmpipe") || name.starts_with("softpipe")
}

/// A GBM device a display is made on, which terminates the display before
/// it goes: EGL's display holds the device's pointer (GR-1).
#[derive(Debug)]
pub(crate) struct Device {
    display: raw::DisplayHandle,
    // Declared after the display, so destroyed after it is terminated.
    /// The GBM device, which the pointer's buffers are made on too
    /// ([`crate::CursorBuffer`]).
    pub(crate) gbm: raw::GbmDevice,
    /// Whether the display says how old a surface's back buffer is
    /// (`EGL_EXT_buffer_age`).
    buffer_age: bool,
}

impl Drop for Device {
    fn drop(&mut self) {
        // GR-1: nothing of the display current on the thread when it is
        // terminated and the device goes.
        if raw::is_current_display(&self.display) {
            raw::release(&self.display);
        }
        raw::terminate(&self.display);
    }
}

impl Display {
    /// A display on the GBM device of the DRM node `node`
    /// (`EGL_KHR_platform_gbm`), with the config whose native visual is
    /// XRGB8888: the device is the display's, for as long as it lives. Its
    /// surfaces are made with [`GbmTarget::new`].
    ///
    /// # Errors
    ///
    /// When the node is no DRM node, the software rasteriser is forced on
    /// EGL alone, GBM cannot be had on the node, the display as for
    /// [`Display::surfaceless`], or no config draws OpenGL ES 3 into
    /// XRGB8888 -- [`Error::BelowFloor`] where one draws 2 alone.
    pub fn gbm(node: OwnedFd) -> Result<Self, Error> {
        display(node)
    }
}

/// The display on `node`'s GBM device.
fn display(node: OwnedFd) -> Result<Display, Error> {
    let node = raw::DrmNode::new(node).ok_or(Error::NoDrmNode)?;
    if is_software_for_egl_only(
        env::var_os("LIBGL_ALWAYS_SOFTWARE").as_deref(),
        env::var_os("GBM_ALWAYS_SOFTWARE").as_deref(),
    ) {
        return Err(Error::SoftwareForEglOnly);
    }
    let client_node = render_node_of(Path::new(SYSFS_CHARACTER_DEVICES), node.number());
    let device = raw::create_device(node)?;
    let (handle, version) = raw::display(device.native())?;
    let mut device = Device {
        display: handle.clone(),
        gbm: device,
        buffer_age: false,
    };
    let extensions = display::checked(&handle, version)?;
    device.buffer_age = display::required(&extensions, "EGL_EXT_buffer_age").is_ok();
    let config = chosen(scanout_configs(&handle)?)?;
    Ok(Display {
        inner: Rc::new(Inner {
            dmabuf: raw::dmabuf_queries(&extensions),
            robustness: display::has(&extensions, display::ROBUSTNESS),
            native_fences: display::has(&extensions, display::NATIVE_FENCES),
            node: Ok(client_node),
            files: None,
            handle,
            version,
            config: Some(config),
            device: Some(device),
            retire: raw::destroy_context,
        }),
    })
}

/// The configs of `handle` that draw OpenGL ES into a window of XRGB8888,
/// each with the APIs it renders (`EGL_RENDERABLE_TYPE`), in EGL's order:
/// asked of OpenGL ES 2, which every config of 3 renders too, so that one
/// question also says where the driver has 2 alone.
fn scanout_configs(handle: &raw::DisplayHandle) -> Result<Vec<(raw::ConfigHandle, i32)>, Error> {
    let attributes = [
        khronos::EGL_SURFACE_TYPE,
        khronos::EGL_WINDOW_BIT,
        khronos::EGL_RENDERABLE_TYPE,
        khronos::EGL_OPENGL_ES2_BIT,
        khronos::EGL_RED_SIZE,
        8,
        khronos::EGL_GREEN_SIZE,
        8,
        khronos::EGL_BLUE_SIZE,
        8,
        khronos::EGL_NONE,
    ];
    let count = raw::config_count(handle, &attributes)?;
    let configs = raw::choose_configs(handle, &attributes, count)?;
    let attribute = |config, name| raw::config_attribute(handle, config, name).unwrap_or(0);
    Ok(configs
        .into_iter()
        .filter(|config| {
            attribute(*config, khronos::EGL_NATIVE_VISUAL_ID) == SCANOUT.fourcc().cast_signed()
        })
        .map(|config| (config, attribute(config, khronos::EGL_RENDERABLE_TYPE)))
        .collect())
}

/// The first of a display's scanout `configs` -- each with the APIs it
/// renders -- that renders OpenGL ES 3. Where there is none the display is
/// below atomos's floor (D-20261224-1343) if a config of 2 alone is there,
/// said as a refused context of 3 says it; else it has no config at all.
fn chosen<C>(configs: impl IntoIterator<Item = (C, i32)>) -> Result<C, Error> {
    let mut gles_2 = false;
    for (config, renderable) in configs {
        if renderable & khronos::EGL_OPENGL_ES3_BIT != 0 {
            return Ok(config);
        }
        gles_2 = true;
    }
    Err(if gles_2 {
        Error::BelowFloor(Shortfall::Gles)
    } else {
        Error::NoConfig
    })
}

/// The surfaces a [`GbmTarget`] draws into: a GBM surface of XRGB8888 on
/// the display's device, the EGL window surface made on it, and the
/// context that draws into them. The target and every buffer locked from it
/// share it, so that the EGL surface, which GBM's release of a buffer calls
/// back into, is destroyed only after the last of them (GR-10).
#[derive(Debug)]
pub(crate) struct Window {
    context: Rc<EglContext>,
    surface: raw::SurfaceHandle,
    // Declared after the EGL surface, so dropped after it (GR-10).
    gbm: raw::GbmSurface,
}

impl Window {
    /// The EGL window surface, which frames make current with the context.
    pub(crate) fn surface(&self) -> &raw::SurfaceHandle {
        &self.surface
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // GR-10: the surface no longer current, so EGL destroys it now,
        // while its GBM surface is still there; every later call of the
        // renderer makes its context current again (GR-3).
        if self.context.is_current() {
            raw::release(&self.context.display().handle);
        }
        raw::destroy_surface(&self.context.display().handle, &self.surface);
    }
}

/// A surface on a display's GBM device that a renderer draws into and
/// whose frames are presented for scanout.
#[derive(Debug)]
pub struct GbmTarget {
    window: Rc<Window>,
    size: Size,
    buffer_age: bool,
}

impl GbmTarget {
    /// A surface of `size` on `renderer`'s display, scanned out and drawn
    /// into.
    ///
    /// # Errors
    ///
    /// When the display is not a GBM display, or GBM or EGL cannot make
    /// the surface.
    pub fn new(renderer: &Renderer, size: Size) -> Result<Self, Error> {
        let context = Rc::clone(&renderer.context);
        let display = context.display();
        let (Some(device), Some(config)) = (&display.device, display.config) else {
            return Err(Error::EglExtension {
                name: "EGL_KHR_platform_gbm",
            });
        };
        let buffer_age = device.buffer_age;
        let gbm = raw::create_surface(&device.gbm, size.width, size.height, SCANOUT.fourcc())
            .map_err(|source| Error::GbmSurface { size, source })?;
        let surface = raw::create_window_surface(&display.handle, config, &gbm)?;
        let window = Rc::new(Window {
            context,
            surface,
            gbm,
        });
        Ok(Self {
            window,
            size,
            buffer_age,
        })
    }

    /// The surface's size.
    #[must_use]
    pub fn size(&self) -> Size {
        self.size
    }

    /// A frame drawn into the surface's back buffer, upright.
    ///
    /// # Errors
    ///
    /// When another renderer made the target, every buffer of the surface
    /// is still held for scanout, or the context cannot be made current on
    /// the surface.
    pub fn frame<'r>(&mut self, renderer: &'r mut Renderer) -> Result<Frame<'r>, Error> {
        made_here(&renderer.context, &self.window.context, "GBM target")?;
        if !raw::has_free_buffers(&self.window.gbm) {
            return Err(Error::NoFreeBuffer);
        }
        let window = Some(Rc::clone(&self.window));
        Frame::begin(renderer, 0, window, self.size, false)
    }

    /// How many frames ago the buffer the next frame draws into was drawn
    /// (`EGL_EXT_buffer_age`): 1 where it holds the last frame, 2 the one
    /// before, and 0 where what it holds is unknown -- a buffer never drawn
    /// into, or a display that cannot say -- so that the whole frame is
    /// drawn. A compositor that knows its damage of the last frames draws
    /// only what changed since that frame. Asked before the frame begins,
    /// as the extension asks: the answer chooses the buffer.
    ///
    /// # Errors
    ///
    /// When another renderer made the target, every buffer of the surface
    /// is still held for scanout -- the question would choose one -- the
    /// context cannot be made current on the surface, or EGL refuses the
    /// question.
    pub fn buffer_age(&mut self, renderer: &mut Renderer) -> Result<u32, Error> {
        made_here(&renderer.context, &self.window.context, "GBM target")?;
        let window = &self.window;
        age::decided(raw::has_free_buffers(&window.gbm), self.buffer_age, || {
            window.context.current(Some(&window.surface))?;
            raw::query_surface(
                &window.context.display().handle,
                Some(&window.surface),
                khronos::EGL_BUFFER_AGE_EXT,
            )
        })
    }

    /// The frame drawn swapped to the front, and the front buffer locked
    /// for scanout: hold it until the flip that replaces it on the screen
    /// has completed, then drop it.
    ///
    /// # Errors
    ///
    /// When the swap fails, or GBM cannot lock the front buffer.
    pub fn present(&mut self) -> Result<ScanoutBuffer, Error> {
        let window = &self.window;
        window.context.current(Some(&window.surface))?;
        let display = &window.context.display().handle;
        let buffer = raw::swap_and_lock(display, &window.surface, &window.gbm)?;
        Ok(ScanoutBuffer {
            buffer,
            _window: Rc::clone(window),
        })
    }
}

/// A buffer of a [`GbmTarget`] locked for scanout by [`GbmTarget::present`]:
/// a KMS backend makes a framebuffer of its handle on the device
/// ([`ScanoutBuffer::handle`]) and holds it until the flip that replaces it
/// has completed.
/// It goes back to its surface when dropped, which it keeps alive until
/// then, even past its target (GR-10). It is `!Send`, as the surface is
/// its context's.
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<atomos_graphics::ScanoutBuffer>(); // GR-10: it stays with its surface.
/// ```
#[derive(Debug)]
pub struct ScanoutBuffer {
    // Declared before the window, so given back to its surface before the
    // surface may go.
    buffer: raw::GbmBuffer,
    // Held only to keep the EGL window surface alive while the buffer is
    // (GR-10): its release calls back into it.
    _window: Rc<Window>,
}

impl ScanoutBuffer {
    /// Its width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        raw::buffer_width(self.buffer.object())
    }

    /// Its height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        raw::buffer_height(self.buffer.object())
    }

    /// The bytes from one row to the next.
    #[must_use]
    pub fn stride(&self) -> u32 {
        raw::buffer_stride(self.buffer.object())
    }

    /// Its pixel format: XRGB8888, the one its surface is made of.
    #[must_use]
    pub fn format(&self) -> Format {
        SCANOUT
    }

    /// The buffer as a DMA-BUF: what the kernel asks the fences of its
    /// drawing of (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE`), which a KMS backend
    /// takes as it commits the frame.
    ///
    /// # Errors
    ///
    /// When GBM cannot export it.
    pub fn share(&self) -> Result<OwnedFd, Error> {
        raw::buffer_fd(self.buffer.object())
    }

    /// Its GEM handle on the DRM device the GBM display was made on, which
    /// a KMS backend makes a framebuffer of (`drmModeAddFB2`). It is valid
    /// while the buffer lives, and owned by GBM: never close it (GR-13).
    #[must_use]
    pub fn handle(&self) -> u32 {
        raw::buffer_handle(self.buffer.object())
    }
}

/// A client's buffer imported on a renderer's GBM device for scanout
/// (`gbm_bo_import`, GR-21): each of its planes' GEM handles on the DRM
/// device the display is made on, which a KMS backend makes a framebuffer
/// of. The handles are GBM's, valid while it lives and never closed by the
/// caller: the device's open is the renderer's too, whose import of the
/// same buffer as a texture GBM's driver shares the handle with, so a
/// handle closed by anyone else would be taken from under the texture. A
/// framebuffer made of them holds the buffer itself, so the import may go
/// once it is made.
#[derive(Debug)]
pub struct ImportedBuffer {
    // Holds the handles: destroyed, GBM gives them back.
    _import: raw::GbmImport,
    handles: Vec<u32>,
}

impl ImportedBuffer {
    /// `dmabuf` imported for scanout on the GBM device of `renderer`'s
    /// display: its size, format and modifier, each plane's descriptor,
    /// stride and offset.
    ///
    /// # Errors
    ///
    /// [`Error::EglExtension`] where the display is no GBM display, and
    /// [`Error::GbmImport`] where GBM refuses the buffer -- one of no plane
    /// or more than four, a layout its driver cannot scan out.
    pub fn new(renderer: &Renderer, dmabuf: &crate::Dmabuf<'_>) -> Result<Self, Error> {
        let display = renderer.context.display();
        let Some(device) = &display.device else {
            return Err(Error::EglExtension {
                name: "EGL_KHR_platform_gbm",
            });
        };
        let planes: Vec<raw::ImportPlane<'_>> = dmabuf
            .planes
            .iter()
            .map(|plane| raw::ImportPlane {
                fd: plane.fd,
                stride: plane.stride,
                offset: plane.offset,
            })
            .collect();
        let described = (
            dmabuf.size.width,
            dmabuf.size.height,
            dmabuf.fourcc,
            dmabuf.modifier,
        );
        let import = raw::import_object(&device.gbm, described, &planes).map_err(|source| {
            Error::GbmImport {
                size: dmabuf.size,
                source,
            }
        })?;
        let handles = raw::import_handles(&import);
        Ok(Self {
            _import: import,
            handles,
        })
    }

    /// Each plane's GEM handle, GBM's: never close one (GR-21).
    #[must_use]
    pub fn handles(&self) -> &[u32] {
        &self.handles
    }
}

/// The pointer's buffers on a renderer's GBM device, by libgbm's calls
/// (GR-18): the one [`CursorDevice`] on a machine. Its objects are had only
/// by a [`crate::CursorBuffer`], which alone has the leave to make one
/// ([`Granted`]): the calls on an object are the buffer's alone.
impl CursorDevice for Renderer {
    type Object = raw::GbmObject;

    fn create(
        &self,
        size: Size,
        _granted: &Granted,
    ) -> Option<Result<raw::GbmObject, std::io::Error>> {
        let device = self.context.display().device.as_ref()?;
        Some(raw::create_object(&device.gbm, size.width, size.height))
    }

    fn write_mapped(
        object: &mut raw::GbmObject,
        write: impl FnOnce(&mut [u8], usize),
    ) -> Result<(), std::io::Error> {
        raw::write_mapped(object, write)
    }

    fn stride(object: &raw::GbmObject) -> u32 {
        raw::buffer_stride(object.object())
    }

    fn handle(object: &raw::GbmObject) -> u32 {
        raw::buffer_handle(object.object())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::fd::OwnedFd;

    use super::{
        chosen, drm_number, is_drm_number, is_render_number, is_software, is_software_for_egl_only,
        is_true, render_node_of,
    };
    use crate::{Display, Error, Shortfall};

    /// A GBM display's scanout config is the first that renders OpenGL ES
    /// 3; one whose driver has OpenGL ES 2 alone is below the floor, said
    /// as REQ-RENDERER-1 says it; one with no config has none.
    /// Technique: decision-table. Oracle: specification (D-20261224-1343).
    #[test]
    fn a_display_with_opengl_es_2_alone_is_below_the_floor() {
        // EGL_OPENGL_ES2_BIT, EGL_OPENGL_ES3_BIT and both.
        let (two, three, both) = (0x4, 0x40, 0x44);
        assert_eq!(chosen([(1, two), (2, both), (3, three)]).ok(), Some(2));
        assert_eq!(chosen([(1, three)]).ok(), Some(1));
        let below = chosen([(1, two), (2, two)]).expect_err("2 alone");
        assert!(matches!(below, Error::BelowFloor(Shortfall::Gles)));
        assert_eq!(
            below.to_string(),
            "the graphics unit offers OpenGL ES 3.0? no"
        );
        assert!(matches!(chosen::<u8>([]), Err(Error::NoConfig)));
    }

    #[test]
    fn only_a_drm_minor_from_128_up_is_a_render_node() {
        // makedev(226, 128), makedev(226, 0), makedev(1, 3), and a render
        // node numbered past the old 8-bit minor.
        assert!(is_render_number((226 << 8) | 128));
        assert!(!is_render_number(226 << 8));
        assert!(!is_render_number((1 << 8) | 3));
        assert!(is_render_number((226 << 8) | (0x100 << 12)));
    }

    /// Technique: equivalence partitioning of device numbers by major.
    /// Oracle: DRM's major, 226, as `<linux/major.h>` gives it, decoded as
    /// glibc decodes a device number, a major past 8 bits included.
    #[test]
    fn only_drm_s_major_is_a_drm_node() {
        // makedev(226, 0), makedev(226, 128), makedev(1, 3), makedev(4, 226),
        // and makedev(226 + 0x1000, 0), a major past the old 12 bits; 0xe2 is 226.
        assert!(is_drm_number(226 << 8));
        assert!(is_drm_number((226 << 8) | 128));
        assert!(!is_drm_number((1 << 8) | 3));
        assert!(!is_drm_number((4 << 8) | 0xe2));
        assert!(!is_drm_number((226 << 8) | (1 << 44)));
    }

    /// Technique: equivalence partitioning of the files a display may be
    /// handed: a character device of another major, a regular file, a
    /// directory. Oracle: none is a DRM node (GR-16).
    #[test]
    fn a_file_that_is_no_drm_node_has_no_drm_number() {
        for path in ["/dev/null", "/proc/self/stat", "/"] {
            let file = OwnedFd::from(File::open(path).expect(path));
            assert_eq!(drm_number(&file), None, "{path}");
        }
    }

    /// Technique: equivalence partitioning, the partition of a file that is
    /// no DRM node. Oracle: GR-16 as a type -- `raw::create_device` takes
    /// only a `DrmNode`, and none is made of a character device of another
    /// major number, a regular file or a directory.
    ///
    /// Verifies: GR-16
    #[test]
    fn a_drm_node_is_made_of_no_other_file_gr_16() {
        for path in ["/dev/null", "/proc/self/stat", "/"] {
            let file = OwnedFd::from(File::open(path).expect(path));
            assert!(crate::raw::DrmNode::new(file).is_none(), "{path}");
        }
    }

    /// Technique: equivalence partitioning, the partition of a file that is
    /// no DRM node. Oracle: GR-16, the display refused before GBM is
    /// handed the descriptor -- GBM makes a device of `/dev/null` whose
    /// first surface crashes -- with the refusal that names it.
    #[test]
    fn a_file_that_is_no_drm_node_gives_no_gbm_display_gr_16() {
        let null = OwnedFd::from(
            File::options()
                .read(true)
                .write(true)
                .open("/dev/null")
                .expect("/dev/null"),
        );
        let refused = Display::gbm(null).map(|_| ());
        assert!(matches!(refused, Err(Error::NoDrmNode)), "{refused:?}");
    }

    /// Technique: equivalence partitioning of what sysfs lists beside a
    /// DRM node -- a GPU with a render node and with two, one without, a
    /// render node whose numbers cannot be read, no entry at all. Oracle:
    /// the kernel's layout, `<major>:<minor>/device/drm/<node>/dev` holding
    /// `MAJOR:MINOR`, and glibc's `makedev`, written out.
    #[test]
    fn the_device_clients_are_told_is_the_gpu_s_render_node_where_it_has_one() {
        let sysfs = atomos_testkit::shallow::directory("sysfs").expect("a directory");
        let node = |device: &str, name: &str, numbers: Option<&str>| {
            let made = sysfs.path().join(device).join("device/drm").join(name);
            std::fs::create_dir_all(&made).expect("the node");
            if let Some(numbers) = numbers {
                std::fs::write(made.join("dev"), numbers).expect("its numbers");
            }
        };
        // A GPU: its card, its render node, and the control node of old.
        node("226:0", "card0", Some("226:0\n"));
        node("226:0", "renderD128", Some("226:128\n"));
        node("226:0", "controlD64", Some("226:64\n"));
        // A GPU of two render nodes: the first by name.
        node("226:1", "renderD130", Some("226:130\n"));
        node("226:1", "renderD129", Some("226:129\n"));
        // A virtual card without 3D: no render node.
        node("226:2", "card2", Some("226:2\n"));
        // A render node whose numbers cannot be read, and entries that are
        // no render node's.
        node("226:3", "renderD131", None);
        node("226:4", "renderD", Some("226:132\n"));
        node("226:4", "renderDx", Some("226:133\n"));
        node("226:5", "renderD134", Some("226-134\n"));
        let at = sysfs.path();
        let drm = |minor: u64| (226 << 8) | minor;
        assert_eq!(render_node_of(at, drm(0)), drm(128));
        assert_eq!(render_node_of(at, drm(1)), drm(129));
        for alone in [2, 3, 4, 5, 6] {
            assert_eq!(render_node_of(at, drm(alone)), drm(alone), "226:{alone}");
        }
        // A render node is its own GPU's render node.
        node("226:128", "renderD128", Some("226:128\n"));
        assert_eq!(render_node_of(at, drm(128)), drm(128));
    }

    #[test]
    fn mesa_s_software_rasterisers_are_told_from_hardware() {
        assert!(is_software("llvmpipe (LLVM 19.1.7, 256 bits)"));
        assert!(is_software("softpipe"));
        assert!(!is_software(
            "AMD Radeon 780M (radeonsi, phoenix, LLVM 19.1.7, DRM 3.61, 6.12.121+deb13-amd64)"
        ));
    }

    #[test]
    fn mesa_s_true_values_are_read_as_true_and_nothing_else() {
        for truth in ["1", "y", "YES", "t", "True"] {
            assert!(is_true(Some(OsStr::new(truth))), "{truth}");
        }
        for falsehood in ["0", "no", "false", "", "2"] {
            assert!(!is_true(Some(OsStr::new(falsehood))), "{falsehood}");
        }
        assert!(!is_true(None));
    }

    #[test]
    fn software_forced_on_egl_without_gbm_is_told_apart() {
        let one = Some(OsStr::new("1"));
        assert!(is_software_for_egl_only(one, None));
        assert!(!is_software_for_egl_only(one, one));
        assert!(!is_software_for_egl_only(None, one));
        assert!(!is_software_for_egl_only(None, None));
    }
}
