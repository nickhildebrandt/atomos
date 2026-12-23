// SPDX-License-Identifier: Apache-2.0

//! A display on a GBM device and the window surfaces made on it, whose
//! buffers the compositor's KMS backend scans out: everything of this crate
//! that needs a DRM node, which no build machine has, kept in this one file
//! but the pointer's buffers ([`crate::CursorBuffer`]), which its cursor
//! plane scans out.
//!
//! A frame is drawn into the surface's back buffer through GL's own
//! framebuffer, upright, and [`GbmTarget::present`] swaps it to the front
//! and locks that buffer for scanout in the one order GBM allows (GR-10).
//! The buffer goes back to the surface when the returned
//! [`ScanoutBuffer`] is dropped -- after the flip that replaces it on
//! the screen.
//!
//! Two pairings Mesa (25.0.7) gets wrong are refused before they fail: the
//! software rasteriser forced on EGL alone (`LIBGL_ALWAYS_SOFTWARE` without
//! `GBM_ALWAYS_SOFTWARE`) puts EGL and GBM on two drivers and calls a null
//! pointer at the first swap; and the software rasteriser (`kms_swrast`)
//! puts its frames into dumb buffers, which only a primary node has, so on
//! a render node every swap fails.

use std::env;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::rc::Rc;

use crate::age;
use crate::display::{self, Display, Inner};
use crate::error::Error;
use crate::geometry::Size;
use crate::raw;
use crate::renderer::{Context, Frame, Renderer, made_here};

/// `GBM_FORMAT_XRGB8888`, the format every scanout plane takes.
const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

/// The device major number of DRM nodes.
const DRM_MAJOR: u64 = 226;

/// The first minor number of DRM render nodes (`DRM_MINOR_RENDER`'s base);
/// primary nodes are numbered from 0.
const RENDER_MINOR: u64 = 128;

/// Whether the device number `device` is a DRM render node's, decoded as
/// glibc's `major` and `minor` do.
fn is_render_number(device: u64) -> bool {
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & !0xfff);
    let minor = (device & 0xff) | ((device >> 12) & !0xff);
    major == DRM_MAJOR && minor >= RENDER_MINOR
}

/// `node`'s device number (`st_rdev`), where it can be asked: what a
/// display's clients are told its device is (`zwp_linux_dmabuf_v1`'s main
/// device).
fn device_number(node: &OwnedFd) -> Option<u64> {
    node.try_clone()
        .and_then(|node| File::from(node).metadata())
        .ok()
        .map(|metadata| metadata.rdev())
}

/// Whether the node of device number `number` is a DRM render node; a node
/// that could not be asked counts as one, so the software rasteriser is
/// never paired with it.
pub(crate) fn is_render_node(number: Option<u64>) -> bool {
    number.is_none_or(is_render_number)
}

/// Whether Mesa reads a variable's value as true, as its
/// `debug_parse_bool_option` does with false as the default.
fn is_true(value: Option<&OsStr>) -> bool {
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
    pub(crate) gbm: gbm::Device<OwnedFd>,
    /// The node's device number, where it could be asked.
    pub(crate) number: Option<u64>,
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
    /// When the software rasteriser is forced on EGL alone, GBM cannot be
    /// had on the node, the display as for
    /// [`Display::surfaceless`], or no config draws into XRGB8888.
    pub fn gbm(node: OwnedFd) -> Result<Self, Error> {
        display(node)
    }

    /// The GBM device of a display made with [`Display::gbm`]: what its
    /// surfaces, and the buffers a KMS backend allocates, are made on.
    #[must_use]
    pub fn gbm_device(&self) -> Option<&gbm::Device<OwnedFd>> {
        self.inner.device.as_ref().map(|device| &device.gbm)
    }
}

/// The display on `node`'s GBM device.
fn display(node: OwnedFd) -> Result<Display, Error> {
    use gbm::AsRaw as _;
    if is_software_for_egl_only(
        env::var_os("LIBGL_ALWAYS_SOFTWARE").as_deref(),
        env::var_os("GBM_ALWAYS_SOFTWARE").as_deref(),
    ) {
        return Err(Error::SoftwareForEglOnly);
    }
    let number = device_number(&node);
    let device = gbm::Device::new(node).map_err(Error::Device)?;
    let native = raw::NativeDisplay {
        platform: raw::EGL_PLATFORM_GBM_KHR,
        pointer: device.as_raw_mut().cast(),
    };
    let (handle, version) = raw::display(native)?;
    let mut device = Device {
        display: handle.clone(),
        gbm: device,
        number,
        buffer_age: false,
    };
    let extensions = display::checked(&handle, version)?;
    device.buffer_age = display::required(&extensions, "EGL_EXT_buffer_age").is_ok();
    let attributes = [
        raw::EGL_SURFACE_TYPE,
        raw::EGL_WINDOW_BIT,
        raw::EGL_RENDERABLE_TYPE,
        raw::EGL_OPENGL_ES2_BIT,
        raw::EGL_RED_SIZE,
        8,
        raw::EGL_GREEN_SIZE,
        8,
        raw::EGL_BLUE_SIZE,
        8,
        raw::EGL_NONE,
    ];
    let count = raw::config_count(&handle, &attributes)?;
    let configs = raw::choose_configs(&handle, &attributes, count)?;
    let config = configs
        .into_iter()
        .find(|config| {
            raw::config_attribute(&handle, *config, raw::EGL_NATIVE_VISUAL_ID)
                .is_ok_and(|visual| visual == XRGB8888.cast_signed())
        })
        .ok_or(Error::NoConfig)?;
    Ok(Display {
        inner: Rc::new(Inner {
            dmabuf: raw::dmabuf_queries(&extensions),
            handle,
            version,
            config: Some(config),
            device: Some(device),
            retire: raw::destroy_context,
        }),
    })
}

/// The surfaces a [`GbmTarget`] draws into: a GBM surface of XRGB8888 on
/// the display's device, the EGL window surface made on it, and the
/// context that draws into them. The target and every buffer locked from it
/// share it, so that the EGL surface, which GBM's release of a buffer calls
/// back into, is destroyed only after the last of them (GR-10).
#[derive(Debug)]
pub(crate) struct Window {
    context: Rc<Context>,
    surface: raw::SurfaceHandle,
    // Declared after the EGL surface, so dropped after it (GR-10).
    gbm: gbm::Surface<()>,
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
    /// When the display is not a GBM display, the renderer is a software
    /// rasteriser and the display's node a render node, or GBM or EGL
    /// cannot make the surface.
    pub fn new(renderer: &Renderer, size: Size) -> Result<Self, Error> {
        let context = Rc::clone(&renderer.context);
        let display = context.display();
        let (Some(device), Some(config)) = (&display.device, display.config) else {
            return Err(Error::EglExtension {
                name: "EGL_KHR_platform_gbm",
            });
        };
        let buffer_age = device.buffer_age;
        if is_render_node(device.number) && is_software(renderer.name()) {
            return Err(Error::SoftwareOnRenderNode);
        }
        let gbm = device
            .gbm
            .create_surface::<()>(
                size.width,
                size.height,
                gbm::Format::Xrgb8888,
                gbm::BufferObjectFlags::SCANOUT | gbm::BufferObjectFlags::RENDERING,
            )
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

    /// Whether the surface is on a render node: its buffers are then that
    /// open's, and a KMS backend shares each ([`ScanoutBuffer::share`]) to
    /// make a framebuffer of it on the card's own open.
    #[must_use]
    pub fn is_on_render_node(&self) -> bool {
        self.window
            .context
            .display()
            .device
            .as_ref()
            .is_some_and(|device| is_render_node(device.number))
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
        if !self.window.gbm.has_free_buffers() {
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
        age::decided(window.gbm.has_free_buffers(), self.buffer_age, || {
            window.context.current(Some(&window.surface))?;
            raw::query_surface(
                &window.context.display().handle,
                Some(&window.surface),
                raw::EGL_BUFFER_AGE_EXT,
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
    buffer: gbm::BufferObject<()>,
    _window: Rc<Window>,
}

impl ScanoutBuffer {
    /// Its width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.buffer.width()
    }

    /// Its height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.buffer.height()
    }

    /// The bytes from one row to the next.
    #[must_use]
    pub fn stride(&self) -> u32 {
        self.buffer.stride()
    }

    /// Its DRM format: XRGB8888.
    #[must_use]
    pub fn format(&self) -> gbm::Format {
        self.buffer.format()
    }

    /// The buffer as a DMA-BUF, which another open of the same GPU imports
    /// (`DRM_IOCTL_PRIME_FD_TO_HANDLE`): how a buffer drawn on the render
    /// node is scanned out by the card's own open, the one logind handed
    /// over.
    ///
    /// # Errors
    ///
    /// When GBM cannot export it.
    pub fn share(&self) -> Result<OwnedFd, Error> {
        self.buffer.fd().map_err(|_| Error::Share)
    }

    /// Its GEM handle on the DRM device the GBM display was made on, which
    /// a KMS backend makes a framebuffer of (`drmModeAddFB2`). It is valid
    /// while the buffer lives, and owned by GBM: never close it (GR-13).
    #[must_use]
    pub fn handle(&self) -> u32 {
        raw::buffer_handle(&self.buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::fd::OwnedFd;

    use super::{
        device_number, is_render_node, is_render_number, is_software, is_software_for_egl_only,
        is_true,
    };

    #[test]
    fn only_a_drm_minor_from_128_up_is_a_render_node() {
        // makedev(226, 128), makedev(226, 0), makedev(1, 3), and a render
        // node numbered past the old 8-bit minor.
        assert!(is_render_number((226 << 8) | 128));
        assert!(!is_render_number(226 << 8));
        assert!(!is_render_number((1 << 8) | 3));
        assert!(is_render_number((226 << 8) | (0x100 << 12)));
    }

    #[test]
    fn a_file_that_is_no_drm_node_is_no_render_node() {
        // /dev/null is makedev(1, 3), as devices.txt numbers it.
        let null = OwnedFd::from(File::open("/dev/null").expect("/dev/null"));
        assert_eq!(device_number(&null), Some((1 << 8) | 3));
        assert!(!is_render_node(device_number(&null)));
        // A node that could not be asked is taken as a render node.
        assert!(is_render_node(None));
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
