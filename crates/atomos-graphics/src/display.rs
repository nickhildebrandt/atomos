// SPDX-License-Identifier: Apache-2.0

//! An EGL display: the surfaceless platform's, which draws without any
//! output and is what the headless compositor and every test draw on, or a
//! GBM device's (the `gbm` module).

use std::rc::Rc;

use crate::error::Error;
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
    /// What becomes of a context of the display no renderer holds, once
    /// released: kept for the next renderer on the surfaceless display
    /// (GR-14), destroyed on a GBM display, whose device goes with it.
    pub(crate) retire: fn(&raw::DisplayHandle, &raw::ContextHandle),
}

impl Display {
    /// The surfaceless platform's display (`EGL_MESA_platform_surfaceless`):
    /// Mesa's GPU driver where the machine has a render node it may open, its
    /// software renderer where it has none.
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
        let (handle, version) = raw::display(native)?;
        let extensions = checked(&handle, version)?;
        required(&extensions, "EGL_KHR_no_config_context")?;
        Ok(Self {
            inner: Rc::new(Inner {
                dmabuf: raw::dmabuf_queries(&extensions),
                robustness: has(&extensions, ROBUSTNESS),
                native_fences: has(&extensions, NATIVE_FENCES),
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
    use super::{Display, checked, required};
    use crate::error::Error;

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
