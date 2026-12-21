// SPDX-License-Identifier: GPL-3.0-or-later

//! The headless screen: the desktop drawn on the GPU into a framebuffer
//! nobody scans out, presented at the vertical blanks a display of the
//! chosen refresh rate would have -- what tests, measurements and a nested
//! session draw on. Mutter's `MetaBackendNative` in headless mode and its
//! virtual monitors play this part.
//!
//! EGL's surfaceless platform chooses the device; with Mesa's software
//! rasteriser (`LIBGL_ALWAYS_SOFTWARE=1`) it is llvmpipe, which every test
//! machine has.

use atomos_graphics::{Display, Error, Offscreen, Rect, Renderer, Size};

use crate::desktop::Desktop;
use crate::frame_clock::extrapolate_next_interval_boundary;
use crate::paint::paint;
use crate::session::{self, Screen};

/// A headless output: a renderer and the framebuffer it draws the desktop
/// into.
#[derive(Debug)]
pub struct Headless {
    renderer: Renderer,
    target: Offscreen,
    size: Size,
    refresh_millihertz: u32,
    epoch_us: i64,
    last_shown_us: i64,
}

impl Headless {
    /// An output of `size`, refreshing at `refresh_millihertz`, whose
    /// vertical blanks fall on `epoch_us` plus whole refreshes.
    ///
    /// # Errors
    ///
    /// When EGL has no surfaceless display, or no renderer or framebuffer
    /// can be made on it.
    pub fn new(size: Size, refresh_millihertz: u32, epoch_us: i64) -> Result<Self, Error> {
        let display = Display::surfaceless()?;
        let mut renderer = Renderer::new(&display)?;
        let target = renderer.offscreen(size)?;
        Ok(Self {
            renderer,
            target,
            size,
            refresh_millihertz,
            epoch_us,
            last_shown_us: 0,
        })
    }

    /// The renderer's name, as GL gives it.
    #[must_use]
    pub fn renderer_name(&self) -> &str {
        self.renderer.name()
    }

    /// The pixels last drawn, as RGBA rows from the top.
    ///
    /// # Errors
    ///
    /// When the renderer cannot read them.
    pub fn read(&mut self) -> Result<Vec<u8>, Error> {
        self.renderer.read(&self.target, Rect::of(self.size))
    }
}

impl Screen for Headless {
    fn size(&self) -> Size {
        self.size
    }

    fn refresh_millihertz(&self) -> u32 {
        self.refresh_millihertz
    }

    fn renderer(&mut self) -> &mut Renderer {
        &mut self.renderer
    }

    /// Draws `desktop` and waits until the GPU is done, so that the time
    /// this takes is the frame's whole cost; it is shown at the first
    /// vertical blank after, and never two frames at one.
    fn render(
        &mut self,
        desktop: &mut Desktop,
        interval_us: i64,
    ) -> Result<Option<i64>, session::Error> {
        desktop.upload(&mut self.renderer);
        let mut frame = self.renderer.frame(&mut self.target)?;
        paint(desktop, &mut frame, self.size);
        frame.finish()?;
        self.renderer.finish()?;
        let done_us = crate::time::now_us()?;
        let shown = extrapolate_next_interval_boundary(
            self.epoch_us,
            done_us.saturating_add(1),
            interval_us,
        )
        .max(self.last_shown_us.saturating_add(interval_us));
        self.last_shown_us = shown;
        Ok(Some(shown))
    }
}
