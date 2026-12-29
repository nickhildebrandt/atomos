// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The headless screen: the desktop drawn on the GPU into a framebuffer
//! nobody scans out, presented at the vertical blanks a display of the
//! chosen refresh rate would have, and turned off -- nothing drawn -- for
//! want of input as a kiosk's monitor is -- what tests, measurements and a nested
//! session draw on. Mutter's `MetaBackendNative` in headless mode and its
//! virtual monitors play this part.
//!
//! Its framebuffer is one buffer, which keeps what the last frame drew:
//! every frame after the first draws on a buffer of age 1, only what
//! changed ([`crate::scene`]).
//!
//! It draws on `atomos-graphics`'s surfaceless display, whose device that
//! crate chooses ([`Display::surfaceless`]): a GPU's where one gives a
//! display, Mesa's software rasteriser -- llvmpipe, which every test
//! machine has -- where none does. Its clients are told the render node it
//! draws on where a GPU's driver draws ([`atomos_graphics::Renderer::node`]),
//! as a screen's are told its card, so that Mesa's clients draw on the same
//! GPU; with a software rasteriser they are told none, and draw in software
//! too. Which it is is said once, as the screen is made ([`Headless::said`]).
//!
//! Its vertical blanks fall on the clock it is given, a [`Now`]: a
//! session's on [`atomos_monotonic::Monotonic`], as a monitor's do, a
//! test's on a clock the test moves, so that the blank a frame is shown at
//! depends on what the session did and never on how long the machine took
//! to do it. A frame
//! is shown at the first of them after its drawing ended, and never before
//! the one its frame clock drew it for, as a monitor's frame is committed
//! no earlier than that blank's refresh ([`crate::kms`], roadmap M22.358).

use std::rc::Rc;

use atomos_display_scale::Scale;
use atomos_graphics::{
    DeviceFiles, Display, Error, Frame, Nodeless, Offscreen, Rect, Renderer, Size,
};
use atomos_journal::message::compositor::{
    COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_DRAWS_ON_THE_GPU, COMPOSITOR_HEADLESS_NODE_NOT_TOLD,
};
use atomos_journal::{Priority, Said};
use atomos_monotonic::Now;

use crate::compose::{Check, Composer, Target};
use crate::desktop::Desktop;
use crate::frame_clock::extrapolate_next_interval_boundary;
use crate::paint::View;
use crate::scene::Painted;
use crate::session::{self, Head, Rendered, Screen};
use crate::time::microseconds;

/// The headless output's name.
pub const NAME: &str = "HEADLESS-1";

/// A headless output: a renderer and the framebuffer it draws the desktop
/// into.
#[derive(Debug)]
pub struct Headless {
    renderer: Renderer,
    target: Kept,
    composer: Composer,
    size: Size,
    scale: Scale,
    refresh_millihertz: u32,
    clock: Rc<dyn Now>,
    epoch_us: i64,
    last_shown_us: i64,
    /// Whether it was turned off for want of input.
    blanked: bool,
}

impl Headless {
    /// An output of `size` pixels shown at `scale`, refreshing at
    /// `refresh_millihertz`, whose vertical blanks fall on `clock`, at its
    /// time now plus whole refreshes.
    ///
    /// # Errors
    ///
    /// When EGL has no surfaceless display, no renderer or framebuffer can
    /// be made on it, or `clock` cannot be read.
    pub fn new(
        size: Size,
        scale: Scale,
        refresh_millihertz: u32,
        clock: impl Now + 'static,
    ) -> Result<Self, session::Error> {
        let epoch_us = microseconds(clock.monotonic()?);
        let display = Display::surfaceless()?;
        let mut renderer = Renderer::new(&display)?;
        let target = renderer.offscreen(size)?;
        Ok(Self {
            renderer,
            target: Kept {
                framebuffer: target,
                drawn: false,
            },
            composer: Composer::new(size),
            size,
            scale,
            refresh_millihertz,
            clock: Rc::new(clock),
            epoch_us,
            last_shown_us: 0,
            blanked: false,
        })
    }

    /// The renderer's name, as GL gives it.
    #[must_use]
    pub fn renderer_name(&self) -> &str {
        self.renderer.name()
    }

    /// The entry that says what draws it, and why its clients are told no
    /// render node where they are told none: in software, or on the GPU,
    /// or a GPU's render node its clients cannot be told.
    #[must_use]
    pub fn said(&self) -> Said {
        let software = self.renderer.is_software();
        let node = self.renderer.node();
        let message = match (software, node.is_ok()) {
            (true, _) => &COMPOSITOR_DRAWS_IN_SOFTWARE,
            (false, true) => &COMPOSITOR_DRAWS_ON_THE_GPU,
            (false, false) => &COMPOSITOR_HEADLESS_NODE_NOT_TOLD,
        };
        let (priority, line) = drawing_line(
            self.renderer.name(),
            software,
            node,
            self.renderer.device_files(),
        );
        (priority, message, line)
    }

    /// Whether it is turned off for want of input ([`Screen::blank`]).
    #[must_use]
    pub const fn is_blanked(&self) -> bool {
        self.blanked
    }

    /// The pixels last drawn, as RGBA rows from the top.
    ///
    /// # Errors
    ///
    /// When the renderer cannot read them.
    pub fn read(&mut self) -> Result<Vec<u8>, Error> {
        self.renderer
            .read(&self.target.framebuffer, Rect::of(self.size))
    }
}

impl Screen for Headless {
    /// The clock it was given.
    fn clock(&self) -> Rc<dyn Now> {
        Rc::clone(&self.clock)
    }

    /// One head, [`NAME`], of the size, scale and refresh rate chosen.
    fn heads(&self) -> Vec<Head> {
        vec![Head {
            name: NAME.to_owned(),
            description: format!("{NAME}, {}x{}", self.size.width, self.size.height),
            make: String::from("atomos"),
            model: NAME.to_owned(),
            size_millimetres: (0, 0),
            size: self.size,
            refresh_millihertz: self.refresh_millihertz,
            vblank_duration_us: 0,
            scale: self.scale,
            serial: 1,
            crtc: 0,
            device: None,
        }]
    }

    /// Busy while it is off: nothing is drawn.
    fn is_busy(&self, _head: usize) -> bool {
        self.blanked
    }

    /// Off: nothing scans it out, so this is all it does.
    fn blank(&mut self) -> Result<(), session::Error> {
        self.blanked = true;
        Ok(())
    }

    fn unblank(&mut self) {
        self.blanked = false;
    }

    fn renderer(&mut self) -> &mut Renderer {
        &mut self.renderer
    }

    /// Draws what of `desktop` changed on `view` and waits until the GPU
    /// is done, so that the time this takes is the frame's whole cost; it
    /// is shown at the first vertical blank after, never before the blank
    /// `presentation_us` it was drawn for, and never two frames at one.
    fn render(
        &mut self,
        _head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, session::Error> {
        if !self
            .composer
            .compose(&mut self.renderer, &mut self.target, desktop, view)?
        {
            return Ok(Rendered::Unchanged);
        }
        self.renderer.finish()?;
        let done_us = microseconds(self.clock.monotonic()?);
        let shown = extrapolate_next_interval_boundary(
            self.epoch_us,
            done_us
                .saturating_add(1)
                .max(presentation_us.unwrap_or(i64::MIN)),
            interval_us,
        )
        .max(self.last_shown_us.saturating_add(interval_us));
        self.last_shown_us = shown;
        Ok(Rendered::Shown(shown))
    }

    fn painted(&self, _head: usize) -> Painted {
        self.composer.painted()
    }

    fn invalidate(&mut self) {
        self.composer.invalidate();
    }

    fn set_checking(&mut self, on: bool) {
        self.composer.set_checking(on);
    }

    fn check(&self, _head: usize) -> Check {
        self.composer.check()
    }
}

/// The line of what draws the headless screen, `name`, a software
/// rasteriser where `software`, on the device whose `files` its EGL
/// device names, and, where its clients are told no render node (`node`),
/// why: a warning where a GPU's driver draws, whose node they should have
/// been told. What they are told the DMA-BUF line says
/// ([`crate::desktop::Desktop::serve_dmabuf`]).
fn drawing_line(
    name: &str,
    software: bool,
    node: Result<u64, Nodeless>,
    files: Option<&DeviceFiles>,
) -> (Priority, String) {
    let on = files.map_or_else(String::new, |files| match &files.primary {
        Some(card) => format!(
            " on {}, of the card {}",
            files.render.display(),
            card.display()
        ),
        None => format!(" on {}", files.render.display()),
    });
    match node {
        Ok(_) => (
            Priority::Info,
            format!("the headless screen is drawn by {name}{on}"),
        ),
        Err(error) => (
            if software {
                Priority::Info
            } else {
                Priority::Warning
            },
            format!(
                "the headless screen is drawn by {name}{on}, and names its clients no render node: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// The headless screen's one framebuffer, which keeps what the last frame
/// drew: of age 0 until a frame was begun on it, then 1.
#[derive(Debug)]
struct Kept {
    framebuffer: Offscreen,
    drawn: bool,
}

impl Target for Kept {
    fn age(&mut self, _renderer: &mut Renderer) -> Result<u32, Error> {
        Ok(u32::from(self.drawn))
    }

    fn begin<'r>(&mut self, renderer: &'r mut Renderer) -> Result<Frame<'r>, Error> {
        self.drawn = true;
        renderer.frame(&mut self.framebuffer)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_graphics::{DeviceFiles, Nodeless};
    use atomos_journal::Priority;

    use super::drawing_line;

    /// `makedev(226, 128)`.
    const RENDER_D128: u64 = (226 << 8) | 128;

    /// Verifies: R20.1. Technique: decision-table. Oracle: specification.
    ///
    /// The table: a node told, with its card named and without; none told
    /// with a software rasteriser drawing (every build machine), and with
    /// a software rasteriser on a render node; none told with a GPU's
    /// driver drawing, which is a warning, since its clients should draw on
    /// it.
    #[test]
    fn the_headless_screen_says_what_draws_it_on_which_files_and_why_its_clients_are_told_no_node()
    {
        let carded = DeviceFiles {
            render: PathBuf::from("/dev/dri/renderD128"),
            primary: Some(PathBuf::from("/dev/dri/card1")),
        };
        let alone = DeviceFiles {
            render: PathBuf::from("/dev/dri/renderD129"),
            primary: None,
        };
        let iris = "Mesa Intel(R) Graphics (ADL GT2)";
        let llvmpipe = "llvmpipe (LLVM 19.1.7, 256 bits)";
        assert_eq!(
            drawing_line(iris, false, Ok(RENDER_D128), Some(&carded)),
            (
                Priority::Info,
                format!(
                    "the headless screen is drawn by {iris} on /dev/dri/renderD128, of the card /dev/dri/card1"
                )
            )
        );
        assert_eq!(
            drawing_line(iris, false, Ok(RENDER_D128 + 1), Some(&alone)),
            (
                Priority::Info,
                format!("the headless screen is drawn by {iris} on /dev/dri/renderD129")
            )
        );
        assert_eq!(
            drawing_line(
                llvmpipe,
                true,
                Err(Nodeless::NoRenderNode { code: 0x3000 }),
                None
            ),
            (
                Priority::Info,
                format!(
                    "the headless screen is drawn by {llvmpipe}, and names its clients no render node: the display's device names no DRM render node (EGL said 0x3000)"
                )
            )
        );
        assert_eq!(
            drawing_line(
                llvmpipe,
                true,
                Err(Nodeless::Software {
                    renderer: llvmpipe.to_owned()
                }),
                Some(&alone)
            ),
            (
                Priority::Info,
                format!(
                    "the headless screen is drawn by {llvmpipe} on /dev/dri/renderD129, and names its clients no render node: the display's render node is drawn on by {llvmpipe}, a software rasteriser"
                )
            )
        );
        assert_eq!(
            drawing_line(
                "AMD Radeon 780M (radeonsi)",
                false,
                Err(Nodeless::Unreadable {
                    path: PathBuf::from("/dev/dri/renderD128"),
                    kind: std::io::ErrorKind::PermissionDenied,
                }),
                None
            ),
            (
                Priority::Warning,
                String::from(
                    "the headless screen is drawn by AMD Radeon 780M (radeonsi), and names its clients no render node: the render node \"/dev/dri/renderD128\" the display's device names could not be asked: permission denied"
                )
            )
        );
    }
}
