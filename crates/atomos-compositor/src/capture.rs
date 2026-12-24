// SPDX-License-Identifier: GPL-3.0-or-later

//! A capture of the desktop (roadmap M22.10, decision 0219): the picture
//! drawn anew into a framebuffer of its own and read back, and the flash
//! that shows the person a picture was taken (rulebook R22.37: every
//! capture shows its indicator).
//!
//! **Drawn anew, not read from the screen.** The picture is the desktop's
//! elements drawn whole, as the frame check draws them
//! ([`crate::scene::draw_whole`]), into an offscreen framebuffer of the
//! area's size at the highest scale of the outputs it is on, as
//! gnome-shell's picture is (`clutter_stage_get_capture_final_size`): the
//! area is asked in the logical space, and a picture of a scaled output
//! has every pixel the output shows. Only the area is drawn: the
//! framebuffer is the picture's, never the whole screen's at the highest
//! scale, which beside a dense panel would pass what a GPU can draw into.
//! The scanout buffer is not read, so a capture neither
//! waits for a page flip nor holds one, the pointer is in the picture only
//! where the caller asks for it, and what a capture must leave out -- the
//! trusted surfaces of R22.37, once the shell has them (roadmap M22.83) --
//! is left out of its paint alone, never out of what the person sees.
//!
//! **The flash is the compositor's, and not the caller's to skip.**
//! gnome-shell's `Flashspot` (`js/ui/screenshot.js`, main): the area taken
//! covered in white, faded out to nothing as the desktop fades what goes
//! -- over its one duration, 200 ms, on its fade's curve, libadwaita's
//! `ease` (`atomos_motion`, decision 0257), where gnome-shell's takes
//! 500 ms and its `EASE_OUT_QUAD`. gnome-shell flashes only where its caller asks
//! (`flash`); here every capture flashes, so no program takes a picture
//! the person is not shown. The flash's opacity is a pure function of the
//! time the frame will be presented, as every animation of the compositor
//! is (roadmap M22.6), counted from the first frame that draws it, as the
//! overview counts its move: a first frame that comes late still shows the
//! flash from its start, white. Captures are spaced by the flash: the
//! next is refused until the last one's flash has ended, so that each is
//! shown on its own and a caller that asks in a loop does not hold the
//! compositor's thread from its frames: gnome-shell has one capture of a
//! sender at a time and no spacing.
//!
//! The read back waits for the GPU on the compositor's thread, as
//! gnome-shell's `shell_screenshot` does; a capture is a person's rare
//! act, and the streams of a screen cast read back asynchronously
//! (roadmap M22.81).

use atomos_graphics::{Colour, Rect, Renderer};
use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Rectangle};

use crate::desktop::Desktop;
use crate::paint::{self, View};
use crate::scene;

/// How long a capture's flash lasts, in microseconds: the desktop's one
/// duration. The next capture waits as long.
pub const FLASH_US: i64 = atomos_motion::MICROSECONDS;

/// Why a capture was not taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The session is not in front of its seat: the screen is another
    /// session's, and so is what it shows.
    #[error("the session is not in front of its seat")]
    Away,
    /// The area asked for is empty, or not wholly on the screen.
    #[error(
        "the area of {}x{} at ({}, {}) is not wholly on the screen of {}x{}",
        area.size.width,
        area.size.height,
        area.location.x,
        area.location.y,
        screen.size.width,
        screen.size.height
    )]
    Outside {
        /// The area asked for, in the logical space.
        area: Rectangle<Logical>,
        /// The screen's area of the logical space.
        screen: Rectangle<Logical>,
    },
    /// The last capture's flash is still to show, or shows.
    #[error("a capture was taken {since_us} microseconds ago and its flash still shows")]
    TooSoon {
        /// How long ago the last capture was taken.
        since_us: i64,
    },
    /// The renderer failed.
    #[error("the picture could not be drawn or read")]
    Graphics(#[from] atomos_graphics::Error),
}

/// What a capture asks for: the whole output or an area of it, and whether
/// the pointer is in the picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The area of the screen, in the logical space; the whole screen for
    /// `None`.
    pub area: Option<Rectangle<Logical>>,
    /// Whether the pointer is drawn into the picture.
    pub cursor: bool,
}

/// A picture taken: `width` by `height` pixels, each four bytes -- red,
/// green, blue and alpha, the DRM format `ABGR8888` -- rows from the top,
/// none padded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Its pixels.
    pub pixels: Vec<u8>,
}

/// The area `asked` names on `screen`, its area of the logical space: the
/// whole screen for none, and an area only where it holds a pixel and lies
/// wholly on the screen -- gnome-shell's `_checkArea`.
///
/// # Errors
///
/// [`Error::Outside`] for an area that does not.
pub fn area(
    asked: Option<Rectangle<Logical>>,
    screen: Rectangle<Logical>,
) -> Result<Rectangle<Logical>, Error> {
    match asked {
        None => Ok(screen),
        // An empty area meets nothing.
        Some(area) if screen.intersection(area) == Some(area) => Ok(area),
        Some(area) => Err(Error::Outside { area, screen }),
    }
}

/// The picture of `desktop` on `view` -- the area taken, at the picture's
/// scale -- drawn by `renderer` into a framebuffer of the picture's size, the pointer in
/// it where `cursor` says, drawn whole ([`scene::draw_whole`]). The buffers
/// clients committed since the last frame are read first, as a frame reads
/// them; the next frame is then asked for, and the scene finds what they
/// changed by the textures' revisions, which keep the damage the upload
/// took.
///
/// # Errors
///
/// When the renderer cannot draw or read the picture.
pub fn take(
    renderer: &mut Renderer,
    desktop: &mut Desktop,
    view: &View,
    cursor: bool,
) -> Result<Picture, Error> {
    desktop.upload(renderer);
    desktop.redraw();
    let mut elements = paint::windows(desktop, view);
    if cursor {
        elements.extend(paint::cursor(desktop, view));
    }
    let mut target = renderer.offscreen(view.size)?;
    let mut frame = renderer.frame(&mut target)?;
    scene::draw_whole(&elements, &mut frame, view.size, paint::BACKGROUND);
    frame.finish()?;
    let pixels = renderer.read(&target, Rect::of(view.size))?;
    Ok(Picture {
        width: view.size.width,
        height: view.size.height,
        pixels,
    })
}

/// A capture's flash: the area taken, covered in white that fades out to
/// nothing over [`FLASH_US`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Flash {
    area: Rectangle<Logical>,
    started_us: i64,
}

impl Flash {
    /// The flash of `area` of the logical space, starting at `started_us`.
    #[must_use]
    pub const fn new(area: Rectangle<Logical>, started_us: i64) -> Self {
        Self { area, started_us }
    }

    /// The area it covers.
    #[must_use]
    pub const fn area(&self) -> Rectangle<Logical> {
        self.area
    }

    /// Its colour in a frame presented at `at_us`, premultiplied as the
    /// renderer blends: white whose opacity falls from 1 to 0 on the
    /// fade's curve, `1 - ease(t)` at the share `t` of its length gone;
    /// `None` once it is over.
    #[must_use]
    pub fn colour(&self, at_us: i64) -> Option<Colour> {
        let gone = at_us.saturating_sub(self.started_us).max(0);
        if gone >= FLASH_US {
            return None;
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "both are below 2^53 microseconds: under FLASH_US"
        )]
        let share = gone as f64 / FLASH_US as f64;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an opacity from 0 to 1, which a float holds"
        )]
        let opacity = (1.0 - Curve::Fade.at(share)) as f32;
        Some(Colour {
            red: opacity,
            green: opacity,
            blue: opacity,
            alpha: opacity,
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Colour;
    use atomos_motion::Curve;
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::prelude::*;

    use super::{Error, FLASH_US, Flash, area};

    const SCREEN: Rectangle<Logical> = rect(0, 0, 320, 240);

    const fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    #[test]
    fn no_area_is_the_whole_screen_and_an_area_on_it_is_itself() {
        assert_eq!(area(None, SCREEN).ok(), Some(SCREEN));
        assert_eq!(
            area(Some(rect(10, 20, 30, 40)), SCREEN).ok(),
            Some(rect(10, 20, 30, 40))
        );
        assert_eq!(area(Some(SCREEN), SCREEN).ok(), Some(SCREEN));
    }

    #[test]
    fn an_area_empty_or_off_the_screen_is_refused() {
        for refused in [
            rect(0, 0, 0, 10),
            rect(0, 0, 10, 0),
            rect(0, 0, -1, 10),
            rect(-1, 0, 10, 10),
            rect(0, -1, 10, 10),
            rect(311, 0, 10, 10),
            rect(0, 231, 10, 10),
            rect(i32::MAX, 0, 1, 1),
            rect(0, 0, i32::MAX, 1),
        ] {
            assert!(
                matches!(area(Some(refused), SCREEN), Err(Error::Outside { area, .. }) if area == refused),
                "{refused:?}"
            );
        }
        assert_eq!(
            atomos_error::said(&Error::Outside {
                area: rect(-1, 0, 10, 10),
                screen: SCREEN,
            }),
            "the area of 10x10 at (-1, 0) is not wholly on the screen of 320x240"
        );
    }

    #[test]
    fn the_flash_starts_white_eases_out_and_ends() {
        let flash = Flash::new(rect(1, 2, 3, 4), 1_000);
        assert_eq!(flash.area(), rect(1, 2, 3, 4));
        let white = Colour {
            red: 1.0,
            green: 1.0,
            blue: 1.0,
            alpha: 1.0,
        };
        assert_eq!(flash.colour(1_000), Some(white));
        // A frame presented before it started shows it whole.
        assert_eq!(flash.colour(0), Some(white));
        // Half way, the fade's curve has gone four fifths of its way.
        let half = flash
            .colour(1_000 + FLASH_US / 2)
            .map_or(f32::NAN, |c| c.alpha);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an opacity from 0 to 1, which a float holds"
        )]
        let faded = (1.0 - Curve::Fade.at(0.5)) as f32;
        assert!((half - faded).abs() < f32::EPSILON, "{half}");
        assert!((half - 0.197_6).abs() < 1e-3, "{half}");
        assert_eq!(
            flash.colour(1_000 + FLASH_US - 1).map(|c| c.alpha > 0.0),
            Some(true)
        );
        assert_eq!(flash.colour(1_000 + FLASH_US), None);
        assert_eq!(flash.colour(i64::MAX), None);
    }

    #[test]
    fn the_refusals_say_why() {
        assert_eq!(
            atomos_error::said(&Error::Away),
            "the session is not in front of its seat"
        );
        assert_eq!(
            atomos_error::said(&Error::TooSoon { since_us: 7 }),
            "a capture was taken 7 microseconds ago and its flash still shows"
        );
    }

    proptest! {
        #[test]
        fn the_flash_only_ever_fades(start in -1_000_000_i64..1_000_000, a in 0_i64..600_000, b in 0_i64..600_000) {
            let flash = Flash::new(rect(0, 0, 1, 1), start);
            let (early, late) = (a.min(b), a.max(b));
            let opacity = |gone: i64| flash.colour(start + gone).map_or(0.0, |colour| colour.alpha);
            prop_assert!(opacity(early) >= opacity(late));
            prop_assert!((0.0..=1.0).contains(&opacity(early)));
        }
    }
}
