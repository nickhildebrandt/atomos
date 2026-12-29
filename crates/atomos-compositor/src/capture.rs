// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/screenshot.js`; `Flashspot` and `_checkArea`'s rule ported to
//! Rust, every capture flashed on the desktop's one fade and read back off the compositor's
//! thread.
//!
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
//! overview counts its move (both are `desktop::transition`'s): a first
//! frame that comes late still shows the flash from its start, white, and
//! where the display says it was presented late, the frame after it moves
//! on by a refresh, that lateness counted out. Captures are spaced by the flash: the
//! next is refused until the last one's flash has ended, so that each is
//! shown on its own and a caller that asks in a loop does not hold the
//! compositor's thread from its frames: gnome-shell has one capture of a
//! sender at a time and no spacing.
//!
//! **The read back never waits for the GPU on the compositor's thread**
//! (roadmap M22.81): the picture is drawn, its copy into GL's memory and a
//! fence behind it sent to the GPU, and the compositor goes on with its
//! frames; a thread of the renderer's read backs waits for the fence, and
//! once the GPU is done the loop hears it, maps the copy -- which then
//! waits for nothing -- and the caller is answered
//! ([`atomos_graphics::Readbacks`]). gnome-shell's `shell_screenshot` and
//! Mutter's screen cast in shared memory read back on the compositor's
//! thread, holding every client's frame for as long as the GPU takes.

use std::sync::mpsc;

use atomos_event_loop::Ping;
use atomos_graphics::{Colour, Readbacks, Rect, Renderer, Ticket};
use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Rectangle};

use crate::desktop::{Desktop, FrameTime, Transition};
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

/// A capture read back: its ticket, and its picture or why it has none.
pub type Taken = (Ticket, Result<Picture, Error>);

/// Where a capture's picture goes once the GPU read it back, and what is
/// woken then: its taker's own channel, so that a taker gone -- its
/// receiver dropped -- leaves nothing kept for it.
#[derive(Debug)]
pub struct Delivery {
    /// The taker's channel.
    pub to: mpsc::Sender<Taken>,
    /// What wakes the taker's loop, where it has one.
    pub wake: Option<Ping>,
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

/// Starts the picture of `desktop` on `view` -- the area taken, at the
/// picture's scale -- drawn by `renderer` into a framebuffer of the
/// picture's size, the pointer in it where `cursor` says, drawn whole
/// ([`scene::draw_whole`]), and its read back started by `readbacks`,
/// whose ticket names it until its pixels come ([`Readbacks::finished`]).
/// The buffers clients committed since the last frame are read first, as a
/// frame reads them; the next frame is then asked for, and the scene finds
/// what they changed by the textures' revisions, which keep the damage the
/// upload took.
///
/// # Errors
///
/// When the renderer cannot draw the picture or start its read back.
pub fn start(
    renderer: &mut Renderer,
    readbacks: &mut Readbacks,
    desktop: &mut Desktop,
    view: &View,
    cursor: bool,
) -> Result<Ticket, Error> {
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
    // The read back takes the framebuffer: nothing draws into it again.
    Ok(readbacks.start(renderer, target, Rect::of(view.size))?)
}

/// A capture's flash: the area taken, covered in white that fades out to
/// nothing over [`FLASH_US`] -- a transition of its opacity from 1 to 0 on
/// the fade's curve, started as every transition of the desktop starts
/// (the module `desktop::transition`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Flash {
    area: Rectangle<Logical>,
    opacity: Transition,
}

impl Flash {
    /// The flash of `area` of the logical space, white until the first
    /// frame that draws it starts it ([`Flash::start`]).
    #[must_use]
    pub fn new(area: Rectangle<Logical>) -> Self {
        let mut opacity = Transition::resting(1.0, Curve::Fade);
        opacity.go(0.0, 0, FLASH_US);
        Self { area, opacity }
    }

    /// The area it covers.
    #[must_use]
    pub const fn area(&self) -> Rectangle<Logical> {
        self.area
    }

    /// Starts it at `frame`, by the rule every transition starts by: from
    /// the first frame that draws it, that frame's lateness counted out
    /// once it was presented late.
    pub fn start(&mut self, frame: FrameTime) {
        self.opacity.start(frame);
    }

    /// Its colour in a frame presented at `at_us`, premultiplied as the
    /// renderer blends: white whose opacity falls from 1 to 0 on the
    /// fade's curve, `1 - ease(t)` at the share `t` of its length gone;
    /// `None` once it is over.
    #[must_use]
    pub fn colour(&self, at_us: i64) -> Option<Colour> {
        if !self.opacity.is_moving(at_us) {
            return None;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an opacity from 0 to 1, which a float holds"
        )]
        let opacity = self.opacity.value(at_us) as f32;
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
    use crate::desktop::{Before, FrameTime, PresentationTime};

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

    /// A frame to be presented at `at_us` after one that changed nothing.
    const fn frame(at_us: i64) -> FrameTime {
        FrameTime {
            at_us,
            before: Before::Unchanged,
        }
    }

    /// A flash of `area` its first frame, presented at `at_us`, started.
    fn started(area: Rectangle<Logical>, at_us: i64) -> Flash {
        let mut flash = Flash::new(area);
        flash.start(frame(at_us));
        flash
    }

    const WHITE: Colour = Colour {
        red: 1.0,
        green: 1.0,
        blue: 1.0,
        alpha: 1.0,
    };

    #[test]
    fn the_flash_starts_white_eases_out_and_ends() {
        // Before a frame drew it, it is white, and waits.
        assert_eq!(Flash::new(rect(1, 2, 3, 4)).colour(i64::MAX), Some(WHITE));
        let flash = started(rect(1, 2, 3, 4), 1_000);
        assert_eq!(flash.area(), rect(1, 2, 3, 4));
        let white = WHITE;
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
    fn a_first_frame_presented_late_has_its_lateness_counted_out_of_the_flash() {
        // Requirement: decision 0257, the flash counted as the overview
        // counts its move. Technique: state transition; oracle: the fade's
        // curve from the first frame's time and its lateness.
        const REFRESH_US: i64 = 16_667;
        let mut flash = started(rect(0, 0, 1, 1), 1_000);
        // The first frame, predicted for 1 000, shown two refreshes late.
        let next = 1_000 + 3 * REFRESH_US;
        flash.start(FrameTime {
            at_us: next,
            before: Before::Presented(PresentationTime {
                predicted_us: 1_000,
                at_us: 1_000 + 2 * REFRESH_US,
            }),
        });
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_precision_loss,
            reason = "an opacity from 0 to 1, which a float holds, of spans far below 2^52"
        )]
        let after_one = (1.0 - Curve::Fade.at(REFRESH_US as f64 / FLASH_US as f64)) as f32;
        assert_eq!(flash.colour(next).map(|c| c.alpha), Some(after_one));
        // It ends its whole length after the first frame was seen.
        assert!(
            flash
                .colour(1_000 + 2 * REFRESH_US + FLASH_US - 1)
                .is_some()
        );
        assert_eq!(flash.colour(1_000 + 2 * REFRESH_US + FLASH_US), None);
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
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_flash_only_ever_fades(start in -1_000_000_i64..1_000_000, a in 0_i64..600_000, b in 0_i64..600_000) {
            let flash = started(rect(0, 0, 1, 1), start);
            let (early, late) = (a.min(b), a.max(b));
            let opacity = |gone: i64| flash.colour(start + gone).map_or(0.0, |colour| colour.alpha);
            prop_assert!(opacity(early) >= opacity(late));
            prop_assert!((0.0..=1.0).contains(&opacity(early)));
        }
    }
}
