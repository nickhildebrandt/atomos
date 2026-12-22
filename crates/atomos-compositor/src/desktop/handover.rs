// SPDX-License-Identifier: GPL-3.0-or-later

//! The handover frame (decision 0269): what the screen shows whenever one
//! holder gives it to the next -- the firmware to the compositor at power-on,
//! the greeter's compositor to a person's, a person's to the greeter's, and
//! the compositor to the firmware at shutdown. It is black with the
//! firmware's logo where the firmware drew it ([`crate::firmware_logo`]):
//! the picture the firmware leaves on the screen, which every compositor
//! can draw alike, of nobody's session.
//!
//! A compositor that takes the screen shows the handover frame first, and
//! reveals its content through it once there is content to show: the first
//! frame that draws a client's surface -- the shell's top bar, the
//! greeter, a kiosk's application -- or [`REVEAL_DEADLINE_US`] after its
//! first frame, whichever comes first, so that a client that never draws
//! keeps no screen covered. A compositor that gives the screen up conceals
//! its content again first, within [`CONCEAL_US`], and leaves the handover
//! frame on the screen. Since both sides of a handover draw the same frame,
//! the moment the screen changes hands changes no pixel: what the eye sees
//! is one fade out and one fade in, never a black frame between, nor a
//! jump.
//!
//! Each passage is eased as GNOME's start-up animation is
//! (`EASE_OUT_QUAD`, gnome-shell's `layout.js`), over the time it takes,
//! and starts at the frame after it was asked for, at that frame's
//! presentation time, as the overview's does. A passage asked while the
//! other runs starts from where that one has got to.

use atomos_graphics::{Format, Renderer, Texture};
use atomos_journal::Priority;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};

use super::overview::ease_out_quad;
use super::{Desktop, Placed};
use crate::firmware_logo::{self, Logo};

/// How long the content takes to be revealed: gnome-shell's
/// `STARTUP_ANIMATION_TIME`, 500 ms, in microseconds.
pub const REVEAL_US: i64 = 500_000;

/// How long the content takes to be concealed when the compositor gives
/// the screen up: half the reveal, since a person who logs out or shuts
/// down waits for it.
pub const CONCEAL_US: i64 = 250_000;

/// The longest the handover frame covers the content after the first
/// frame without a client's surface to show, in microseconds.
pub const REVEAL_DEADLINE_US: i64 = 3_000_000;

/// The handover frame's place over the content: how much it covers, and
/// the passage under way.
#[derive(Debug, Clone, PartialEq)]
pub struct Handover {
    /// How much of the content the handover frame covers at the start of
    /// the passage: 1 covers it all, 0 none.
    from: f64,
    /// How much it covers at the passage's end.
    to: f64,
    /// When the passage started, in microseconds; `None` while it waits for
    /// the next frame, which starts it.
    since_us: Option<i64>,
    /// How long the passage takes, in microseconds.
    duration_us: i64,
    /// The frame being drawn's presentation time, in microseconds.
    frame_us: i64,
    /// When the handover frame covering everything was first drawn, in
    /// microseconds, while it waits for content to reveal.
    covered_since_us: Option<i64>,
    /// Whether it waits for content to reveal.
    waiting: bool,
    /// The frames the passage under way was drawn in, its first included.
    frames: u32,
    /// Whether the passage under way has ended and said so.
    passed: bool,
}

/// A passage that ended at the frame being drawn: which way it went, in
/// how many frames -- its first, at the coverage it started from, and its
/// last, at the one it ended at, included --, and over how long. Three
/// frames or more are a fade; two are a cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Passed {
    /// Whether it revealed the content, or concealed it.
    pub revealed: bool,
    /// The frames that drew it.
    pub frames: u32,
    /// From its first frame's presentation to its last's, in microseconds.
    pub over_us: i64,
}

impl Default for Handover {
    /// Revealed: a screen that was never handed over, as the headless one.
    fn default() -> Self {
        Self {
            from: 0.0,
            to: 0.0,
            since_us: None,
            duration_us: REVEAL_US,
            frame_us: 0,
            covered_since_us: None,
            waiting: false,
            frames: 0,
            passed: false,
        }
    }
}

impl Handover {
    /// The handover frame covering everything, waiting for content to
    /// reveal: a screen just taken.
    #[must_use]
    pub fn covering() -> Self {
        Self {
            from: 1.0,
            to: 1.0,
            waiting: true,
            ..Self::default()
        }
    }

    /// How much of the content the handover frame covers at the frame being
    /// drawn: 1 all of it, 0 none, between while a passage runs.
    #[must_use]
    pub fn coverage(&self) -> f64 {
        let Some(since) = self.since_us else {
            return self.from;
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "a span of microseconds of a passage, far below 2^52"
        )]
        let progress = (self.frame_us - since) as f64 / self.duration_us as f64;
        self.from + (self.to - self.from) * ease_out_quad(progress)
    }

    /// Whether a passage runs at the frame being drawn, or waits to start
    /// at the next: every frame until it ends is a new one.
    #[must_use]
    pub fn is_moving(&self) -> bool {
        (self.from - self.to).abs() > f64::EPSILON
            && self
                .since_us
                .is_none_or(|since| self.frame_us - since < self.duration_us)
    }

    /// Whether the handover frame covers everything and no passage runs:
    /// the screen may change hands.
    #[must_use]
    pub fn is_concealed(&self) -> bool {
        !self.is_moving() && (self.to - 1.0).abs() < f64::EPSILON
    }

    /// Whether the handover frame still waits for content to reveal.
    #[must_use]
    pub const fn is_waiting(&self) -> bool {
        self.waiting
    }

    /// When the handover frame stops waiting for content however little
    /// was drawn, in microseconds: [`REVEAL_DEADLINE_US`] after it was
    /// first drawn; `None` while it does not wait, or was not drawn yet.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        self.covered_since_us
            .filter(|_| self.waiting)
            .map(|since| since.saturating_add(REVEAL_DEADLINE_US))
    }

    /// Sets the presentation time of the frame being drawn: a passage asked
    /// for since the last frame starts at it, and a handover frame waiting
    /// for content counts its deadline from the first.
    ///
    /// The passage that ends at this frame, where one does.
    pub fn set_frame_time(&mut self, at_us: i64) -> Option<Passed> {
        self.frame_us = at_us;
        if self.since_us.is_none() && (self.from - self.to).abs() > f64::EPSILON {
            self.since_us = Some(at_us);
        }
        if self.waiting {
            self.covered_since_us.get_or_insert(at_us);
        }
        let since = self.since_us.filter(|_| !self.passed)?;
        self.frames = self.frames.saturating_add(1);
        let over_us = at_us.saturating_sub(since);
        if over_us < self.duration_us {
            return None;
        }
        self.passed = true;
        Some(Passed {
            revealed: self.to < 0.5,
            frames: self.frames,
            over_us,
        })
    }

    /// Reveals what there is where the handover frame waited for content
    /// past its deadline at `now_us`, whether a frame can be drawn or not:
    /// a session away from the front waits for nothing. On a screen
    /// `shown`, through the passage; on one not shown, at once, since
    /// nobody sees a passage there, and the first frame back shows the
    /// content as the screen's next holder left it. Whether it did.
    pub fn pass_deadline(&mut self, now_us: i64, shown: bool) -> bool {
        if self.deadline().is_none_or(|deadline| deadline > now_us) {
            return false;
        }
        self.reveal();
        if !shown {
            self.from = 0.0;
        }
        true
    }

    /// Reveals the content: the passage to no coverage starts at the next
    /// frame. The handover frame waits no longer.
    pub fn reveal(&mut self) {
        self.waiting = false;
        self.covered_since_us = None;
        self.pass_to(0.0, REVEAL_US);
    }

    /// Conceals the content: the passage to the handover frame covering
    /// everything starts at the next frame, from where the screen is.
    pub fn conceal(&mut self) {
        self.waiting = false;
        self.covered_since_us = None;
        self.pass_to(1.0, CONCEAL_US);
    }

    /// Starts the passage to `to` over `duration_us` at the next frame,
    /// from the coverage the frame being drawn has.
    fn pass_to(&mut self, to: f64, duration_us: i64) {
        if (self.to - to).abs() < f64::EPSILON {
            return;
        }
        self.from = self.coverage().clamp(0.0, 1.0);
        self.to = to;
        self.since_us = None;
        self.duration_us = duration_us;
        self.frames = 0;
        self.passed = false;
    }
}

/// The handover on the desktop's screen: the frame's place over the
/// content, whether the screen was handed over at all, and the firmware's
/// logo the frame shows, uploaded once.
#[derive(Debug, Default)]
pub(super) struct Screen {
    handover: Handover,
    /// Whether the compositor took the screen from another holder, and so
    /// gives it up through the handover frame: a headless screen was never
    /// handed over.
    handed: bool,
    logo: Option<Logo>,
    texture: Option<Texture>,
}

/// The handover frame as a frame draws it: how much of the content it
/// covers, and the firmware's logo and where it goes, where there is one
/// that fits the output.
#[derive(Debug)]
pub struct Cover<'a> {
    /// How much it covers: 1 all of the content, towards 0 less.
    pub coverage: f64,
    /// The logo's texture and its place on the output.
    pub logo: Option<(&'a Texture, Rectangle<Logical>)>,
}

impl Desktop {
    /// Takes the screen from its last holder -- the firmware, or another
    /// session's compositor: the handover frame covers it, showing `logo`,
    /// the firmware's, where there is one; and the screen is given up
    /// through it again ([`Desktop::conceal`]). Where the compositor
    /// `awaits_a_client` -- it starts one of its own, the shell or the
    /// greeter --, the frame covers the content until that client draws;
    /// where it starts none, nothing is coming that is worth a wait, and
    /// the content is revealed from the first frame on.
    pub fn take_screen(&mut self, logo: Option<Logo>, awaits_a_client: bool) {
        let screen = &mut self.handover;
        screen.handover = Handover::covering();
        screen.handed = true;
        screen.logo = logo;
        screen.texture = None;
        self.damaged = true;
        if !awaits_a_client {
            screen.handover.reveal();
            self.said.push((
                Priority::Info,
                String::from(
                    "no client of the compositor's own to wait for: the screen is revealed from \
                     its first frame",
                ),
            ));
        }
    }

    /// Conceals the content behind the handover frame: the compositor is
    /// to give the screen up. A screen never handed over is given up as it
    /// is.
    pub fn conceal(&mut self) {
        if self.handover.handed {
            self.handover.handover.conceal();
            self.damaged = true;
        }
    }

    /// Whether the screen may be given up: the handover frame covers it
    /// whole, or it was never handed over.
    #[must_use]
    pub fn is_concealed(&self) -> bool {
        !self.handover.handed || self.handover.handover.is_concealed()
    }

    /// When the handover frame stops waiting for content, in microseconds,
    /// while it waits ([`REVEAL_DEADLINE_US`]).
    #[must_use]
    pub fn handover_deadline(&self) -> Option<i64> {
        self.handover.handover.deadline()
    }

    /// The handover frame as the frame being drawn shows it, where it
    /// covers anything.
    #[must_use]
    pub fn handover_frame(&self) -> Option<Cover<'_>> {
        let coverage = self.handover.handover.coverage();
        if coverage <= 0.0 {
            return None;
        }
        let output = self.output.state().mode.size;
        let logo = self.handover.texture.as_ref().and_then(|texture| {
            let logo = self.handover.logo.as_ref()?;
            let size = (logo.image.width, logo.image.height);
            let screen = (
                u32::try_from(output.width).unwrap_or_default(),
                u32::try_from(output.height).unwrap_or_default(),
            );
            let (x, y) = firmware_logo::place(size, (logo.x, logo.y), screen)?;
            let coordinate = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
            Some((
                texture,
                Rectangle::new(
                    Point::new(coordinate(x), coordinate(y)),
                    Size::new(coordinate(size.0), coordinate(size.1)),
                ),
            ))
        });
        Some(Cover { coverage, logo })
    }

    /// Sets the handover frame's time to the frame being drawn's, and says
    /// how a passage that ends at it went: the measure of a fade on the
    /// screen it was drawn on (decision 0269).
    pub(super) fn set_handover_time(&mut self, at_us: i64) {
        if let Some(passed) = self.handover.handover.set_frame_time(at_us) {
            self.said.push((
                Priority::Info,
                format!(
                    "the content was {} over {} ms in {} frames",
                    if passed.revealed {
                        "revealed"
                    } else {
                        "concealed"
                    },
                    passed.over_us / 1000,
                    passed.frames
                ),
            ));
        }
    }

    /// Reveals what there is where the handover frame waited for content
    /// past its deadline at `now_us` -- through the passage on a screen
    /// `shown`, at once on one away from the front --, and says so:
    /// whether it did, and the screen is to be drawn anew.
    pub fn reveal_past_deadline(&mut self, now_us: i64, shown: bool) -> bool {
        if !self.handover.handover.pass_deadline(now_us, shown) {
            return false;
        }
        self.damaged = true;
        self.said.push((
            Priority::Warning,
            format!(
                "no client drew within {} ms of the first frame: the screen is revealed as \
                 it is",
                REVEAL_DEADLINE_US / 1000
            ),
        ));
        true
    }

    /// Whether the handover frame reveals or conceals the content at the
    /// frame being drawn.
    pub(super) fn handover_moving(&self) -> bool {
        self.handover.handover.is_moving()
    }

    /// Uploads the firmware's logo, once; and reveals the content where
    /// the handover frame waits for it and the frame shows a client's
    /// surface.
    pub(super) fn upload_handover(&mut self, renderer: &mut Renderer) {
        let screen = &mut self.handover;
        if screen.texture.is_none()
            && let Some(logo) = &screen.logo
        {
            let size = atomos_graphics::Size {
                width: logo.image.width,
                height: logo.image.height,
            };
            let stride = usize::try_from(logo.image.width)
                .unwrap_or(usize::MAX)
                .saturating_mul(4);
            match renderer.upload(Format::Argb8888, size, stride, &logo.image.pixels) {
                Ok(texture) => screen.texture = Some(texture),
                Err(error) => {
                    screen.logo = None;
                    self.said.push((
                        Priority::Warning,
                        format!(
                            "the firmware's logo could not be uploaded: {}",
                            atomos_error::said(&error)
                        ),
                    ));
                }
            }
        }
        if self.handover.handover.is_waiting() && self.shows_a_surface() {
            self.handover.handover.reveal();
            self.said.push((
                Priority::Info,
                String::from("a client's surface is drawn: the screen is revealed"),
            ));
        }
    }

    /// Whether a frame shows any client's surface with pixels.
    fn shows_a_surface(&self) -> bool {
        self.placed().iter().any(|placed| match placed {
            Placed::Surface { root, .. } => self.drawn(root).is_some(),
            Placed::Fill { .. } => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{CONCEAL_US, Handover, Passed, REVEAL_DEADLINE_US, REVEAL_US};

    fn close(left: f64, right: f64) -> bool {
        (left - right).abs() < 1e-9
    }

    #[test]
    fn a_screen_never_handed_over_shows_its_content_and_waits_for_nothing() {
        let mut shown = Handover::default();
        assert!(close(shown.coverage(), 0.0));
        assert!(!shown.is_moving());
        assert!(!shown.is_concealed());
        assert!(!shown.is_waiting());
        shown.set_frame_time(10);
        assert!(!shown.pass_deadline(i64::MAX, true));
        assert_eq!(shown.deadline(), None);
    }

    #[test]
    fn a_screen_just_taken_is_covered_until_its_content_is_revealed() {
        let mut taken = Handover::covering();
        assert!(close(taken.coverage(), 1.0));
        assert!(taken.is_concealed(), "covered, the screen may change hands");
        assert!(!taken.is_moving());
        assert_eq!(taken.deadline(), None, "no frame drawn yet");
        assert!(!taken.pass_deadline(i64::MAX, true), "no frame drawn yet");
        taken.set_frame_time(1_000);
        assert_eq!(taken.deadline(), Some(1_000 + REVEAL_DEADLINE_US));
        taken.set_frame_time(2_000);
        assert_eq!(
            taken.deadline(),
            Some(1_000 + REVEAL_DEADLINE_US),
            "from the first"
        );
        assert!(close(taken.coverage(), 1.0));
        taken.reveal();
        assert!(!taken.is_waiting());
        assert_eq!(taken.deadline(), None);
        assert!(taken.is_moving(), "the passage waits for the next frame");
        assert!(close(taken.coverage(), 1.0), "and starts there");
        assert_eq!(taken.set_frame_time(10_000), None);
        assert!(close(taken.coverage(), 1.0));
        assert_eq!(taken.set_frame_time(10_000 + REVEAL_US / 2), None);
        // EASE_OUT_QUAD halfway: three quarters of the way.
        assert!(close(taken.coverage(), 0.25), "{}", taken.coverage());
        assert!(taken.is_moving());
        assert_eq!(
            taken.set_frame_time(10_000 + REVEAL_US),
            Some(Passed {
                revealed: true,
                frames: 3,
                over_us: REVEAL_US
            })
        );
        assert!(close(taken.coverage(), 0.0));
        assert_eq!(taken.set_frame_time(20_000 + REVEAL_US), None, "said once");
        assert!(!taken.is_moving());
        assert!(!taken.is_concealed());
    }

    #[test]
    fn content_that_never_comes_is_revealed_at_the_deadline() {
        let mut taken = Handover::covering();
        taken.set_frame_time(5_000);
        assert!(!taken.pass_deadline(5_000 + REVEAL_DEADLINE_US - 1, true));
        assert!(taken.is_waiting());
        assert!(taken.pass_deadline(5_000 + REVEAL_DEADLINE_US, true));
        assert!(!taken.is_waiting());
        assert_eq!(taken.deadline(), None, "past, it waits for nothing");
        assert!(!taken.pass_deadline(i64::MAX, true), "revealed once");
        taken.set_frame_time(5_000 + REVEAL_DEADLINE_US + 10);
        assert!(
            close(taken.coverage(), 1.0),
            "the passage starts at the next frame"
        );
        taken.set_frame_time(5_000 + REVEAL_DEADLINE_US + 10 + REVEAL_US);
        assert!(close(taken.coverage(), 0.0));
        // Away from the front, nobody sees the passage: revealed at once.
        let mut away = Handover::covering();
        away.set_frame_time(5_000);
        assert!(away.pass_deadline(5_000 + REVEAL_DEADLINE_US, false));
        assert!(close(away.coverage(), 0.0));
        assert!(!away.is_moving());
        away.set_frame_time(5_000 + REVEAL_DEADLINE_US + 10);
        assert!(close(away.coverage(), 0.0), "the first frame back");
    }

    #[test]
    fn a_screen_given_up_is_concealed_from_where_it_was() {
        let mut shown = Handover::default();
        shown.set_frame_time(0);
        shown.conceal();
        assert!(!shown.is_concealed(), "the passage has to run first");
        shown.set_frame_time(100);
        shown.set_frame_time(100 + CONCEAL_US / 2);
        assert!(close(shown.coverage(), 0.75), "{}", shown.coverage());
        shown.conceal();
        assert!(close(shown.coverage(), 0.75), "asked again, it runs on");
        assert_eq!(
            shown.set_frame_time(100 + CONCEAL_US),
            Some(Passed {
                revealed: false,
                frames: 3,
                over_us: CONCEAL_US
            }),
            "asked again, the passage counts on"
        );
        assert!(shown.is_concealed());
        assert!(close(shown.coverage(), 1.0));
        // Revealed while it is concealed halfway: from there, back.
        let mut halfway = Handover::default();
        halfway.set_frame_time(0);
        halfway.conceal();
        halfway.set_frame_time(1);
        halfway.set_frame_time(1 + CONCEAL_US / 2);
        halfway.reveal();
        halfway.set_frame_time(2 + CONCEAL_US / 2);
        assert!(close(halfway.coverage(), 0.75), "{}", halfway.coverage());
        halfway.set_frame_time(2 + CONCEAL_US / 2 + REVEAL_US);
        assert!(close(halfway.coverage(), 0.0));
    }

    #[test]
    fn a_taken_screen_given_up_before_its_content_came_stays_covered() {
        let mut taken = Handover::covering();
        taken.set_frame_time(0);
        taken.conceal();
        assert!(!taken.is_waiting());
        assert!(taken.is_concealed(), "it was covered all along");
        taken.set_frame_time(REVEAL_DEADLINE_US * 2);
        assert!(!taken.pass_deadline(REVEAL_DEADLINE_US * 2, true));
        assert!(close(taken.coverage(), 1.0));
    }
}
