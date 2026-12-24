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
//! its content again first, within [`PASSAGE_US`], and leaves the handover
//! frame on the screen. Since both sides of a handover draw the same frame,
//! the moment the screen changes hands changes no pixel: what the eye sees
//! is one fade out and one fade in, never a black frame between, nor a
//! jump.
//!
//! Each passage is a fade of the desktop's one motion (decision 0257,
//! `atomos_motion`): its one duration, on the curve of what fades. It
//! starts at the frame after it was asked for, at that frame's
//! presentation time, as the overview's does. A passage asked while the
//! other runs starts from where that one has got to.
//!
//! Giving the screen up is bounded by time, not by a count of frames: a
//! passage starts at its first frame's presentation and that frame shows
//! its start, so a fade on a screen whose frames take longer than the
//! whole passage draws one frame of the content unchanged and a second
//! concealed -- a cut that costs a frame, which under a software
//! rasteriser is a second or more. So the concealing is drawn at once, in
//! one frame, where the screen's whole frames are slower than the passage
//! ([`Pace`]): the median of the last [`Pace::SAMPLES`] frames that
//! repainted a whole output, so that one slow frame -- a shader compiled,
//! a page fault -- does not turn a fast screen's fade into a cut. Where
//! fewer than [`Pace::SEVERAL`] were timed yet, the pace is not known and
//! the passage fades as it would on a fast screen, so that no fast screen
//! is cut for want of a measurement; on a slow one that costs a frame,
//! within the stop's bound. A frame of the handover frame alone is not
//! timed: it hides what it covers and draws little. Either way the
//! content is never shown unconcealed once the frame that conceals it is
//! drawn.

use atomos_graphics::{Format, Rect, Renderer, Texture};
use atomos_journal::Priority;
use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Point};

use super::transition::{FrameTime, Transition};
use super::{Changed, Desktop, Placed};
use crate::firmware_logo::{self, Logo};
use crate::paint::View;

/// How long a passage takes, the reveal and the conceal alike: the
/// desktop's one duration (decision 0257), in microseconds -- or none
/// where the person asked for reduced motion.
pub const PASSAGE_US: i64 = atomos_motion::MICROSECONDS;

/// The longest the handover frame covers the content after the first
/// frame without a client's surface to show, in microseconds.
pub const REVEAL_DEADLINE_US: i64 = 3_000_000;

/// The handover frame's place over the content: how much it covers, the
/// desktop's one fade carrying it (`Transition`), and the passage under
/// way.
#[derive(Debug, Clone, PartialEq)]
pub struct Handover {
    /// How much of the content the handover frame covers: 1 all of it, 0
    /// none.
    cover: Transition,
    /// The presentation time of the last frame of the primary head, in
    /// microseconds: what the passage is counted by.
    frame_us: i64,
    /// When the handover frame covering everything was first drawn, in
    /// microseconds, while it waits for content to reveal.
    covered_since_us: Option<i64>,
    /// Whether it waits for content to reveal.
    waiting: bool,
    /// Whether a passage was asked for and has not ended yet.
    passing: bool,
    /// The frames the passage under way was drawn in, its first included.
    frames: u32,
    /// The first of them's presentation time, in microseconds.
    first_us: Option<i64>,
    /// The last of them's, in microseconds.
    last_us: Option<i64>,
    /// How long the passage under way takes, in microseconds.
    passage_us: i64,
}

/// How fast the screen draws a frame that repaints a whole output: the
/// drawing times of the last [`Pace::SAMPLES`] such frames, which tell
/// whether a passage can be seen as a fade on it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pace {
    /// The drawing times, in microseconds, the oldest first.
    times: std::collections::VecDeque<i64>,
}

impl Pace {
    /// The whole frames whose median judges the screen's pace.
    pub const SAMPLES: usize = 5;

    /// A frame that repainted a whole output was drawn in `drawing_us`.
    pub fn record(&mut self, drawing_us: i64) {
        if self.times.len() == Self::SAMPLES {
            self.times.pop_front();
        }
        self.times.push_back(drawing_us);
    }

    /// The fewest whole frames the pace is judged by: fewer say too little
    /// of the screen, and its pace is not known.
    pub const SEVERAL: usize = 3;

    /// The median of the times recorded, the higher of the two middle ones
    /// where there is an even number -- the slower, as a cut costs less
    /// than a fade the screen cannot show: `None` before
    /// [`Pace::SEVERAL`].
    #[must_use]
    pub fn median_us(&self) -> Option<i64> {
        if self.times.len() < Self::SEVERAL {
            return None;
        }
        let mut sorted: Vec<i64> = self.times.iter().copied().collect();
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied()
    }

    /// The median whole frame where it is known to take `duration_us` or
    /// longer: a passage of that long cannot be seen as a fade on this
    /// screen, and is drawn at once. `None` where it is faster, and where
    /// fewer than [`Pace::SEVERAL`] were timed -- a pace not known never
    /// cuts a passage.
    #[must_use]
    pub fn too_slow_for(&self, duration_us: i64) -> Option<i64> {
        self.median_us().filter(|median| *median >= duration_us)
    }

    /// What the pace is, as the stop says it before it conceals: the
    /// median whole frame of the last ones timed, or that too few were.
    #[must_use]
    pub fn said(&self) -> String {
        let timed = self.times.len();
        match self.median_us() {
            Some(median) => format!(
                "the screen's pace: a frame of the whole screen takes {} ms to draw, the median \
                 of the last {timed}",
                median / 1000
            ),
            None => format!(
                "the screen's pace is not known: {timed} frame(s) of the whole screen timed, {} \
                 wanted",
                Self::SEVERAL
            ),
        }
    }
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
    /// How long after the frame before its last frame came, where that
    /// was the whole passage or longer and the passage ended there, at
    /// its target: a screen that slow cannot show it as a fade.
    pub cut_after_us: Option<i64>,
}

impl Default for Handover {
    /// Revealed: a screen that was never handed over, as the headless one.
    fn default() -> Self {
        Self {
            cover: Transition::resting(0.0, Curve::Fade),
            frame_us: 0,
            covered_since_us: None,
            waiting: false,
            passing: false,
            frames: 0,
            first_us: None,
            last_us: None,
            passage_us: 0,
        }
    }
}

impl Handover {
    /// The handover frame covering everything, waiting for content to
    /// reveal: a screen just taken.
    #[must_use]
    pub fn covering() -> Self {
        Self {
            cover: Transition::resting(1.0, Curve::Fade),
            waiting: true,
            ..Self::default()
        }
    }

    /// How much of the content the handover frame covers at `at_us`, the
    /// presentation of the frame being drawn on whichever head: 1 all of
    /// it, 0 none, between while a passage runs. A passage that has run
    /// its time is exactly where it went, not where the curve, found to a
    /// millionth, puts its end: a frame covered whole holds no share of the
    /// content.
    #[must_use]
    pub fn coverage_at(&self, at_us: i64) -> f64 {
        if self.cover.is_moving(at_us) {
            self.cover.value(at_us).clamp(0.0, 1.0)
        } else {
            self.cover.target()
        }
    }

    /// [`Self::coverage_at`] the primary head's last frame.
    #[must_use]
    pub fn coverage(&self) -> f64 {
        self.coverage_at(self.frame_us)
    }

    /// Whether a passage runs at the primary head's last frame, or waits to
    /// start at the next: every frame until it ends is a new one.
    #[must_use]
    pub fn is_moving(&self) -> bool {
        self.cover.is_moving(self.frame_us)
    }

    /// Whether the handover frame covers everything and no passage runs:
    /// the screen may change hands.
    #[must_use]
    pub fn is_concealed(&self) -> bool {
        !self.is_moving() && (self.cover.target() - 1.0).abs() < f64::EPSILON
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

    /// Sets the primary head's frame being drawn: a passage asked for
    /// since the last frame starts at it (`Transition::start`), and a
    /// handover frame waiting for content counts its deadline from the
    /// first frame's predicted presentation.
    ///
    /// The passage that ends at this frame, where one does: by its time,
    /// or at once where this frame came the whole passage or longer after
    /// the passage's frame before (decision 0269, amended 2026-12-24).
    pub fn set_frame_time(&mut self, frame: FrameTime) -> Option<Passed> {
        let at_us = frame.at_us;
        self.frame_us = at_us;
        self.cover.start(frame);
        if self.waiting {
            self.covered_since_us.get_or_insert(at_us);
        }
        if !self.passing {
            return None;
        }
        self.frames = self.frames.saturating_add(1);
        let first = *self.first_us.get_or_insert(at_us);
        // A frame that comes the whole passage or longer after the one
        // before tells a screen too slow for this passage as it runs --
        // whatever its pace was known to be when it began: the passage
        // ends in this frame, at its target. A single frame a little late
        // leaves it (its lateness is counted out of the transition).
        let gap_us = self.last_us.map(|last| at_us.saturating_sub(last));
        self.last_us = Some(at_us);
        let cut_after_us =
            gap_us.filter(|gap| *gap >= self.passage_us && self.cover.is_moving(at_us));
        if cut_after_us.is_some() {
            self.cover = Transition::resting(self.cover.target(), Curve::Fade);
        }
        if self.cover.is_moving(at_us) {
            return None;
        }
        self.passing = false;
        Some(Passed {
            revealed: self.cover.target() < 0.5,
            frames: self.frames,
            over_us: at_us.saturating_sub(first),
            cut_after_us,
        })
    }

    /// Reveals what there is where the handover frame waited for content
    /// past its deadline at `now_us`, whether a frame can be drawn or not:
    /// a session away from the front waits for nothing. On a screen
    /// `shown`, through the passage of `duration_us`; on one not shown, at
    /// once, since nobody sees a passage there, and the first frame back
    /// shows the content as the screen's next holder left it. Whether it
    /// did.
    pub fn pass_deadline(&mut self, now_us: i64, shown: bool, duration_us: i64) -> bool {
        if self.deadline().is_none_or(|deadline| deadline > now_us) {
            return false;
        }
        if shown {
            self.reveal(duration_us);
        } else {
            self.waiting = false;
            self.covered_since_us = None;
            self.cover = Transition::resting(0.0, Curve::Fade);
            self.passing = false;
        }
        true
    }

    /// Reveals the content: the passage to no coverage, over
    /// `duration_us`, starts at the next frame. The handover frame waits no
    /// longer.
    pub fn reveal(&mut self, duration_us: i64) {
        self.waiting = false;
        self.covered_since_us = None;
        self.pass_to(0.0, duration_us);
    }

    /// Conceals the content: the passage to the handover frame covering
    /// everything, over `duration_us`, starts at the next frame, from where
    /// the screen is.
    pub fn conceal(&mut self, duration_us: i64) {
        self.waiting = false;
        self.covered_since_us = None;
        self.pass_to(1.0, duration_us);
    }

    /// Starts the passage to `to` over `duration_us` at the next frame,
    /// from the coverage the primary head's last frame showed.
    fn pass_to(&mut self, to: f64, duration_us: i64) {
        if (self.cover.target() - to).abs() < f64::EPSILON {
            return;
        }
        self.cover.go(to, self.frame_us, duration_us);
        self.passing = true;
        self.frames = 0;
        self.first_us = None;
        self.last_us = None;
        self.passage_us = duration_us;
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
    /// The firmware's logo, where there is one that fits the primary
    /// output.
    pub logo: Option<Shown<'a>>,
}

/// The firmware's logo as the handover frame shows it: a picture in
/// pixels, drawn pixel for pixel on the primary output where the firmware
/// drew it, whatever the output's scale.
#[derive(Debug, Clone, Copy)]
pub struct Shown<'a> {
    /// Its pixels.
    pub texture: &'a Texture,
    /// The top left corner of the output it is on, in the logical space.
    pub output: Point<Logical>,
    /// Its place in that output's pixels.
    pub place: Rect,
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
        let duration_us = self.animated(PASSAGE_US);
        let screen = &mut self.handover;
        screen.handover = Handover::covering();
        screen.handed = true;
        screen.logo = logo;
        screen.texture = None;
        self.changed = Changed::Places;
        if !awaits_a_client {
            screen.handover.reveal(duration_us);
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
    /// is. Through the passage, except where the screen's whole frames are
    /// known, by `pace`, to take the passage or longer: there at once, in
    /// the next frame -- said, with why. A pace not yet known fades.
    pub fn conceal(&mut self, pace: &Pace) {
        if !self.handover.handed {
            return;
        }
        let mut duration_us = self.animated(PASSAGE_US);
        if let Some(median) = pace.too_slow_for(duration_us).filter(|_| duration_us > 0) {
            self.said.push((
                Priority::Info,
                format!(
                    "the content is concealed at once: a frame of the whole screen takes {} ms \
                     to draw, longer than the passage's {} ms",
                    median / 1000,
                    duration_us / 1000
                ),
            ));
            duration_us = 0;
        }
        self.handover.handover.conceal(duration_us);
        self.changed = Changed::Places;
    }

    /// Whether the screen may be given up: the handover frame covers it
    /// whole, or it was never handed over.
    #[must_use]
    pub fn is_concealed(&self) -> bool {
        !self.handover.handed || self.handover.handover.is_concealed()
    }

    /// Whether the frame being drawn is the handover frame alone, covering
    /// the whole of the content: a screen handed over, concealed, with no
    /// passage running. Only that frame may be left on the screen past the
    /// compositor's end, as the next master can read what is left there
    /// (decision 0294).
    #[must_use]
    pub fn leaves_the_screen(&self) -> bool {
        self.handover.handed && self.handover.handover.is_concealed()
    }

    /// When the handover frame stops waiting for content, in microseconds,
    /// while it waits ([`REVEAL_DEADLINE_US`]).
    #[must_use]
    pub fn handover_deadline(&self) -> Option<i64> {
        self.handover.handover.deadline()
    }

    /// The handover frame as the frame being drawn shows it, on whichever
    /// head, where it covers anything: over every head, and the logo, in
    /// the desktop's logical space, where the firmware drew it on the
    /// primary one -- the screen the firmware drew on.
    #[must_use]
    pub fn handover_frame(&self) -> Option<Cover<'_>> {
        let coverage = self.handover.handover.coverage_at(self.management.frame_us);
        if coverage <= 0.0 {
            return None;
        }
        let logo = self.handover.texture.as_ref().and_then(|texture| {
            let logo = self.handover.logo.as_ref()?;
            // The firmware's screen is the panel's pixels, not its logical
            // size: the logo goes where it drew it, to the pixel.
            let primary = View::of(&self.primary_output()?.state());
            let size = (logo.image.width, logo.image.height);
            let screen = (primary.size.width, primary.size.height);
            let (x, y) = firmware_logo::place(size, (logo.x, logo.y), screen)?;
            let coordinate = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
            Some(Shown {
                texture,
                output: primary.origin,
                place: Rect {
                    x: coordinate(x),
                    y: coordinate(y),
                    width: size.0,
                    height: size.1,
                },
            })
        });
        Some(Cover { coverage, logo })
    }

    /// Sets the handover frame's time to the frame being drawn's, and says
    /// how a passage that ends at it went: the measure of a fade on the
    /// screen it was drawn on (decision 0269).
    pub(super) fn set_handover_time(&mut self, frame: FrameTime) {
        if let Some(passed) = self.handover.handover.set_frame_time(frame) {
            if let Some(gap_us) = passed.cut_after_us {
                self.said.push((
                    Priority::Info,
                    format!(
                        "the passage ends at once: a frame came {} ms after the one before, \
                         the passage's {} ms or longer",
                        gap_us / 1000,
                        self.handover.handover.passage_us / 1000
                    ),
                ));
            }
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
        let duration_us = self.animated(PASSAGE_US);
        if !self
            .handover
            .handover
            .pass_deadline(now_us, shown, duration_us)
        {
            return false;
        }
        self.changed = Changed::Places;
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
            let duration_us = self.animated(PASSAGE_US);
            self.handover.handover.reveal(duration_us);
            self.said.push((
                Priority::Info,
                String::from("a client's surface is drawn: the screen is revealed"),
            ));
        }
    }

    /// Whether a frame shows any client's surface with pixels: the
    /// compositor's own fills and close buttons are no client's.
    fn shows_a_surface(&self) -> bool {
        self.placed().iter().any(|placed| match placed {
            Placed::Surface { root, .. } => self.drawn(root).is_some(),
            Placed::Fill { .. } | Placed::Close { .. } => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FrameTime, Handover, PASSAGE_US, Pace, Passed, REVEAL_DEADLINE_US};
    use crate::desktop::{Before, PresentationTime};

    /// A frame to be presented at `at_us`, after one that changed nothing.
    const fn frame(at_us: i64) -> FrameTime {
        FrameTime {
            at_us,
            before: Before::Unchanged,
        }
    }

    fn close(left: f64, right: f64) -> bool {
        (left - right).abs() < 1e-9
    }

    /// The share of its way a fade has gone halfway through its time.
    fn halfway_along() -> f64 {
        atomos_motion::Curve::Fade.at(0.5)
    }

    #[test]
    fn a_screen_never_handed_over_shows_its_content_and_waits_for_nothing() {
        let mut shown = Handover::default();
        assert!(close(shown.coverage(), 0.0));
        assert!(!shown.is_moving());
        assert!(!shown.is_concealed());
        assert!(!shown.is_waiting());
        shown.set_frame_time(frame(10));
        assert!(!shown.pass_deadline(i64::MAX, true, PASSAGE_US));
        assert_eq!(shown.deadline(), None);
    }

    #[test]
    fn a_screen_just_taken_is_covered_until_its_content_is_revealed() {
        let mut taken = Handover::covering();
        assert!(close(taken.coverage(), 1.0));
        assert!(taken.is_concealed(), "covered, the screen may change hands");
        assert!(!taken.is_moving());
        assert_eq!(taken.deadline(), None, "no frame drawn yet");
        assert!(
            !taken.pass_deadline(i64::MAX, true, PASSAGE_US),
            "no frame drawn yet"
        );
        taken.set_frame_time(frame(1_000));
        assert_eq!(taken.deadline(), Some(1_000 + REVEAL_DEADLINE_US));
        taken.set_frame_time(frame(2_000));
        assert_eq!(
            taken.deadline(),
            Some(1_000 + REVEAL_DEADLINE_US),
            "from the first"
        );
        assert!(close(taken.coverage(), 1.0));
        taken.reveal(PASSAGE_US);
        assert!(!taken.is_waiting());
        assert_eq!(taken.deadline(), None);
        assert!(taken.is_moving(), "the passage waits for the next frame");
        assert!(close(taken.coverage(), 1.0), "and starts there");
        assert_eq!(taken.set_frame_time(frame(10_000)), None);
        assert!(close(taken.coverage(), 1.0));
        assert_eq!(taken.set_frame_time(frame(10_000 + PASSAGE_US / 2)), None);
        // Halfway in time, the fade's curve's share of the way.
        assert!(
            close(taken.coverage(), 1.0 - halfway_along()),
            "{}",
            taken.coverage()
        );
        assert!(taken.is_moving());
        assert_eq!(
            taken.set_frame_time(frame(10_000 + PASSAGE_US)),
            Some(Passed {
                revealed: true,
                frames: 3,
                over_us: PASSAGE_US,
                cut_after_us: None,
            })
        );
        assert!(close(taken.coverage(), 0.0));
        assert_eq!(
            taken.set_frame_time(frame(20_000 + PASSAGE_US)),
            None,
            "said once"
        );
        assert!(!taken.is_moving());
        assert!(!taken.is_concealed());
    }

    #[test]
    fn content_that_never_comes_is_revealed_at_the_deadline() {
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(5_000));
        assert!(!taken.pass_deadline(5_000 + REVEAL_DEADLINE_US - 1, true, PASSAGE_US));
        assert!(taken.is_waiting());
        assert!(taken.pass_deadline(5_000 + REVEAL_DEADLINE_US, true, PASSAGE_US));
        assert!(!taken.is_waiting());
        assert_eq!(taken.deadline(), None, "past, it waits for nothing");
        assert!(
            !taken.pass_deadline(i64::MAX, true, PASSAGE_US),
            "revealed once"
        );
        taken.set_frame_time(frame(5_000 + REVEAL_DEADLINE_US + 10));
        assert!(
            close(taken.coverage(), 1.0),
            "the passage starts at the next frame"
        );
        taken.set_frame_time(frame(5_000 + REVEAL_DEADLINE_US + 10 + PASSAGE_US));
        assert!(close(taken.coverage(), 0.0));
        // Away from the front, nobody sees the passage: revealed at once.
        let mut away = Handover::covering();
        away.set_frame_time(frame(5_000));
        assert!(away.pass_deadline(5_000 + REVEAL_DEADLINE_US, false, PASSAGE_US));
        assert!(close(away.coverage(), 0.0));
        assert!(!away.is_moving());
        away.set_frame_time(frame(5_000 + REVEAL_DEADLINE_US + 10));
        assert!(close(away.coverage(), 0.0), "the first frame back");
    }

    #[test]
    fn a_screen_given_up_is_concealed_from_where_it_was() {
        let mut shown = Handover::default();
        shown.set_frame_time(frame(0));
        shown.conceal(PASSAGE_US);
        assert!(!shown.is_concealed(), "the passage has to run first");
        shown.set_frame_time(frame(100));
        shown.set_frame_time(frame(100 + PASSAGE_US / 2));
        assert!(
            close(shown.coverage(), halfway_along()),
            "{}",
            shown.coverage()
        );
        shown.conceal(PASSAGE_US);
        assert!(
            close(shown.coverage(), halfway_along()),
            "asked again, it runs on"
        );
        assert_eq!(
            shown.set_frame_time(frame(100 + PASSAGE_US)),
            Some(Passed {
                revealed: false,
                frames: 3,
                over_us: PASSAGE_US,
                cut_after_us: None,
            }),
            "asked again, the passage counts on"
        );
        assert!(shown.is_concealed());
        assert!(close(shown.coverage(), 1.0));
        // Revealed while it is concealed halfway: from there, back.
        let mut halfway = Handover::default();
        halfway.set_frame_time(frame(0));
        halfway.conceal(PASSAGE_US);
        halfway.set_frame_time(frame(1));
        halfway.set_frame_time(frame(1 + PASSAGE_US / 2));
        halfway.reveal(PASSAGE_US);
        halfway.set_frame_time(frame(2 + PASSAGE_US / 2));
        assert!(
            close(halfway.coverage(), halfway_along()),
            "{}",
            halfway.coverage()
        );
        halfway.set_frame_time(frame(2 + PASSAGE_US / 2 + PASSAGE_US));
        assert!(close(halfway.coverage(), 0.0));
    }

    #[test]
    fn a_taken_screen_given_up_before_its_content_came_stays_covered() {
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(0));
        taken.conceal(PASSAGE_US);
        assert!(!taken.is_waiting());
        assert!(taken.is_concealed(), "it was covered all along");
        taken.set_frame_time(frame(REVEAL_DEADLINE_US * 2));
        assert!(!taken.pass_deadline(REVEAL_DEADLINE_US * 2, true, PASSAGE_US));
        assert!(close(taken.coverage(), 1.0));
    }

    /// A pace of the whole frames drawn in `times`, in that order.
    fn paced(times: &[i64]) -> Pace {
        let mut pace = Pace::default();
        for time in times {
            pace.record(*time);
        }
        pace
    }

    #[test]
    fn the_pace_is_the_median_of_the_last_whole_frames_once_several_were_timed() {
        assert_eq!(Pace::default().median_us(), None);
        assert_eq!(paced(&[7, 8]).median_us(), None, "fewer than several");
        assert_eq!(paced(&[30, 10, 20]).median_us(), Some(20));
        // Of two middle ones, the higher: the slower.
        assert_eq!(paced(&[40, 10, 30, 20]).median_us(), Some(30));
        // Only the last five count: the two slow frames first drawn are
        // forgotten as five fast ones follow.
        let pace = paced(&[900, 900, 1, 2, 3, 4, 5]);
        assert_eq!(pace.median_us(), Some(3));
        assert_eq!((Pace::SAMPLES, Pace::SEVERAL), (5, 3));
    }

    #[test]
    fn a_passage_is_cut_only_where_the_whole_frames_are_known_to_be_slower_than_it() {
        // Not timed yet, or too little: the pace is not known, and a pace
        // not known never cuts.
        assert_eq!(Pace::default().too_slow_for(PASSAGE_US), None);
        assert_eq!(paced(&[900_000, 900_000]).too_slow_for(PASSAGE_US), None);
        // A fast screen with one slow frame -- a shader compiled -- fades.
        assert_eq!(
            paced(&[16_000, 900_000, 15_000, 17_000, 16_000]).too_slow_for(PASSAGE_US),
            None
        );
        // A screen whose frames take the passage or longer is cut.
        assert_eq!(
            paced(&[PASSAGE_US, PASSAGE_US, 1]).too_slow_for(PASSAGE_US),
            Some(PASSAGE_US)
        );
        assert_eq!(
            paced(&[1_300_000, 16_000, 1_250_000, 1_400_000, 1_310_000]).too_slow_for(PASSAGE_US),
            Some(1_300_000)
        );
        assert_eq!(
            paced(&[PASSAGE_US - 1, PASSAGE_US - 1, 1]).too_slow_for(PASSAGE_US),
            None
        );
    }

    /// A frame to be presented at `at_us`, after one predicted for
    /// `predicted_us` that was presented at `presented_us`.
    const fn after(at_us: i64, predicted_us: i64, presented_us: i64) -> FrameTime {
        FrameTime {
            at_us,
            before: Before::Presented(PresentationTime {
                predicted_us,
                at_us: presented_us,
            }),
        }
    }

    /// Requirement: decision 0294's passages within the stop's bound on a
    /// screen that turns slow as a passage runs -- the effect stage's red of
    /// 2026-12-24, a stop whose frames took 0.6 to 1.3 s each. Technique:
    /// state transition, both ways. Oracle: the passage's first frame
    /// presented 790 ms late has that lateness counted out, so the frame
    /// after still shows the passage's start; coming 800 ms after the one
    /// before -- the whole passage or longer -- it ends the passage there,
    /// at its target, and says how late it came.
    #[test]
    fn a_frame_a_whole_passage_after_the_one_before_ends_the_passage_at_its_target() {
        for (reveal, at_us) in [(true, 10_000), (false, 2_000_000)] {
            let mut taken = Handover::covering();
            taken.set_frame_time(frame(1_000));
            if reveal {
                taken.reveal(PASSAGE_US);
            } else {
                taken.reveal(0);
                taken.set_frame_time(frame(2_000));
                taken.conceal(PASSAGE_US);
            }
            assert_eq!(taken.set_frame_time(frame(at_us)), None);
            assert_eq!(
                taken.set_frame_time(after(at_us + 800_000, at_us, at_us + 790_000)),
                Some(Passed {
                    revealed: reveal,
                    frames: 2,
                    over_us: 800_000,
                    cut_after_us: Some(800_000),
                })
            );
            assert!(!taken.is_moving());
            let target = if reveal { 0.0 } else { 1.0 };
            assert!(close(taken.coverage(), target), "{}", taken.coverage());
        }
        // A frame whose passage's time is past already ends it by its time,
        // not as a cut, however long after the one before it came.
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(1_000));
        taken.reveal(PASSAGE_US);
        assert_eq!(taken.set_frame_time(frame(10_000)), None);
        assert_eq!(
            taken.set_frame_time(frame(10_000 + 800_000)),
            Some(Passed {
                revealed: true,
                frames: 2,
                over_us: 800_000,
                cut_after_us: None,
            })
        );
    }

    /// Requirement: 92d2468390's allowance -- a single frame a little late
    /// leaves the passage a fade. Technique: boundary below the passage.
    /// Oracle: the first frame presented 140 ms late is counted out, the
    /// next comes 150 ms after it, less than the passage's 200 ms, and the
    /// passage goes on through its time, four frames, with no cut.
    #[test]
    fn a_passage_with_one_late_frame_still_fades() {
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(1_000));
        taken.reveal(PASSAGE_US);
        assert_eq!(taken.set_frame_time(frame(10_000)), None);
        assert_eq!(taken.set_frame_time(after(160_000, 10_000, 150_000)), None);
        assert!(taken.coverage() > 0.0 && taken.coverage() < 1.0);
        assert_eq!(taken.set_frame_time(frame(250_000)), None);
        assert!(taken.is_moving());
        assert_eq!(
            taken.set_frame_time(frame(350_000)),
            Some(Passed {
                revealed: true,
                frames: 4,
                over_us: 340_000,
                cut_after_us: None,
            })
        );
    }

    #[test]
    fn the_pace_says_its_median_or_that_too_few_were_timed() {
        assert_eq!(
            paced(&[900_000, 16_000]).said(),
            "the screen's pace is not known: 2 frame(s) of the whole screen timed, 3 wanted"
        );
        assert_eq!(
            paced(&[16_000, 640_000, 17_000]).said(),
            "the screen's pace: a frame of the whole screen takes 17 ms to draw, the median of \
             the last 3"
        );
    }
}
