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
//! rasteriser is a second or more. So one judgment ([`Pace::judged`]),
//! asked as a passage starts and again at each of its frames, tells
//! whether the passage can be seen as a fade at the screen's pace: where
//! not, it is drawn at once, in the frame being drawn, and says by which
//! frames it judged. The pace is the median of the last [`Pace::SAMPLES`]
//! frames that repainted a whole output, so that one slow frame -- a
//! shader compiled, a page fault -- does not turn a fast screen's fade into
//! a cut; where fewer than [`Pace::SEVERAL`] of those were timed, the
//! frames that repainted a part of one, which can only ever tell a screen
//! too slow; and at each frame of the passage, how long after the one
//! before it came. Where none of them tells a screen too slow, the pace is
//! not known or fast and the passage fades, so that no fast screen is cut
//! for want of a measurement. A frame of the handover frame alone is not
//! timed: it hides what it covers and draws little. Either way the content
//! is never shown unconcealed once the frame that conceals it is drawn.

use atomos_graphics::{Format, Rect, Renderer, Texture};
use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::compositor::{
    COMPOSITOR_CONTENT_CONCEALED, COMPOSITOR_CONTENT_REVEALED, COMPOSITOR_IMAGE_NOT_DRAWN,
    COMPOSITOR_PASSAGE_JUDGED, COMPOSITOR_REVEALED_AT_THE_DEADLINE,
    COMPOSITOR_REVEALED_BY_A_CLIENT, COMPOSITOR_REVEALED_WITHOUT_WAITING,
};
use atomos_motion::Curve;
use atomos_statistics::{Level, Sample};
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

/// The drawing times of the last [`Pace::SAMPLES`] frames of one kind, in
/// microseconds, the oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Times(std::collections::VecDeque<i64>);

impl Times {
    /// No frame timed.
    const NONE: Self = Self(std::collections::VecDeque::new());

    /// A frame was drawn in `drawing_us`: the oldest of [`Pace::SAMPLES`]
    /// forgotten.
    fn record(&mut self, drawing_us: i64) {
        if self.0.len() == Pace::SAMPLES {
            self.0.pop_front();
        }
        self.0.push_back(drawing_us);
    }

    /// The median of the times recorded, the higher of the two middle ones
    /// where there is an even number -- the slower, as a cut costs less
    /// than a fade the screen cannot show: the upper median
    /// ([`Sample::upper_quantile`]), a time a frame took. `None` before
    /// [`Pace::SEVERAL`].
    fn median_us(&self) -> Option<i64> {
        if self.0.len() < Pace::SEVERAL {
            return None;
        }
        let times: Vec<i64> = self.0.iter().copied().collect();
        Sample::of_integers(&times)
            .ok()
            .map(|sample| sample.upper_quantile_rounded(Level::MEDIAN))
    }
}

/// How fast the screen draws: the drawing times of the last
/// [`Pace::SAMPLES`] frames that repainted a whole output, and of the last
/// as many that repainted a part of one, which tell whether a passage can
/// be seen as a fade on it ([`Pace::judged`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pace {
    /// The frames that repainted a whole output.
    whole: Times,
    /// The frames that repainted a part of one.
    parts: Times,
}

impl Pace {
    /// No frame timed: a session's first.
    pub const NONE: Self = Self {
        whole: Times::NONE,
        parts: Times::NONE,
    };

    /// The frames of each kind whose median judges the screen's pace.
    pub const SAMPLES: usize = 5;

    /// The fewest frames of a kind the pace is judged by: fewer say too
    /// little of the screen.
    pub const SEVERAL: usize = 3;

    /// A frame that repainted a whole output was drawn in `drawing_us`.
    pub fn record(&mut self, drawing_us: i64) {
        self.whole.record(drawing_us);
    }

    /// A frame that repainted a part of an output was drawn in
    /// `drawing_us`.
    pub fn record_part(&mut self, drawing_us: i64) {
        self.parts.record(drawing_us);
    }

    /// The median of the whole frames timed: `None` before
    /// [`Pace::SEVERAL`].
    #[must_use]
    pub fn median_us(&self) -> Option<i64> {
        self.whole.median_us()
    }

    /// Whether a passage of `duration_us` can be seen as a fade at this
    /// pace, asked as it starts and again at each of its frames -- where
    /// the frame came `came_after_us` after the passage's one before.
    ///
    /// A frame that came the whole passage or longer after the one before
    /// shows a screen too slow for it, whatever its pace was. Else the
    /// whole frames judge, once [`Pace::SEVERAL`] were timed: a median of
    /// the passage or longer cannot show it. Before that the frames that
    /// repainted a part judge, and only one way: a part never takes longer
    /// to draw than the whole output it is part of at the same pace, so
    /// parts already as slow as the passage prove the whole is too -- but
    /// fast parts say nothing of the whole, which may draw far more, and
    /// leave the pace not known. A pace not known fades, so that no fast
    /// screen is cut for want of a measurement; where it was slow after
    /// all, the passage's own frames end it as they come.
    #[must_use]
    pub fn judged(&self, duration_us: i64, came_after_us: Option<i64>) -> Judged {
        if let Some(gap_us) = came_after_us.filter(|gap| *gap >= duration_us) {
            return Judged::AtOnce(Basis::Gap(gap_us));
        }
        if let Some(median_us) = self.whole.median_us() {
            let basis = Basis::Whole {
                median_us,
                timed: self.whole.0.len(),
            };
            return if median_us >= duration_us {
                Judged::AtOnce(basis)
            } else {
                Judged::Fades(basis)
            };
        }
        if let Some(median_us) = self
            .parts
            .median_us()
            .filter(|median| *median >= duration_us)
        {
            return Judged::AtOnce(Basis::Parts {
                median_us,
                timed: self.parts.0.len(),
            });
        }
        Judged::Fades(Basis::Unknown {
            whole: self.whole.0.len(),
            parts: self.parts.0.len(),
        })
    }
}

/// What a passage was judged by ([`Pace::judged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// The median of the last whole frames, `timed` of them.
    Whole {
        /// The median, in microseconds.
        median_us: i64,
        /// The frames it is the median of.
        timed: usize,
    },
    /// The median of the last frames that repainted a part, `timed` of
    /// them, the whole ones too few: as slow as the passage or slower.
    Parts {
        /// The median, in microseconds.
        median_us: i64,
        /// The frames it is the median of.
        timed: usize,
    },
    /// A frame of the passage came this long after the one before, in
    /// microseconds.
    Gap(i64),
    /// Too few whole frames timed to know the pace, and the frames of a
    /// part, of which `parts` were, none too slow.
    Unknown {
        /// The whole frames timed.
        whole: usize,
        /// The frames of a part timed.
        parts: usize,
    },
}

impl std::fmt::Display for Basis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Whole { median_us, timed } => write!(
                f,
                "a frame of the whole screen takes {} ms to draw, the median of the last {timed}",
                median_us / 1000
            ),
            Self::Parts { median_us, timed } => write!(
                f,
                "a frame of a part of the screen takes {} ms to draw, the median of the last \
                 {timed}, and the whole screen no less",
                median_us / 1000
            ),
            Self::Gap(gap_us) => {
                write!(f, "a frame came {} ms after the one before", gap_us / 1000)
            }
            Self::Unknown { whole, parts } => write!(
                f,
                "the screen's pace is not known: {whole} frame(s) of the whole screen timed, {} \
                 wanted, and {parts} of a part, none of which tells it too slow",
                Pace::SEVERAL
            ),
        }
    }
}

/// Whether a passage can be seen as a fade ([`Pace::judged`]), and by
/// what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// It can: it runs through its time.
    Fades(Basis),
    /// It cannot: it is drawn at once, in the frame being drawn.
    AtOnce(Basis),
}

impl Judged {
    /// The judgment as the journal says it, of a passage of `duration_us`:
    /// one line for each outcome, the same as it starts and at a frame.
    #[must_use]
    pub fn said(&self, duration_us: i64) -> String {
        match self {
            Self::Fades(basis) => {
                format!(
                    "the passage fades through its {} ms: {basis}",
                    duration_us / 1000
                )
            }
            Self::AtOnce(basis) => format!(
                "the passage is drawn at once: {basis}, the passage's {} ms or longer",
                duration_us / 1000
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
    /// Why it ended at this frame before its time, where it did: the pace
    /// judged at the frame too slow for it ([`Pace::judged`]), and it
    /// ended there, at its target.
    pub cut: Option<Basis>,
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
    /// or at once where `pace`, asked at this frame, judges the screen too
    /// slow for it ([`Pace::judged`], decision 0269, amended 2026-12-24).
    pub fn set_frame_time(&mut self, frame: FrameTime, pace: &Pace) -> Option<Passed> {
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
        // The pace judged again at each frame, with how long after the one
        // before this one came: a screen that turned too slow for this
        // passage as it runs -- whatever it was judged when it began --
        // ends it in this frame, at its target. A single frame a little
        // late leaves it (its lateness is counted out of the transition).
        let gap_us = self.last_us.map(|last| at_us.saturating_sub(last));
        self.last_us = Some(at_us);
        let cut = match pace.judged(self.passage_us, gap_us) {
            Judged::AtOnce(basis) if self.cover.is_moving(at_us) => Some(basis),
            Judged::AtOnce(_) | Judged::Fades(_) => None,
        };
        if cut.is_some() {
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
            cut,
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
    /// How fast the screen draws: whether a passage is seen as a fade.
    pace: Pace,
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
            self.said.push(Deferred::new(
                Priority::Info,
                &COMPOSITOR_REVEALED_WITHOUT_WAITING,
                String::from(
                    "no client of the compositor's own to wait for: the screen is revealed from \
                     its first frame",
                ),
            ));
        }
    }

    /// How fast the screen draws, which the frames drawn are recorded in:
    /// whether a passage is seen as a fade ([`Pace::judged`]).
    pub fn pace_mut(&mut self) -> &mut Pace {
        &mut self.handover.pace
    }

    /// Conceals the content behind the handover frame: the compositor is
    /// to give the screen up. A screen never handed over is given up as it
    /// is. Through the passage, or at once, in the next frame, where the
    /// screen's pace is judged too slow for it ([`Pace::judged`]) -- said,
    /// either way, with what it was judged by, where there is a passage to
    /// judge: content not concealed yet, and motion not reduced to none.
    pub fn conceal(&mut self) {
        if !self.handover.handed {
            return;
        }
        let mut duration_us = self.animated(PASSAGE_US);
        if duration_us > 0 && !self.handover.handover.is_concealed() {
            let judged = self.handover.pace.judged(duration_us, None);
            self.said.push(Deferred::new(
                Priority::Info,
                &COMPOSITOR_PASSAGE_JUDGED,
                judged.said(duration_us),
            ));
            if let Judged::AtOnce(_) = judged {
                duration_us = 0;
            }
        }
        self.handover.handover.conceal(duration_us);
        self.changed = Changed::Places;
    }

    /// Whether the compositor took the screen from another holder -- the
    /// firmware, or another session's compositor -- and so gives it up
    /// through the handover frame: a headless screen was never handed over.
    #[must_use]
    pub const fn screen_was_handed_over(&self) -> bool {
        self.handover.handed
    }

    /// Whether the content is revealed: the handover frame is gone from
    /// it and no passage moves it, or the screen was never handed over.
    #[must_use]
    pub(super) fn content_revealed(&self) -> bool {
        let handover = &self.handover.handover;
        !self.handover.handed
            || (!handover.is_waiting() && !handover.is_moving() && handover.coverage() <= 0.0)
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
        let screen = &mut self.handover;
        if let Some(passed) = screen.handover.set_frame_time(frame, &screen.pace) {
            if let Some(basis) = passed.cut {
                self.said.push(Deferred::new(
                    Priority::Info,
                    &COMPOSITOR_PASSAGE_JUDGED,
                    Judged::AtOnce(basis).said(self.handover.handover.passage_us),
                ));
            }
            if passed.revealed {
                // The overview's component draws after the content, now
                // (`ready`).
                self.configure_held_once_revealed();
            }
            let (message, how) = if passed.revealed {
                (&COMPOSITOR_CONTENT_REVEALED, "revealed")
            } else {
                (&COMPOSITOR_CONTENT_CONCEALED, "concealed")
            };
            self.said.push(Deferred::new(
                Priority::Info,
                message,
                format!(
                    "the content was {how} over {} ms in {} frames",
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
        // Revealed at once away from the front: the overview's component
        // draws now (`ready`).
        self.configure_held_once_revealed();
        self.said.push(Deferred::new(
            Priority::Warning,
            &COMPOSITOR_REVEALED_AT_THE_DEADLINE,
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
                    self.said.push(Deferred::new(
                        Priority::Warning,
                        &COMPOSITOR_IMAGE_NOT_DRAWN,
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
            self.said.push(Deferred::new(
                Priority::Info,
                &COMPOSITOR_REVEALED_BY_A_CLIENT,
                String::from("a client's surface is drawn: the screen is revealed"),
            ));
        }
    }

    /// Whether a frame shows any client's surface with pixels: the
    /// compositor's own fills and close buttons are no client's.
    fn shows_a_surface(&self) -> bool {
        self.placed().iter().any(|placed| match placed {
            Placed::Surface { root, .. } => self.drawn(root).is_some(),
            Placed::Fill { .. } | Placed::Shade { .. } | Placed::Close { .. } => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Basis, FrameTime, Handover, Judged, PASSAGE_US, Pace, Passed, REVEAL_DEADLINE_US};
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
        shown.set_frame_time(frame(10), &Pace::NONE);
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
        taken.set_frame_time(frame(1_000), &Pace::NONE);
        assert_eq!(taken.deadline(), Some(1_000 + REVEAL_DEADLINE_US));
        taken.set_frame_time(frame(2_000), &Pace::NONE);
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
        assert_eq!(taken.set_frame_time(frame(10_000), &Pace::NONE), None);
        assert!(close(taken.coverage(), 1.0));
        assert_eq!(
            taken.set_frame_time(frame(10_000 + PASSAGE_US / 2), &Pace::NONE),
            None
        );
        // Halfway in time, the fade's curve's share of the way.
        assert!(
            close(taken.coverage(), 1.0 - halfway_along()),
            "{}",
            taken.coverage()
        );
        assert!(taken.is_moving());
        assert_eq!(
            taken.set_frame_time(frame(10_000 + PASSAGE_US), &Pace::NONE),
            Some(Passed {
                revealed: true,
                frames: 3,
                over_us: PASSAGE_US,
                cut: None,
            })
        );
        assert!(close(taken.coverage(), 0.0));
        assert_eq!(
            taken.set_frame_time(frame(20_000 + PASSAGE_US), &Pace::NONE),
            None,
            "said once"
        );
        assert!(!taken.is_moving());
        assert!(!taken.is_concealed());
    }

    #[test]
    fn content_that_never_comes_is_revealed_at_the_deadline() {
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(5_000), &Pace::NONE);
        assert!(!taken.pass_deadline(5_000 + REVEAL_DEADLINE_US - 1, true, PASSAGE_US));
        assert!(taken.is_waiting());
        assert!(taken.pass_deadline(5_000 + REVEAL_DEADLINE_US, true, PASSAGE_US));
        assert!(!taken.is_waiting());
        assert_eq!(taken.deadline(), None, "past, it waits for nothing");
        assert!(
            !taken.pass_deadline(i64::MAX, true, PASSAGE_US),
            "revealed once"
        );
        taken.set_frame_time(frame(5_000 + REVEAL_DEADLINE_US + 10), &Pace::NONE);
        assert!(
            close(taken.coverage(), 1.0),
            "the passage starts at the next frame"
        );
        taken.set_frame_time(
            frame(5_000 + REVEAL_DEADLINE_US + 10 + PASSAGE_US),
            &Pace::NONE,
        );
        assert!(close(taken.coverage(), 0.0));
        // Away from the front, nobody sees the passage: revealed at once.
        let mut away = Handover::covering();
        away.set_frame_time(frame(5_000), &Pace::NONE);
        assert!(away.pass_deadline(5_000 + REVEAL_DEADLINE_US, false, PASSAGE_US));
        assert!(close(away.coverage(), 0.0));
        assert!(!away.is_moving());
        away.set_frame_time(frame(5_000 + REVEAL_DEADLINE_US + 10), &Pace::NONE);
        assert!(close(away.coverage(), 0.0), "the first frame back");
    }

    #[test]
    fn a_screen_given_up_is_concealed_from_where_it_was() {
        let mut shown = Handover::default();
        shown.set_frame_time(frame(0), &Pace::NONE);
        shown.conceal(PASSAGE_US);
        assert!(!shown.is_concealed(), "the passage has to run first");
        shown.set_frame_time(frame(100), &Pace::NONE);
        shown.set_frame_time(frame(100 + PASSAGE_US / 2), &Pace::NONE);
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
            shown.set_frame_time(frame(100 + PASSAGE_US), &Pace::NONE),
            Some(Passed {
                revealed: false,
                frames: 3,
                over_us: PASSAGE_US,
                cut: None,
            }),
            "asked again, the passage counts on"
        );
        assert!(shown.is_concealed());
        assert!(close(shown.coverage(), 1.0));
        // Revealed while it is concealed halfway: from there, back.
        let mut halfway = Handover::default();
        halfway.set_frame_time(frame(0), &Pace::NONE);
        halfway.conceal(PASSAGE_US);
        halfway.set_frame_time(frame(1), &Pace::NONE);
        halfway.set_frame_time(frame(1 + PASSAGE_US / 2), &Pace::NONE);
        halfway.reveal(PASSAGE_US);
        halfway.set_frame_time(frame(2 + PASSAGE_US / 2), &Pace::NONE);
        assert!(
            close(halfway.coverage(), halfway_along()),
            "{}",
            halfway.coverage()
        );
        halfway.set_frame_time(frame(2 + PASSAGE_US / 2 + PASSAGE_US), &Pace::NONE);
        assert!(close(halfway.coverage(), 0.0));
    }

    #[test]
    fn a_taken_screen_given_up_before_its_content_came_stays_covered() {
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(0), &Pace::NONE);
        taken.conceal(PASSAGE_US);
        assert!(!taken.is_waiting());
        assert!(taken.is_concealed(), "it was covered all along");
        taken.set_frame_time(frame(REVEAL_DEADLINE_US * 2), &Pace::NONE);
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

    /// A pace of the whole frames drawn in `whole` and the frames of a part
    /// drawn in `parts`, each in that order.
    fn paced_with(whole: &[i64], parts: &[i64]) -> Pace {
        let mut pace = Pace::default();
        for time in whole {
            pace.record(*time);
        }
        for time in parts {
            pace.record_part(*time);
        }
        pace
    }

    /// Requirement: decision 0269's one judgment of a passage by the
    /// screen's whole frames. Technique: equivalence classes and the
    /// boundary at the passage. Oracle: too few whole frames timed leave
    /// the pace not known, which fades; one slow frame among fast ones
    /// fades; a median of the passage or longer is drawn at once, one below
    /// it fades -- each by the median and the frames it is of.
    #[test]
    fn a_passage_is_drawn_at_once_where_the_whole_frames_are_known_to_be_slower_than_it() {
        let unknown = |whole| Judged::Fades(Basis::Unknown { whole, parts: 0 });
        assert_eq!(Pace::NONE.judged(PASSAGE_US, None), unknown(0));
        assert_eq!(
            paced(&[900_000, 900_000]).judged(PASSAGE_US, None),
            unknown(2)
        );
        assert_eq!(
            paced(&[16_000, 900_000, 15_000, 17_000, 16_000]).judged(PASSAGE_US, None),
            Judged::Fades(Basis::Whole {
                median_us: 16_000,
                timed: 5
            })
        );
        assert_eq!(
            paced(&[PASSAGE_US, PASSAGE_US, 1]).judged(PASSAGE_US, None),
            Judged::AtOnce(Basis::Whole {
                median_us: PASSAGE_US,
                timed: 3
            })
        );
        assert_eq!(
            paced(&[1_300_000, 16_000, 1_250_000, 1_400_000, 1_310_000]).judged(PASSAGE_US, None),
            Judged::AtOnce(Basis::Whole {
                median_us: 1_300_000,
                timed: 5
            })
        );
        assert_eq!(
            paced(&[PASSAGE_US - 1, PASSAGE_US - 1, 1]).judged(PASSAGE_US, None),
            Judged::Fades(Basis::Whole {
                median_us: PASSAGE_US - 1,
                timed: 3
            })
        );
    }

    /// Requirement: the frames that repaint a part judge a passage only
    /// where too few whole frames were timed, and only ever as too slow.
    /// Technique: equivalence classes, with the figures of the desktop
    /// image's logout on build13 on 2026-12-24 -- two whole frames timed,
    /// the shell's parts drawn in about a second each. Oracle: slow parts
    /// with two whole frames draw it at once, by the parts' median; fast
    /// parts, or too few slow ones, leave the pace not known, which fades;
    /// the whole frames once known judge alone, fast ones over slow parts.
    #[test]
    fn slow_frames_of_a_part_draw_a_passage_at_once_and_fast_ones_tell_nothing() {
        let whole = [640_000, 1_965_000];
        assert_eq!(
            paced_with(&whole, &[980_000, 1_020_000, 1_050_000, 990_000]).judged(PASSAGE_US, None),
            Judged::AtOnce(Basis::Parts {
                median_us: 1_020_000,
                timed: 4
            })
        );
        assert_eq!(
            paced_with(&whole, &[4_000, 3_000, 5_000]).judged(PASSAGE_US, None),
            Judged::Fades(Basis::Unknown { whole: 2, parts: 3 })
        );
        assert_eq!(
            paced_with(&whole, &[1_000_000, 1_000_000]).judged(PASSAGE_US, None),
            Judged::Fades(Basis::Unknown { whole: 2, parts: 2 })
        );
        assert_eq!(
            paced_with(&[16_000; 3], &[1_000_000; 3]).judged(PASSAGE_US, None),
            Judged::Fades(Basis::Whole {
                median_us: 16_000,
                timed: 3
            })
        );
    }

    /// Requirement: the same judgment at each frame of a passage. Technique:
    /// boundary at the passage. Oracle: a frame the passage or longer after
    /// the one before draws it at once on a screen judged fast before; one
    /// a microsecond less leaves the judgment to the pace.
    #[test]
    fn a_frame_the_whole_passage_after_the_one_before_draws_the_passage_at_once() {
        let fast = paced(&[16_000; 3]);
        assert_eq!(
            fast.judged(PASSAGE_US, Some(PASSAGE_US)),
            Judged::AtOnce(Basis::Gap(PASSAGE_US))
        );
        assert_eq!(
            fast.judged(PASSAGE_US, Some(PASSAGE_US - 1)),
            Judged::Fades(Basis::Whole {
                median_us: 16_000,
                timed: 3
            })
        );
    }

    /// Requirement: one line for each outcome, the same as a passage starts
    /// and at its frames, naming what it was judged by. Technique: each
    /// basis said. Oracle: the lines, word for word.
    #[test]
    fn each_judgment_says_the_frames_it_judged_by() {
        let said = |judged: Judged| judged.said(PASSAGE_US);
        assert_eq!(
            said(Judged::Fades(Basis::Unknown { whole: 2, parts: 3 })),
            "the passage fades through its 200 ms: the screen's pace is not known: 2 frame(s) \
             of the whole screen timed, 3 wanted, and 3 of a part, none of which tells it too \
             slow"
        );
        assert_eq!(
            said(Judged::Fades(Basis::Whole {
                median_us: 17_000,
                timed: 5
            })),
            "the passage fades through its 200 ms: a frame of the whole screen takes 17 ms to \
             draw, the median of the last 5"
        );
        assert_eq!(
            said(Judged::AtOnce(Basis::Whole {
                median_us: 1_300_000,
                timed: 5
            })),
            "the passage is drawn at once: a frame of the whole screen takes 1300 ms to draw, \
             the median of the last 5, the passage's 200 ms or longer"
        );
        assert_eq!(
            said(Judged::AtOnce(Basis::Parts {
                median_us: 1_020_000,
                timed: 4
            })),
            "the passage is drawn at once: a frame of a part of the screen takes 1020 ms to \
             draw, the median of the last 4, and the whole screen no less, the passage's 200 ms \
             or longer"
        );
        assert_eq!(
            said(Judged::AtOnce(Basis::Gap(1_965_000))),
            "the passage is drawn at once: a frame came 1965 ms after the one before, the \
             passage's 200 ms or longer"
        );
    }

    /// Requirement: a passage judged too slow at one of its frames ends
    /// there, at its target, by what it was judged by -- the screen's whole
    /// frames as well as the frame's lateness. Technique: state transition.
    /// Oracle: a reveal whose whole frames are known to be slow ends in its
    /// first frame, and says so by their median.
    #[test]
    fn a_passage_on_a_screen_known_slow_ends_at_its_first_frame() {
        let slow = paced(&[1_300_000; 3]);
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(1_000), &slow);
        taken.reveal(PASSAGE_US);
        assert_eq!(
            taken.set_frame_time(frame(10_000), &slow),
            Some(Passed {
                revealed: true,
                frames: 1,
                over_us: 0,
                cut: Some(Basis::Whole {
                    median_us: 1_300_000,
                    timed: 3
                }),
            })
        );
        assert!(close(taken.coverage(), 0.0));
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
            taken.set_frame_time(frame(1_000), &Pace::NONE);
            if reveal {
                taken.reveal(PASSAGE_US);
            } else {
                taken.reveal(0);
                taken.set_frame_time(frame(2_000), &Pace::NONE);
                taken.conceal(PASSAGE_US);
            }
            assert_eq!(taken.set_frame_time(frame(at_us), &Pace::NONE), None);
            assert_eq!(
                taken.set_frame_time(after(at_us + 800_000, at_us, at_us + 790_000), &Pace::NONE),
                Some(Passed {
                    revealed: reveal,
                    frames: 2,
                    over_us: 800_000,
                    cut: Some(Basis::Gap(800_000)),
                })
            );
            assert!(!taken.is_moving());
            let target = if reveal { 0.0 } else { 1.0 };
            assert!(close(taken.coverage(), target), "{}", taken.coverage());
        }
        // A frame whose passage's time is past already ends it by its time,
        // not as a cut, however long after the one before it came.
        let mut taken = Handover::covering();
        taken.set_frame_time(frame(1_000), &Pace::NONE);
        taken.reveal(PASSAGE_US);
        assert_eq!(taken.set_frame_time(frame(10_000), &Pace::NONE), None);
        assert_eq!(
            taken.set_frame_time(frame(10_000 + 800_000), &Pace::NONE),
            Some(Passed {
                revealed: true,
                frames: 2,
                over_us: 800_000,
                cut: None,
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
        taken.set_frame_time(frame(1_000), &Pace::NONE);
        taken.reveal(PASSAGE_US);
        assert_eq!(taken.set_frame_time(frame(10_000), &Pace::NONE), None);
        assert_eq!(
            taken.set_frame_time(after(160_000, 10_000, 150_000), &Pace::NONE),
            None
        );
        assert!(taken.coverage() > 0.0 && taken.coverage() < 1.0);
        assert_eq!(taken.set_frame_time(frame(250_000), &Pace::NONE), None);
        assert!(taken.is_moving());
        assert_eq!(
            taken.set_frame_time(frame(350_000), &Pace::NONE),
            Some(Passed {
                revealed: true,
                frames: 4,
                over_us: 340_000,
                cut: None,
            })
        );
    }
}
