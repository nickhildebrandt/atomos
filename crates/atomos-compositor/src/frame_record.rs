// SPDX-License-Identifier: GPL-3.0-or-later

//! The frame record of each output, as every machine that shows a desktop
//! keeps it (roadmap M7.75): how many frames each monitor showed, when its
//! rate fell, and why -- so that a machine at home that stutters says so
//! the morning after, with its cause, where the session's statistics
//! ([`crate::statistics`]) say the whole session once at its end and the
//! frame traces of the fluidity harness (decision 0225) need a test's
//! tracer.
//!
//! **What is counted, per output.** Each frame shown, and each refresh at
//! which something waited to be shown that a frame could have carried --
//! a *missed* refresh. What a frame shows waited from its first change (a
//! window's commit, an animation's step) until its presentation; the
//! first refresh it could have reached -- its *first chance* -- is the
//! first vertical blank its change came early enough for, by the frame
//! clock's own estimate of an update
//! ([`crate::frame_clock::FrameClock::max_update_time_estimate_us`]), and
//! never one before the blank after the frame shown before it: every blank
//! from its first chance to its presentation is a miss. That is the
//! content's view, which the session's late count is not: a frame is late
//! there against the blank the frame clock aimed it at, which the clock
//! chose after the change came, so a frame aimed too late from the start is
//! never late by it. A monitor whose picture stands still waits for nothing
//! and misses nothing (D-20261224-1434-11): fewer frames for a still
//! picture are no fault.
//!
//! **A drop** is a second in which the monitor showed fewer new frames
//! than half its refresh while what it shows was changing, in one of two
//! ways, which are kept apart because only one of them is the
//! compositor's:
//!
//! - *Something waited*: the refreshes at which something waited to be
//!   shown, shown or missed, were at least half its refresh and at least
//!   twice the frames shown -- what was shown was at most half of what was
//!   wanted, so that a rate falling of its own, whose faster frames are
//!   still in the second judged, is not the compositor's. Content that
//!   changes slowly of its own -- a film at 24 frames a second, a cursor
//!   that blinks -- is shown at its first chance each time and never
//!   waits at half the refreshes; content the compositor cannot keep up
//!   with does. Content of a slow rate of its own that the compositor
//!   holds back past its first chance at every frame waits at more
//!   refreshes than it is shown at, and counts: the compositor is late
//!   then at every frame, which is what the record is for, though no frame
//!   of the content is lost.
//! - *A window gave its frames slower*: nothing waited, and one window
//!   that committed at least half the refresh in the second before still
//!   committed in each of the last four quarter seconds, at a rate fallen
//!   by more than a quarter. A window still for a quarter of a second has
//!   stopped -- or hangs, which is 06-hangmeasure's to say --, and a window
//!   that never drew fast is not one whose rate fell: its commits alone
//!   tell nothing of the rate it meant to draw at -- a film's player and a
//!   slow game commit alike -- so its own rate before is what tells the
//!   fall. Its episode then lasts as long as that window keeps committing
//!   in each quarter second while the output shows fewer than half its
//!   refresh: its rate before the fall, not the second before each one
//!   judged, is what it fell from. A window's frames are the new buffers
//!   of its client's surfaces but a pointer's or a dragged icon's, counted
//!   on the outputs its window lies on, and kept no longer than the window
//!   lives ([`FrameRecord::destroyed`]).
//!
//! **The cause** is the first row of a decision table that holds
//! ([`cause_of`]): the GPU failed a frame of the second; a mode or refresh
//! was set anew in it; the frames are drawn in software; the GPU drawn on
//! or a processor was held back for heat or power -- a reason the hardware
//! holds as the drop begins, or one it counted within the few seconds
//! since it was last asked, as the last drop began or the session came
//! back to the front ([`COUNTED_WITHIN_US`]; [`Hardware`]; the files are
//! read then and as each period begins, never per frame); frames begun in
//! time took longer than their chance allowed, mostly on the GPU or mostly
//! on the processor -- a frame on its way longer than a refresh counts as
//! the GPU's --; frames were begun too late to reach their chance, the
//! compositor's loop busy elsewhere or not given the processor; frames
//! drawn in time reached the screen late (the display); or, where nothing
//! waited, the window whose rate fell.
//!
//! **What is said:** `frame-rate-fell` at notice as each episode begins
//! (once; it ends once every second judged for a whole second was no
//! drop, so that a rate at half the refresh does not begin one again and
//! again), and `frames-presented` at information for each output every ten
//! minutes, at the session's end and when the output goes, with the drops
//! counted by cause and their time -- also where nothing was shown. Both
//! are messages of atomos's catalogue ([`atomos_journal::message`]). A
//! record names an output by its connector and a window by its
//! application's id; never what a window shows, its title or what is
//! typed. While the session is away from the front or its monitors are
//! off, nothing is judged, and a frame drawn before it came back is not
//! counted.
//!
//! A `frame-rate-fell` entry names what held the hardware back in a field
//! of its own, `ATOMOS_THROTTLE_REASONS`, whatever its cause, and says the
//! parts that said nothing of it: a processor's count says only that it
//! throttled since it was last asked -- the text says how long before --,
//! while a GPU's reasons are its state as the drop began. A count compared
//! with a reading older than a few seconds is named beside the drop's
//! cause, never as it: the files are not read per second to place it
//! closer.
//!
//! **What waits for others:** direct scan-out lost, a cause once scan-out
//! exists (roadmap M22.9, M22.70); and the ring of the last frames written around
//! a drop at debug detail, once the machine's switch for detail exists
//! (M7.73; M7.78 carries it). Variable refresh is not ported to the frame
//! clock, so every output says a fixed refresh.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::panic::Location;
use std::path::PathBuf;

use atomos_hardware::throttling::{Found, Gpus, Silence, Throttling, Unsaid};
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::{FRAME_RATE_FELL, FRAMES_PRESENTED, Message};
use atomos_journal::{Journal, Priority};

use crate::desktop::WindowNumber;
use crate::frame_clock::{FALLBACK_REFRESH_MILLIHERTZ, interval_of};
use crate::session::Head;
use crate::statistics::Histogram;

/// How often each output's frames are said, in microseconds: ten minutes.
pub const PERIOD_US: i64 = 600_000_000;

/// The time a rate is judged over, in microseconds: a second.
pub const WINDOW_US: i64 = 1_000_000;

/// The span a window's commits are counted in, in microseconds: a quarter
/// of a second, the longest a window that draws may go without one, where
/// an application that does not answer begins to hang.
pub const SPAN_US: i64 = WINDOW_US / 4;

/// How often a rate that fell is judged again while nothing is shown, in
/// microseconds.
pub const RECHECK_US: i64 = WINDOW_US / 4;

/// How old the reading a processor's or a GPU's count is compared with may
/// be for a count that moved to decide a drop's cause, in microseconds:
/// five seconds -- a drop of this or another output just before, or the
/// session come back to the front. A count compared with an older reading,
/// the period's start up to ten minutes before, moved somewhen within it:
/// it is named beside the cause, never the cause; a reason held now always
/// decides (the coordinator's ruling on throttlefacts' review, 1 (d)).
/// Stage 3 measures how often the test laptop's counts move, which says
/// whether they should decide more often.
pub const COUNTED_WITHIN_US: i64 = 5 * WINDOW_US;

/// The spans of commits an output keeps: the second judged, the second
/// before, and the span under way.
const SPANS: i64 = 9;

/// What draws the frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renderer {
    /// A graphics unit.
    Gpu,
    /// The processor, for want of one: atomos's own tests alone ship it
    /// (D-20261224-1343), and a machine without a graphics unit says so.
    Software,
}

impl Renderer {
    /// The renderer of a screen whose renderer is `software` or not.
    #[must_use]
    pub const fn of(software: bool) -> Self {
        if software { Self::Software } else { Self::Gpu }
    }

    /// The word `ATOMOS_RENDERER` says.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Gpu => "gpu",
            Self::Software => "software",
        }
    }
}

/// Where the hardware a session draws on says its throttling, which the
/// record asks as a period and a drop begin ([`atomos_hardware::throttling`],
/// the one reader of it): the machine's root -- `/` on a machine, a test's
/// directory in a test -- and the card the frames are drawn on, whose GPU
/// alone is asked; the processors are asked whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hardware {
    /// The root its files are under.
    pub root: PathBuf,
    /// The card drawn on, by its name in `/sys/class/drm`: `card0`.
    pub card: String,
}

/// What the record found of the hardware as a drop began: what held it
/// back since it was last asked, `over_us` before, and the parts that said
/// nothing -- but a GPU asleep, which draws nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Throttled {
    found: Vec<Found>,
    unsaid: Vec<Unsaid>,
    over_us: i64,
}

/// When the record last asked the hardware, and what it said; and what the
/// last drop found, and when, which a drop of another output within the
/// second shares, though the hardware was asked again between.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    at_us: i64,
    reading: Throttling,
    found: Option<(i64, Throttled)>,
}

/// Why an output's rate fell: the rows of [`cause_of`]'s table, in its
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// The GPU failed a frame: its driver reset the GPU or cancelled the
    /// work.
    GpuReset,
    /// A monitor's mode or refresh was set anew.
    ModeChange,
    /// The processor draws the frames.
    SoftwareRendering,
    /// The GPU drawn on or a processor was held back for heat or power.
    ThermalOrPower,
    /// Frames begun in time took longer than their chance allowed, mostly
    /// on the GPU.
    GpuDrawing,
    /// Frames begun in time took longer than their chance allowed, mostly
    /// on the processor.
    ProcessorDrawing,
    /// Frames were begun too late for their chance: the compositor's loop
    /// was busy elsewhere or not given the processor.
    LateStart,
    /// Frames drawn in time reached the screen late.
    Display,
    /// A window gave its frames slower while the compositor kept up.
    Client,
}

impl Cause {
    /// Every cause, in the table's order.
    pub const ALL: [Self; 9] = [
        Self::GpuReset,
        Self::ModeChange,
        Self::SoftwareRendering,
        Self::ThermalOrPower,
        Self::GpuDrawing,
        Self::ProcessorDrawing,
        Self::LateStart,
        Self::Display,
        Self::Client,
    ];

    /// The word `ATOMOS_CAUSE` says.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::GpuReset => "gpu-reset",
            Self::ModeChange => "mode-change",
            Self::SoftwareRendering => "software-rendering",
            Self::ThermalOrPower => "thermal-or-power",
            Self::GpuDrawing => "gpu-drawing",
            Self::ProcessorDrawing => "processor-drawing",
            Self::LateStart => "late-start",
            Self::Display => "display",
            Self::Client => "client",
        }
    }

    /// What the cause is, for a person.
    const fn said(self) -> &'static str {
        match self {
            Self::GpuReset => {
                "the GPU failed a frame: its driver reset the GPU or cancelled the work"
            }
            Self::ModeChange => "a monitor's mode or refresh was set anew",
            Self::SoftwareRendering => {
                "the processor draws the frames, for want of a graphics unit"
            }
            Self::ThermalOrPower => {
                "the hardware held the GPU or the processors back for heat or power"
            }
            Self::GpuDrawing => {
                "the compositor's frames took longer than their chance allowed, mostly on the GPU"
            }
            Self::ProcessorDrawing => {
                "the compositor's frames took longer than their chance allowed, mostly on the \
                 processor"
            }
            Self::LateStart => {
                "the compositor began its frames too late: its loop was busy elsewhere or not \
                 given the processor"
            }
            Self::Display => "frames drawn in time reached the screen late",
            Self::Client => "a window gave its frames slower while the compositor kept up",
        }
    }

    /// Its place in [`Cause::ALL`].
    const fn index(self) -> usize {
        self as usize
    }
}

/// What a second of an output's frames showed, for [`cause_of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "five independent facts of a second, no state machine: whether something waited, \
              a frame failed, a mode was set, the processor draws and the hardware held itself \
              back -- the table's inputs, each a row of its own"
)]
pub struct Evidence {
    /// Whether something waited at half the refreshes or more: the
    /// compositor's side; otherwise a window's rate fell.
    pub content_waited: bool,
    /// Whether the GPU failed a frame shown in it.
    pub failed: bool,
    /// Whether a mode or refresh was set anew in it.
    pub mode_changed: bool,
    /// Whether the processor draws.
    pub software: bool,
    /// Whether the GPU drawn on or a processor was held back for heat or
    /// power: a reason of either held as the drop began, or counted since
    /// the hardware was last asked ([`Hardware`]).
    pub throttled: bool,
    /// Of the frames begun in time that missed their chance, the time the
    /// processor took, in microseconds.
    pub over_processor_us: i64,
    /// Of the same, the time the GPU took after their commit, and of a
    /// frame on its way longer than a refresh, all its time since its
    /// commit, in microseconds.
    pub over_gpu_us: i64,
    /// The frames begun too late for their chance, and a change that waited
    /// with no frame begun for it.
    pub late_starts: u64,
    /// The frames that finished before their chance and missed it all the
    /// same.
    pub late_screens: u64,
}

/// The cause of a drop, by the first row that holds: a window's where
/// nothing waited; else the GPU's failure, a mode set, software, the
/// hardware held back for heat or power -- a throttled machine draws
/// slowly because it is throttled, so it comes before how the frames were
/// late --, frames over their chance -- the GPU's where its share is at
/// least the processor's --, frames begun late where they are at least as
/// many as those shown late, and the display where none of them holds.
#[must_use]
pub const fn cause_of(evidence: &Evidence) -> Cause {
    if !evidence.content_waited {
        Cause::Client
    } else if evidence.failed {
        Cause::GpuReset
    } else if evidence.mode_changed {
        Cause::ModeChange
    } else if evidence.software {
        Cause::SoftwareRendering
    } else if evidence.throttled {
        Cause::ThermalOrPower
    } else if evidence.over_gpu_us > 0 && evidence.over_gpu_us >= evidence.over_processor_us {
        Cause::GpuDrawing
    } else if evidence.over_processor_us > 0 {
        Cause::ProcessorDrawing
    } else if evidence.late_starts > 0 && evidence.late_starts >= evidence.late_screens {
        Cause::LateStart
    } else {
        Cause::Display
    }
}

/// What a frame drawn carries to its presentation: when what it shows
/// first changed, and the clock's estimate of an update then
/// ([`FrameRecord::drawn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried {
    /// When what it shows first changed.
    pub changed_us: i64,
    /// How long an update was estimated to take, at most a refresh.
    pub budget_us: i64,
}

/// A frame drawn for an output, as it waits for its presentation
/// ([`FrameRecord::drawn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drawn {
    /// What it carries: what waited for it.
    pub carried: Carried,
    /// When its drawing began.
    pub started_us: i64,
    /// When the processor's part ended: its commit to the display.
    pub committed_us: i64,
    /// Whether the GPU failed to draw it, as its flip said.
    pub failed: bool,
}

/// A frame shown on an output, as the session hands it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The frame, as it was drawn.
    pub drawn: Drawn,
    /// When it turned into light.
    pub at_us: i64,
    /// When its drawing ended: the GPU's, where its buffer's fences said,
    /// its commit where they did not.
    pub finished_us: i64,
}

/// Why a frame shown missed its first chance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delay {
    /// It did not: it was shown at its first chance.
    OnTime,
    /// It was begun in time and took longer than its chance allowed: the
    /// processor's time and the GPU's after its commit.
    Drawing(i64, i64),
    /// It was begun too late for its chance.
    LateStart,
    /// It was finished before its chance, and shown later all the same.
    LateScreen,
}

/// A frame shown, as an output keeps it for two seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    at_us: i64,
    /// The first blank what it shows could have reached.
    first_chance_us: i64,
    delay: Delay,
    failed: bool,
}

/// The windows that committed in one span of [`SPAN_US`], each with its
/// count.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    /// Its place on the clock: its start divided by [`SPAN_US`].
    index: i64,
    counts: Vec<(WindowNumber, u64)>,
}

/// The counts of an output since its last `frames-presented`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Period {
    since_us: i64,
    presented: u64,
    missed: u64,
    drawing: Histogram,
    to_screen: Histogram,
    drops: [u64; Cause::ALL.len()],
    dropped_us: i64,
}

impl Period {
    fn new(since_us: i64) -> Self {
        Self {
            since_us,
            presented: 0,
            missed: 0,
            drawing: Histogram::new(),
            to_screen: Histogram::new(),
            drops: [0; Cause::ALL.len()],
            dropped_us: 0,
        }
    }
}

/// One output, as the record watches it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Output {
    name: String,
    serial: u64,
    refresh_millihertz: u32,
    /// Since when it was watched without a pause: a rate is judged only
    /// over time it was, and a frame drawn before is not counted.
    watched_us: i64,
    frames: VecDeque<Frame>,
    spans: VecDeque<Span>,
    /// What waits to be shown on it, where something does.
    waiting: Option<Carried>,
    /// The frame on its way last drawn, where one is: its commit, and what
    /// it carries.
    in_flight: Option<(i64, Carried)>,
    last_shown_us: Option<i64>,
    mode_changed_us: Option<i64>,
    /// Since when its rate is fallen, where it is.
    episode_us: Option<i64>,
    /// The window whose rate fell, and its commits in the second before,
    /// where the episode is a window's: it lasts while that window keeps
    /// giving frames and the output shows fewer than half its refresh.
    episode_window: Option<(WindowNumber, u64)>,
    /// Since when every second judged was no drop, while its rate is
    /// fallen: the episode ends once that is a second.
    recovering_us: Option<i64>,
    /// Time of the episode a period's end left out, as it was recovering
    /// then: the next period's, where the episode goes on.
    uncounted_us: i64,
    /// When its rate is next judged without a frame shown.
    check_us: Option<i64>,
    period: Period,
}

impl Output {
    fn of(head: &Head, now_us: i64) -> Self {
        Self {
            name: head.name.clone(),
            serial: head.serial,
            refresh_millihertz: head.refresh_millihertz,
            watched_us: now_us,
            frames: VecDeque::new(),
            spans: VecDeque::new(),
            waiting: None,
            in_flight: None,
            last_shown_us: None,
            mode_changed_us: None,
            episode_us: None,
            episode_window: None,
            recovering_us: None,
            uncounted_us: 0,
            check_us: None,
            period: Period::new(now_us),
        }
    }

    /// Its refresh, a monitor that says none counted at the frame clock's.
    const fn refresh(&self) -> u32 {
        if self.refresh_millihertz == 0 {
            FALLBACK_REFRESH_MILLIHERTZ
        } else {
            self.refresh_millihertz
        }
    }

    fn interval_us(&self) -> i64 {
        interval_of(self.refresh_millihertz)
    }

    /// Whether `frames` in a second are fewer than half its refresh.
    fn below_half(&self, frames: u64) -> bool {
        frames.saturating_mul(2000) < u64::from(self.refresh())
    }

    /// The first blank a change `carried` could reach: as early as its
    /// update's estimate allows, never before the blank after the frame
    /// shown last -- half a refresh on, so that a time a little off the
    /// blank counts as on it.
    fn first_chance(&self, carried: Carried) -> i64 {
        let after_last = self.last_shown_us.map_or(i64::MIN, |shown| {
            shown.saturating_add(self.interval_us() / 2)
        });
        carried
            .changed_us
            .saturating_add(carried.budget_us)
            .max(after_last)
    }

    /// The blanks missed from `first_chance_us` until `at_us`.
    fn missed(&self, first_chance_us: i64, at_us: i64) -> u64 {
        u64::try_from(at_us.saturating_sub(first_chance_us) / self.interval_us()).unwrap_or(0)
    }

    /// Why the frame `shown`, whose first chance was `first_chance_us`,
    /// missed it, where it did.
    fn delay_of(&self, shown: &Shown, first_chance_us: i64) -> Delay {
        let drawn = shown.drawn;
        if self.missed(first_chance_us, shown.at_us) == 0 {
            Delay::OnTime
        } else if drawn.started_us > first_chance_us - drawn.carried.budget_us {
            Delay::LateStart
        } else if shown.finished_us > first_chance_us {
            Delay::Drawing(
                drawn.committed_us.saturating_sub(drawn.started_us),
                shown.finished_us.saturating_sub(drawn.committed_us).max(0),
            )
        } else {
            Delay::LateScreen
        }
    }

    /// Forgets what is older than two seconds before `now_us`, and the
    /// commits' spans before the ones judged.
    fn forget(&mut self, now_us: i64) {
        let horizon = now_us.saturating_sub(2 * WINDOW_US);
        while self
            .frames
            .front()
            .is_some_and(|frame| frame.at_us <= horizon)
        {
            self.frames.pop_front();
        }
        let oldest = now_us.div_euclid(SPAN_US) - (SPANS - 1);
        while self.spans.front().is_some_and(|span| span.index < oldest) {
            self.spans.pop_front();
        }
    }

    /// Counts a commit of `window` at `at_us` in the span under way, or in
    /// a new one where its time begins one: commits come in the order they
    /// were made.
    fn count(&mut self, at_us: i64, window: WindowNumber) {
        let index = at_us.div_euclid(SPAN_US);
        match self.spans.back_mut() {
            Some(span) if span.index >= index => {
                match span.counts.iter_mut().find(|(seen, _)| *seen == window) {
                    Some((_, count)) => *count += 1,
                    None => span.counts.push((window, 1)),
                }
            }
            _ => self.spans.push_back(Span {
                index,
                counts: vec![(window, 1)],
            }),
        }
        self.forget(at_us);
    }

    /// The commits of `window` in the spans from `first` to `last`, and
    /// whether it committed in each of them.
    fn commits_of(&self, window: WindowNumber, first: i64, last: i64) -> (u64, bool) {
        let mut total = 0;
        let mut every = true;
        for index in first..=last {
            let count = self
                .spans
                .iter()
                .find(|span| span.index == index)
                .and_then(|span| span.counts.iter().find(|(seen, _)| *seen == window))
                .map_or(0, |(_, count)| *count);
            total += count;
            every &= count > 0;
        }
        (total, every)
    }

    /// The window whose rate fell by `now_us`, and its commits in the
    /// second before: of the windows that committed at least half the
    /// refresh in that second and in each of the last four spans, at a
    /// rate fallen by more than a quarter, the one that committed most
    /// before.
    fn fallen_window(&self, now_us: i64) -> Option<(WindowNumber, u64)> {
        let last = now_us.div_euclid(SPAN_US) - 1;
        let mut fallen: Option<(WindowNumber, u64)> = None;
        for window in self
            .spans
            .iter()
            .flat_map(|span| span.counts.iter().map(|(window, _)| *window))
        {
            let (before, _) = self.commits_of(window, last - 7, last - 4);
            let (now, every) = self.commits_of(window, last - 3, last);
            let better = fallen
                .is_none_or(|(chosen, most)| before > most || (before == most && window < chosen));
            if !self.below_half(before) && every && now * 4 < before * 3 && better {
                fallen = Some((window, before));
            }
        }
        fallen
    }

    /// The window of its episode by `now_us`, and its commits the second
    /// before the episode began, where the episode is a window's that
    /// still committed in each of the last four spans.
    fn still_fallen(&self, now_us: i64) -> Option<(WindowNumber, u64)> {
        let (window, before) = self.episode_window?;
        let last = now_us.div_euclid(SPAN_US) - 1;
        let (_, every) = self.commits_of(window, last - 3, last);
        every.then_some((window, before))
    }

    /// The first chance of what waits unshown -- to be drawn, or on its
    /// way in a frame --, where something does.
    fn waiting_since(&self) -> Option<i64> {
        self.waiting
            .into_iter()
            .chain(self.in_flight.map(|(_, carried)| carried))
            .map(|carried| self.first_chance(carried))
            .min()
    }

    /// Judges the second before `now_us`: a drop's evidence, and the frames
    /// shown and wanted in it, where it is one. `software` says whether the
    /// processor draws.
    fn judge(&mut self, now_us: i64, software: bool) -> Option<(Evidence, Judged)> {
        self.forget(now_us);
        if now_us.saturating_sub(self.watched_us) < WINDOW_US {
            return None;
        }
        let start = now_us - WINDOW_US;
        let interval = self.interval_us();
        let shown = || self.frames.iter().filter(|frame| frame.at_us > start);
        let presented = u64::try_from(shown().count()).unwrap_or(u64::MAX);
        if !self.below_half(presented) {
            return None;
        }
        let mut missed: u64 = shown()
            .map(|frame| self.missed(frame.first_chance_us.max(start), frame.at_us))
            .sum();
        let waiting_since = self.waiting_since();
        if let Some(since) = waiting_since {
            missed += self.missed(since.max(start), now_us);
        }
        let wanted = presented + missed;
        // At half the refresh or more, and at least twice the frames
        // shown: the second's own misses, never only the frames of a
        // faster second before it still in the window.
        let content_waited = !self.below_half(wanted) && presented * 2 <= wanted;
        let fallen = if content_waited {
            None
        } else if now_us.saturating_sub(self.watched_us) < 2 * WINDOW_US {
            return None;
        } else {
            Some(
                self.still_fallen(now_us)
                    .or_else(|| self.fallen_window(now_us))?,
            )
        };
        let mut evidence = Evidence {
            content_waited,
            failed: shown().any(|frame| frame.failed),
            mode_changed: self.mode_changed_us.is_some_and(|at| at > start),
            software,
            ..Evidence::default()
        };
        for frame in shown() {
            match frame.delay {
                Delay::OnTime => {}
                Delay::Drawing(processor, gpu) => {
                    evidence.over_processor_us += processor;
                    evidence.over_gpu_us += gpu;
                }
                Delay::LateStart => evidence.late_starts += 1,
                Delay::LateScreen => evidence.late_screens += 1,
            }
        }
        match self.in_flight {
            Some((committed, _)) if now_us - committed > interval => {
                evidence.over_gpu_us += now_us - committed;
            }
            None if self
                .waiting
                .is_some_and(|carried| self.missed(self.first_chance(carried), now_us) > 0) =>
            {
                evidence.late_starts += 1;
            }
            _ => {}
        }
        Some((
            evidence,
            Judged {
                presented,
                wanted,
                fallen,
            },
        ))
    }

    /// Ends its episode at `now_us`, where it has one: its time -- until
    /// its recovery began, where it was recovering -- counted in its
    /// period.
    fn end_episode(&mut self, now_us: i64) {
        let ended = self.recovering_us.take().unwrap_or(now_us);
        self.episode_window = None;
        if let Some(since) = self.episode_us.take() {
            self.period.dropped_us += (ended - since.max(self.period.since_us)).max(0);
        }
        self.uncounted_us = 0;
    }

    /// When it is next judged without a frame shown: soon while its rate
    /// is fallen; while something waits unshown, once that could have
    /// filled half a second; never while its picture stands still.
    fn next_check(&self, now_us: i64) -> Option<i64> {
        if self.episode_us.is_some() {
            return Some(now_us + RECHECK_US);
        }
        let since = self.waiting_since()?;
        Some((since + WINDOW_US / 2).max(now_us + RECHECK_US))
    }
}

/// What a drop's second showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Judged {
    presented: u64,
    wanted: u64,
    /// The window whose rate fell, and its commits the second before,
    /// where a window's did.
    fallen: Option<(WindowNumber, u64)>,
}

/// What the record has to say, until it is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    Fell {
        output: String,
        refresh_millihertz: u32,
        cause: Cause,
        judged: Judged,
        throttled: Throttled,
    },
    Period {
        output: String,
        length_us: i64,
        refresh_millihertz: u32,
        renderer: Renderer,
        period: Box<Period>,
    },
}

/// A record for the journal: an entry of the catalogue, its words and
/// its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// How much it matters.
    pub priority: Priority,
    /// The catalogue's message it is.
    pub message: &'static Message,
    /// What it says, for a person.
    pub text: String,
    /// Its fields, each a name and its value.
    pub fields: Vec<(FieldName, String)>,
    /// The line of the source that made it: `CODE_FILE` and `CODE_LINE`.
    pub location: &'static Location<'static>,
}

impl Record {
    /// Says it in `journal`, from the line that made it.
    pub fn say(&self, journal: &mut dyn Journal) {
        let fields: Vec<(FieldName, &str)> = self
            .fields
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str()))
            .collect();
        journal.record(&Entry {
            priority: self.priority,
            message: &self.text,
            identity: Some(self.message),
            fields: &fields,
            location: self.location,
            audit: false,
        });
    }

    /// The value of its field `name`, where it has one.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field.word() == name)
            .map(|(_, value)| value.as_str())
    }
}

const OUTPUT: FieldName = FieldName::new("ATOMOS_OUTPUT");
const CAUSE: FieldName = FieldName::new("ATOMOS_CAUSE");
const PRESENTED: FieldName = FieldName::new("ATOMOS_FRAMES_PRESENTED");
const WANTED: FieldName = FieldName::new("ATOMOS_FRAMES_WANTED");
const MISSED: FieldName = FieldName::new("ATOMOS_FRAMES_MISSED");
const REFRESH: FieldName = FieldName::new("ATOMOS_REFRESH_MILLIHERTZ");
const VARIABLE_REFRESH: FieldName = FieldName::new("ATOMOS_VARIABLE_REFRESH");
const APP_ID: FieldName = FieldName::new("ATOMOS_APP_ID");
const PERIOD: FieldName = FieldName::new("ATOMOS_PERIOD_US");
const DRAW_P50: FieldName = FieldName::new("ATOMOS_DRAW_P50_US");
const DRAW_P99: FieldName = FieldName::new("ATOMOS_DRAW_P99_US");
const PRESENT_P50: FieldName = FieldName::new("ATOMOS_PRESENT_P50_US");
const PRESENT_P99: FieldName = FieldName::new("ATOMOS_PRESENT_P99_US");
const RENDERER: FieldName = FieldName::new("ATOMOS_RENDERER");
const DROPS: FieldName = FieldName::new("ATOMOS_DROPS");
const DROPPED: FieldName = FieldName::new("ATOMOS_DROPPED_US");
const THROTTLE_REASONS: FieldName = FieldName::new("ATOMOS_THROTTLE_REASONS");

/// `millihertz` as hertz to two places.
fn hertz(millihertz: u32) -> String {
    format!("{}.{:02}", millihertz / 1000, millihertz % 1000 / 10)
}

/// `count` with its noun, `one` where it is one and `many` otherwise.
fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The frame record of a session's outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRecord {
    outputs: Vec<Output>,
    renderer: Renderer,
    /// When the period ends, and every output's frames are said.
    period_ends_us: i64,
    /// Whether the session is in front with its monitors on: only then is
    /// a rate judged.
    active: bool,
    said: Vec<Said>,
    /// Where the hardware drawn on says its throttling, where the screen
    /// has hardware.
    hardware: Option<Hardware>,
    /// What it said when it was last asked: as the period began, or a
    /// drop.
    asked: Option<Asked>,
}

impl FrameRecord {
    /// The record of `heads` from `now_us`, drawn by `renderer`, in the
    /// order of the session's heads; its throttling asked of `hardware`
    /// as each period and each drop begins, where the screen has hardware.
    #[must_use]
    pub fn new(
        heads: &[Head],
        renderer: Renderer,
        hardware: Option<Hardware>,
        now_us: i64,
    ) -> Self {
        let mut record = Self {
            outputs: heads.iter().map(|head| Output::of(head, now_us)).collect(),
            renderer,
            period_ends_us: now_us.saturating_add(PERIOD_US),
            active: true,
            said: Vec::new(),
            hardware,
            asked: None,
        };
        record.ask(now_us);
        record
    }

    /// Asks the hardware at `now_us` what holds it back, where the screen
    /// has hardware; what held it back since it was last asked.
    fn ask(&mut self, now_us: i64) -> Throttled {
        let Some(hardware) = &self.hardware else {
            return Throttled::default();
        };
        let reading = Throttling::of(&hardware.root, Gpus::Card(&hardware.card));
        let (earlier, earlier_us, kept) = self.asked.take().map_or_else(
            || (Throttling::default(), now_us, None),
            |asked| (asked.reading, asked.at_us, asked.found),
        );
        let found = Throttled {
            found: reading.since(&earlier),
            unsaid: reading
                .unsaid
                .iter()
                .filter(|unsaid| unsaid.silence != Silence::Asleep)
                .cloned()
                .collect(),
            over_us: now_us.saturating_sub(earlier_us),
        };
        self.asked = Some(Asked {
            at_us: now_us,
            reading,
            found: kept,
        });
        found
    }

    /// What held the hardware back as a drop begins at `now_us`: asked once
    /// a drop -- the hardware's files are read once per drop and once per
    /// period, never per frame --, and what a drop of another output found
    /// within the second before, which asking again would not find moved.
    fn throttled(&mut self, now_us: i64) -> Throttled {
        if let Some(Asked {
            found: Some((found_us, found)),
            ..
        }) = &self.asked
            && now_us - found_us < WINDOW_US
        {
            return found.clone();
        }
        let found = self.ask(now_us);
        if let Some(asked) = &mut self.asked {
            asked.found = Some((now_us, found.clone()));
        }
        found
    }

    /// Whether the session is in front with its monitors on, as the record
    /// was last told.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// The session's heads are `heads` now, at `now_us`: an output that
    /// keeps its connector keeps its record, and where its mode was set
    /// anew -- a new serial or refresh -- that counts as a mode change; a
    /// new one is watched from now; one gone says its frames.
    pub fn set_outputs(&mut self, heads: &[Head], now_us: i64) {
        let mut old = std::mem::take(&mut self.outputs);
        for head in heads {
            let output = match old.iter().position(|output| output.name == head.name) {
                Some(at) => {
                    let mut kept = old.swap_remove(at);
                    if kept.serial != head.serial
                        || kept.refresh_millihertz != head.refresh_millihertz
                    {
                        kept.serial = head.serial;
                        kept.refresh_millihertz = head.refresh_millihertz;
                        kept.mode_changed_us = Some(now_us);
                    }
                    kept
                }
                None => Output::of(head, now_us),
            };
            self.outputs.push(output);
        }
        for mut gone in old {
            gone.end_episode(now_us);
            self.said.push(said_period(&gone, self.renderer, now_us));
        }
    }

    /// Whether the session is in front with its monitors on, from
    /// `now_us`: while it is not, nothing it shows is judged, what was
    /// fallen ends, and a frame drawn before it came back is not counted.
    pub fn set_active(&mut self, active: bool, now_us: i64) {
        if active == self.active {
            return;
        }
        self.active = active;
        if active {
            // What the processors counted while nothing was judged is no
            // drop's: the next drop is judged against what the hardware
            // says as the session comes back.
            self.ask(now_us);
        }
        for output in &mut self.outputs {
            output.end_episode(now_us);
            output.frames.clear();
            output.spans.clear();
            output.waiting = None;
            output.in_flight = None;
            output.check_us = None;
            output.watched_us = now_us;
        }
    }

    /// Something to show changed on the output at `index` at `now_us`,
    /// where an update is estimated to take `estimate_us`: it waits from
    /// then, unless something waits already.
    pub fn changed(&mut self, index: usize, now_us: i64, estimate_us: i64) {
        let Some(output) = self.outputs.get_mut(index) else {
            return;
        };
        if output.waiting.is_none() {
            output.waiting = Some(Carried {
                changed_us: now_us,
                budget_us: estimate_us.clamp(0, output.interval_us()),
            });
            if self.active {
                output.check_us = output.next_check(now_us);
            }
        }
    }

    /// The frame of the output at `index` drew nothing: what waited was
    /// nothing it shows.
    pub fn unchanged(&mut self, index: usize) {
        if let Some(output) = self.outputs.get_mut(index) {
            output.waiting = None;
        }
    }

    /// A frame was drawn for the output at `index`, begun at `started_us`
    /// and committed at `committed_us`: it carries what waited -- or, where
    /// nothing was said to, what changed as it began -- to its
    /// presentation ([`FrameRecord::presented`]).
    pub fn drawn(&mut self, index: usize, started_us: i64, committed_us: i64) -> Drawn {
        let unwaited = Carried {
            changed_us: started_us,
            budget_us: 0,
        };
        let active = self.active;
        let carried = match self.outputs.get_mut(index) {
            Some(output) => {
                let carried = output.waiting.take().unwrap_or(unwaited);
                output.in_flight = Some((committed_us, carried));
                if active {
                    output.check_us = output.next_check(committed_us);
                }
                carried
            }
            None => unwaited,
        };
        Drawn {
            carried,
            started_us,
            committed_us,
            failed: false,
        }
    }

    /// A window, `window`, committed new pixels on the output at `index`
    /// at `at_us`.
    pub fn committed(&mut self, index: usize, at_us: i64, window: WindowNumber) {
        if self.active
            && let Some(output) = self.outputs.get_mut(index)
        {
            output.count(at_us, window);
        }
    }

    /// The window `window` was destroyed: its commits leave every output's
    /// spans, and a span that held its commits alone goes with them, so that
    /// what the record keeps of a window lives as long as the window, and of
    /// a client as long as the client (the coordinator's ruling of
    /// 2026-12-26). Without it, the spans of a window's last two and a
    /// quarter seconds stayed until a commit, a frame shown or a judgement
    /// on its output came more than that later, which after a session's
    /// last window none does. An output whose spans all went holds no room
    /// for them either. What its commits were already counted in stays: the
    /// frames shown and their misses, a drop said, an episode under way.
    pub fn destroyed(&mut self, window: WindowNumber) {
        for output in &mut self.outputs {
            output.spans.retain_mut(|span| {
                span.counts.retain(|(seen, _)| *seen != window);
                !span.counts.is_empty()
            });
            if output.spans.is_empty() {
                output.spans = VecDeque::new();
            }
        }
    }

    /// The windows whose commits the record holds, on any output, each once
    /// and in the order of their numbers: what [`FrameRecord::destroyed`]
    /// lets go of.
    #[must_use]
    pub fn windows_held(&self) -> Vec<WindowNumber> {
        let held: BTreeSet<WindowNumber> = self
            .outputs
            .iter()
            .flat_map(|output| &output.spans)
            .flat_map(|span| span.counts.iter().map(|(window, _)| *window))
            .collect();
        held.into_iter().collect()
    }

    /// A frame was shown on the output at `index`, as `shown` says, at
    /// `now_us`: counted, and its output's last second judged. A frame
    /// drawn before the output was last watched from -- before the session
    /// came back to the front -- is not counted.
    pub fn presented(&mut self, index: usize, shown: &Shown, now_us: i64) {
        let software = self.renderer == Renderer::Software;
        let Some(output) = self.outputs.get_mut(index) else {
            return;
        };
        let drawn = shown.drawn;
        if output
            .in_flight
            .is_some_and(|(committed, _)| committed == drawn.committed_us)
        {
            output.in_flight = None;
        }
        if drawn.started_us < output.watched_us {
            return;
        }
        let first_chance_us = output.first_chance(drawn.carried);
        let delay = output.delay_of(shown, first_chance_us);
        output.period.presented += 1;
        output.period.missed += output.missed(first_chance_us, shown.at_us);
        output
            .period
            .drawing
            .record(shown.finished_us.saturating_sub(drawn.started_us));
        output
            .period
            .to_screen
            .record(shown.at_us.saturating_sub(drawn.carried.changed_us));
        output.frames.push_back(Frame {
            at_us: shown.at_us,
            first_chance_us,
            delay,
            failed: drawn.failed,
        });
        output.last_shown_us = Some(shown.at_us);
        output.forget(now_us);
        if self.active {
            let judged = output.judge(now_us, software);
            self.follow(index, judged, now_us);
        }
    }

    /// When the record next has something to do: an output's rate to
    /// judge, or the period's end.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        self.outputs
            .iter()
            .filter_map(|output| output.check_us)
            .chain(Some(self.period_ends_us))
            .min()
    }

    /// Does what is due at `now_us`: judges the outputs whose time has
    /// come, and, where the period ended, says each output's frames.
    pub fn advance(&mut self, now_us: i64) {
        let software = self.renderer == Renderer::Software;
        for index in 0..self.outputs.len() {
            let output = &mut self.outputs[index];
            if self.active && output.check_us.is_some_and(|at| at <= now_us) {
                let judged = output.judge(now_us, software);
                self.follow(index, judged, now_us);
            }
        }
        if now_us >= self.period_ends_us {
            self.say_periods(now_us);
            // A loop that slept past several periods says one.
            while self.period_ends_us <= now_us {
                self.period_ends_us = self.period_ends_us.saturating_add(PERIOD_US);
            }
            // The next period's drops are judged against what the
            // hardware says as it begins.
            self.ask(now_us);
        }
    }

    /// The session ends at `now_us`: every output's frames are said.
    pub fn finish(&mut self, now_us: i64) {
        self.say_periods(now_us);
    }

    /// What the record said since the last call, as journal records; a
    /// window's application named by `app_id`, where it has one.
    pub fn take_records(&mut self, app_id: impl Fn(WindowNumber) -> Option<String>) -> Vec<Record> {
        std::mem::take(&mut self.said)
            .into_iter()
            .map(|said| match said {
                Said::Fell {
                    output,
                    refresh_millihertz,
                    cause,
                    judged,
                    throttled,
                } => fell(
                    &output,
                    refresh_millihertz,
                    cause,
                    judged,
                    &throttled,
                    &app_id,
                ),
                Said::Period {
                    output,
                    length_us,
                    refresh_millihertz,
                    renderer,
                    period,
                } => presented(&output, length_us, refresh_millihertz, renderer, &period),
            })
            .collect()
    }

    /// Follows what the output at `index` was judged at `now_us`: an
    /// episode begins, said with its cause, goes on, or ends after a
    /// second of recovery; its next check.
    fn follow(&mut self, index: usize, judged: Option<(Evidence, Judged)>, now_us: i64) {
        let begins = self.outputs[index].episode_us.is_none() && judged.is_some();
        let throttled = if begins {
            self.throttled(now_us)
        } else {
            Throttled::default()
        };
        let output = &mut self.outputs[index];
        match (output.episode_us, judged) {
            (None, Some((mut evidence, judged))) => {
                evidence.throttled = throttled.found.iter().any(|found| {
                    found.reason.limit().is_some()
                        && (found.moved.is_empty() || throttled.over_us <= COUNTED_WITHIN_US)
                });
                let cause = cause_of(&evidence);
                output.episode_us = Some(now_us - WINDOW_US);
                output.episode_window = judged.fallen;
                output.period.drops[cause.index()] += 1;
                self.said.push(Said::Fell {
                    output: output.name.clone(),
                    refresh_millihertz: output.refresh(),
                    cause,
                    judged,
                    throttled,
                });
            }
            (Some(_), None) => {
                let recovering = *output.recovering_us.get_or_insert(now_us);
                if now_us - recovering >= WINDOW_US {
                    output.end_episode(now_us);
                }
            }
            (Some(_), Some(_)) => {
                // Fallen again while it recovered: what a period's end left
                // out of the episode is the episode's still.
                if output.recovering_us.take().is_some() {
                    output.period.dropped_us += std::mem::take(&mut output.uncounted_us);
                }
            }
            (None, None) => {}
        }
        let output = &mut self.outputs[index];
        output.check_us = output.next_check(now_us);
    }

    /// Says every output's frames since its period began, until `now_us`,
    /// and begins the next; an episode that goes on is counted to now --
    /// to its recovery, where it recovers, the rest kept for the next
    /// period in case it falls again -- and goes on.
    fn say_periods(&mut self, now_us: i64) {
        for output in &mut self.outputs {
            if let Some(since) = output.episode_us {
                let until = output.recovering_us.unwrap_or(now_us);
                output.period.dropped_us += (until - since.max(output.period.since_us)).max(0);
                output.uncounted_us += (now_us - until.max(output.period.since_us)).max(0);
            }
            self.said.push(said_period(output, self.renderer, now_us));
            output.period = Period::new(now_us);
        }
    }
}

/// What `output` says of its period, which ends at `now_us`.
fn said_period(output: &Output, renderer: Renderer, now_us: i64) -> Said {
    Said::Period {
        output: output.name.clone(),
        length_us: now_us.saturating_sub(output.period.since_us),
        refresh_millihertz: output.refresh(),
        renderer,
        period: Box::new(output.period.clone()),
    }
}

/// The `frame-rate-fell` record of `output`: what held the hardware back
/// named, whatever the cause -- a GPU that failed a frame while it was hot
/// is both -- and the parts that said nothing of it.
fn fell(
    output: &str,
    refresh_millihertz: u32,
    cause: Cause,
    judged: Judged,
    throttled: &Throttled,
    app_id: &impl Fn(WindowNumber) -> Option<String>,
) -> Record {
    let application = judged.fallen.and_then(|(window, _)| app_id(window));
    let mut why = match (judged.fallen, application.as_deref()) {
        (Some((_, before)), Some(app)) => format!(
            "{}: the window of {app}, after {} the second before",
            cause.said(),
            counted(before, "frame", "frames")
        ),
        (Some((_, before)), None) => format!(
            "{}: a window without an application's id, after {} the second before",
            cause.said(),
            counted(before, "frame", "frames")
        ),
        (None, _) => cause.said().to_owned(),
    };
    let found: Vec<String> = throttled.found.iter().map(ToString::to_string).collect();
    if !found.is_empty() {
        let held = if cause == Cause::ThermalOrPower {
            ""
        } else {
            "; held back besides"
        };
        let _ = write!(why, "{held}: {}", found.join(", "));
        if throttled.found.iter().any(|found| !found.moved.is_empty()) {
            let _ = write!(
                why,
                ", counted over the {} s before",
                throttled.over_us.div_euclid(1_000_000)
            );
        }
    }
    for unsaid in &throttled.unsaid {
        let _ = write!(why, "; {unsaid}");
    }
    let mut fields = vec![
        (OUTPUT, output.to_owned()),
        (CAUSE, cause.word().to_owned()),
        (PRESENTED, judged.presented.to_string()),
        (WANTED, judged.wanted.to_string()),
        (REFRESH, refresh_millihertz.to_string()),
    ];
    if let Some(app) = application {
        fields.push((APP_ID, app));
    }
    if !throttled.found.is_empty() {
        let words: Vec<String> = throttled.found.iter().map(Found::word).collect();
        fields.push((THROTTLE_REASONS, words.join(" ")));
    }
    Record {
        priority: Priority::Notice,
        message: &FRAME_RATE_FELL,
        text: format!(
            "{output} showed {} in a second at {} Hz, where something waited at {}: {why}",
            counted(judged.presented, "new frame", "new frames"),
            hertz(refresh_millihertz),
            counted(judged.wanted, "refresh", "refreshes"),
        ),
        fields,
        location: Location::caller(),
    }
}

/// The `frames-presented` record of `output` over `length_us`.
fn presented(
    output: &str,
    length_us: i64,
    refresh_millihertz: u32,
    renderer: Renderer,
    period: &Period,
) -> Record {
    let drops: u64 = period.drops.iter().sum();
    let mut fields = vec![
        (OUTPUT, output.to_owned()),
        (PERIOD, length_us.to_string()),
        (PRESENTED, period.presented.to_string()),
        (MISSED, period.missed.to_string()),
    ];
    for (name, histogram, per_mille) in [
        (DRAW_P50, &period.drawing, 500),
        (DRAW_P99, &period.drawing, 990),
        (PRESENT_P50, &period.to_screen, 500),
        (PRESENT_P99, &period.to_screen, 990),
    ] {
        if let Some(us) = histogram.percentile_us(per_mille) {
            fields.push((name, us.to_string()));
        }
    }
    fields.extend([
        (RENDERER, renderer.word().to_owned()),
        (REFRESH, refresh_millihertz.to_string()),
        (VARIABLE_REFRESH, String::from("off")),
        (DROPS, drops.to_string()),
    ]);
    let prefix = FieldName::new("ATOMOS_DROPS_");
    let mut by_cause = Vec::new();
    for cause in Cause::ALL {
        let count = period.drops[cause.index()];
        fields.push((FieldName::derived(&prefix, cause.word()), count.to_string()));
        if count > 0 {
            by_cause.push(format!("{count} {}", cause.word()));
        }
    }
    fields.push((DROPPED, period.dropped_us.to_string()));
    let drawn_on = match renderer {
        Renderer::Gpu => "the GPU",
        Renderer::Software => "the processor",
    };
    let dropped = if by_cause.is_empty() {
        String::from("no drop")
    } else {
        format!(
            "{} ({}), {} ms in all",
            counted(drops, "drop", "drops"),
            by_cause.join(", "),
            period.dropped_us / 1000
        )
    };
    Record {
        priority: Priority::Info,
        message: &FRAMES_PRESENTED,
        text: format!(
            "{output} in {} s: {} presented, {} missed at {} Hz, fixed; drawing p50 {}, p99 {}; \
             from a change to the screen p50 {}, p99 {}; drawn on {drawn_on}; {dropped}",
            length_us / 1_000_000,
            counted(period.presented, "frame", "frames"),
            counted(period.missed, "refresh", "refreshes"),
            hertz(refresh_millihertz),
            period.drawing.said(500),
            period.drawing.said(990),
            period.to_screen.said(500),
            period.to_screen.said(990),
        ),
        fields,
        location: Location::caller(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_display_scale::Scale;
    use atomos_journal::entry::Entry;
    use atomos_journal::message::{FRAME_RATE_FELL, FRAMES_PRESENTED};
    use atomos_journal::{Journal, Priority};
    use proptest::prelude::{prop_assert, proptest};

    use super::{
        Cause, Evidence, FrameRecord, PERIOD_US, RECHECK_US, Record, Renderer, Shown, WINDOW_US,
        cause_of, counted, hertz,
    };
    use crate::desktop::WindowNumber;
    use crate::frame_clock::interval_of;
    use crate::session::Head;

    /// When every test's record begins.
    const T0: i64 = 10_000_000;

    /// A 60 Hz refresh, in microseconds.
    const I: i64 = 16_667;

    /// The clock's estimate of an update every test's change is given.
    const ESTIMATE: i64 = 3_000;

    /// A monitor `name`, numbered `serial`, refreshing at `millihertz`.
    fn head(name: &str, serial: u64, millihertz: u32) -> Head {
        Head {
            name: name.to_owned(),
            description: String::new(),
            make: String::new(),
            model: String::new(),
            size_millimetres: (0, 0),
            size: atomos_graphics::Size {
                width: 1920,
                height: 1080,
            },
            refresh_millihertz: millihertz,
            vblank_duration_us: 0,
            scale: Scale::ONE,
            serial,
        }
    }

    /// A record of one 60 Hz monitor, `eDP-1`, drawn by `renderer`.
    fn record(renderer: Renderer) -> FrameRecord {
        FrameRecord::new(&[head("eDP-1", 1, 60_000)], renderer, None, T0)
    }

    /// One frame of the first output, drawn from `started_us` -- the
    /// processor's part `processor_us`, the GPU's after it `gpu_us` -- and
    /// shown at `at_us`; `failed` where the GPU failed it.
    fn show(
        record: &mut FrameRecord,
        started_us: i64,
        processor_us: i64,
        gpu_us: i64,
        at_us: i64,
        failed: bool,
    ) {
        let mut drawn = record.drawn(0, started_us, started_us + processor_us);
        drawn.failed = failed;
        record.presented(
            0,
            &Shown {
                drawn,
                at_us,
                finished_us: started_us + processor_us + gpu_us,
            },
            at_us,
        );
    }

    /// Frames at every blank from `from_us` for `count` refreshes, each
    /// showing a change a millisecond after the blank before, committed by
    /// `window` where one gives it: a monitor that keeps up with a window
    /// drawing at its refresh. Returns the last blank.
    fn steady(
        record: &mut FrameRecord,
        from_us: i64,
        count: i64,
        window: Option<WindowNumber>,
    ) -> i64 {
        let mut at = from_us;
        for _ in 0..count {
            at += I;
            let changed = at - I + 1_000;
            if let Some(window) = window {
                record.committed(0, changed, window);
            }
            record.changed(0, changed, ESTIMATE);
            show(record, at - 5_000, 1_000, 2_000, at, false);
        }
        at
    }

    /// How the frames of [`slow`] are drawn: begun `late_us` after the frame
    /// before was shown, the processor's part `processor_us` and the GPU's
    /// `gpu_us`; the first failed where `failed`.
    #[derive(Clone, Copy)]
    struct Drawing {
        late_us: i64,
        processor_us: i64,
        gpu_us: i64,
        failed: bool,
    }

    /// Frames over a refresh on the GPU.
    const GPU_SLOW: Drawing = Drawing {
        late_us: 0,
        processor_us: 2_000,
        gpu_us: 6 * I - 3_000,
        failed: false,
    };

    /// Frames of an animation that the compositor shows every six
    /// refreshes from `from_us` for `seconds`, drawn as `drawing` says: each
    /// shown frame asks for the next as it is drawn. Returns the last blank.
    fn slow(record: &mut FrameRecord, from_us: i64, seconds: i64, drawing: Drawing) -> i64 {
        slow_on(record, 0, from_us, seconds, drawing)
    }

    /// [`slow`] on the output at `index`.
    fn slow_on(
        record: &mut FrameRecord,
        index: usize,
        from_us: i64,
        seconds: i64,
        drawing: Drawing,
    ) -> i64 {
        let Drawing {
            late_us,
            processor_us,
            gpu_us,
            failed,
        } = drawing;
        let mut at = from_us;
        for frame in 0..seconds * 10 {
            record.changed(index, at, ESTIMATE);
            let started = at + late_us;
            let mut drawn = record.drawn(index, started, started + processor_us);
            drawn.failed = failed && frame == 0;
            // The animation asks for its next frame as this one is drawn.
            record.changed(index, started, ESTIMATE);
            at += 6 * I;
            record.presented(
                index,
                &Shown {
                    drawn,
                    at_us: at,
                    finished_us: started + processor_us + gpu_us,
                },
                at,
            );
        }
        at
    }

    /// `count` frames of `window`, one every 50 ms after `from_us`, each
    /// shown at its first chance and after the frame shown before: a game
    /// at 20 frames a second. Returns the blank the last was shown at.
    fn at_twenty_hertz(
        record: &mut FrameRecord,
        from_us: i64,
        count: i64,
        window: WindowNumber,
    ) -> i64 {
        let mut commit = from_us;
        let mut last = from_us;
        for _ in 0..count {
            commit += 50_000;
            record.committed(0, commit, window);
            record.changed(0, commit, ESTIMATE);
            let shown = (commit + ESTIMATE + I - 1 - T0) / I * I + T0;
            let shown = shown.max(last + I);
            show(record, commit + 500, 1_000, 1_000, shown, false);
            last = shown;
        }
        last
    }

    /// Judges by the record's own deadlines until `until_us`, as the loop
    /// does where nothing is shown.
    fn wait_until(record: &mut FrameRecord, until_us: i64) {
        while let Some(at) = record.deadline().filter(|at| *at <= until_us) {
            record.advance(at);
        }
    }

    /// The time of drops a period said.
    fn dropped_us(period: &Record) -> i64 {
        period
            .field("ATOMOS_DROPPED_US")
            .and_then(|value| value.parse().ok())
            .unwrap_or(-1)
    }

    /// The records said, a window numbered 7 being `org.example.Game`'s.
    fn said(record: &mut FrameRecord) -> Vec<Record> {
        record.take_records(|number| {
            (number == WindowNumber(7)).then(|| String::from("org.example.Game"))
        })
    }

    /// The causes of the `frame-rate-fell` records among `records`.
    fn fell(records: &[Record]) -> Vec<String> {
        records
            .iter()
            .filter(|record| record.message == &FRAME_RATE_FELL)
            .map(|record| record.field("ATOMOS_CAUSE").unwrap_or("none").to_owned())
            .collect()
    }

    /// The `frames-presented` records among `records`.
    fn periods(records: &[Record]) -> Vec<&Record> {
        records
            .iter()
            .filter(|record| record.message == &FRAMES_PRESENTED)
            .collect()
    }

    #[test]
    fn the_cause_is_the_first_row_of_the_table_that_holds() {
        let waited = Evidence {
            content_waited: true,
            ..Evidence::default()
        };
        let rows = [
            (Evidence::default(), Cause::Client),
            (
                Evidence {
                    failed: true,
                    mode_changed: true,
                    ..Evidence::default()
                },
                Cause::Client,
            ),
            (
                Evidence {
                    failed: true,
                    mode_changed: true,
                    software: true,
                    over_gpu_us: 1,
                    ..waited
                },
                Cause::GpuReset,
            ),
            (
                Evidence {
                    mode_changed: true,
                    software: true,
                    over_gpu_us: 1,
                    ..waited
                },
                Cause::ModeChange,
            ),
            (
                Evidence {
                    software: true,
                    over_processor_us: 9,
                    ..waited
                },
                Cause::SoftwareRendering,
            ),
            (
                Evidence {
                    over_gpu_us: 5,
                    over_processor_us: 5,
                    ..waited
                },
                Cause::GpuDrawing,
            ),
            (
                Evidence {
                    over_gpu_us: 4,
                    over_processor_us: 5,
                    ..waited
                },
                Cause::ProcessorDrawing,
            ),
            (
                Evidence {
                    over_processor_us: 1,
                    ..waited
                },
                Cause::ProcessorDrawing,
            ),
            (
                Evidence {
                    late_starts: 2,
                    late_screens: 2,
                    ..waited
                },
                Cause::LateStart,
            ),
            (
                Evidence {
                    late_starts: 1,
                    late_screens: 2,
                    ..waited
                },
                Cause::Display,
            ),
            (waited, Cause::Display),
        ];
        for (evidence, cause) in rows {
            assert_eq!(cause_of(&evidence), cause, "{evidence:?}");
        }
    }

    #[test]
    fn each_cause_has_a_word_of_its_own_in_the_table_s_order() {
        let words: Vec<&str> = Cause::ALL.iter().map(|cause| cause.word()).collect();
        assert_eq!(
            words,
            [
                "gpu-reset",
                "mode-change",
                "software-rendering",
                "thermal-or-power",
                "gpu-drawing",
                "processor-drawing",
                "late-start",
                "display",
                "client"
            ]
        );
        for (at, cause) in Cause::ALL.iter().enumerate() {
            assert_eq!(cause.index(), at);
        }
    }

    #[test]
    fn a_monitor_that_keeps_up_misses_nothing_and_says_its_frames_every_ten_minutes() {
        let mut record = record(Renderer::Gpu);
        assert_eq!(record.deadline(), Some(T0 + PERIOD_US));
        steady(&mut record, T0, 180, None);
        assert_eq!(said(&mut record), [], "no drop");
        record.advance(T0 + PERIOD_US - 1);
        assert_eq!(said(&mut record), [], "the period has not ended");
        record.advance(T0 + PERIOD_US);
        let records = said(&mut record);
        assert_eq!(records.len(), 1);
        let period = &records[0];
        assert_eq!(period.priority, Priority::Info);
        assert_eq!(period.message, &FRAMES_PRESENTED);
        let fields: Vec<(&str, &str)> = period
            .fields
            .iter()
            .map(|(name, value)| (name.word(), value.as_str()))
            .collect();
        // Drawn in 3 ms, in the bucket whose edge is 3,008 us; shown 15,667
        // us after the change, in the one whose edge is 15,872 us.
        assert_eq!(
            fields,
            [
                ("ATOMOS_OUTPUT", "eDP-1"),
                ("ATOMOS_PERIOD_US", "600000000"),
                ("ATOMOS_FRAMES_PRESENTED", "180"),
                ("ATOMOS_FRAMES_MISSED", "0"),
                ("ATOMOS_DRAW_P50_US", "3008"),
                ("ATOMOS_DRAW_P99_US", "3008"),
                ("ATOMOS_PRESENT_P50_US", "15872"),
                ("ATOMOS_PRESENT_P99_US", "15872"),
                ("ATOMOS_RENDERER", "gpu"),
                ("ATOMOS_REFRESH_MILLIHERTZ", "60000"),
                ("ATOMOS_VARIABLE_REFRESH", "off"),
                ("ATOMOS_DROPS", "0"),
                ("ATOMOS_DROPS_GPU_RESET", "0"),
                ("ATOMOS_DROPS_MODE_CHANGE", "0"),
                ("ATOMOS_DROPS_SOFTWARE_RENDERING", "0"),
                ("ATOMOS_DROPS_THERMAL_OR_POWER", "0"),
                ("ATOMOS_DROPS_GPU_DRAWING", "0"),
                ("ATOMOS_DROPS_PROCESSOR_DRAWING", "0"),
                ("ATOMOS_DROPS_LATE_START", "0"),
                ("ATOMOS_DROPS_DISPLAY", "0"),
                ("ATOMOS_DROPS_CLIENT", "0"),
                ("ATOMOS_DROPPED_US", "0"),
            ]
        );
        assert_eq!(
            period.text,
            "eDP-1 in 600 s: 180 frames presented, 0 refreshes missed at 60.00 Hz, fixed; \
             drawing p50 3.01 ms, p99 3.01 ms; from a change to the screen p50 15.88 ms, \
             p99 15.88 ms; drawn on the GPU; no drop"
        );
        // The next period counts from its own start.
        assert_eq!(record.deadline(), Some(T0 + 2 * PERIOD_US));
    }

    #[test]
    fn a_still_monitor_says_its_period_with_no_frame() {
        let mut record = record(Renderer::Software);
        // A loop that slept past two periods says one, and the next ends
        // after now.
        record.advance(T0 + 2 * PERIOD_US + 5);
        let records = said(&mut record);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("0"));
        assert_eq!(records[0].field("ATOMOS_DRAW_P50_US"), None);
        assert_eq!(records[0].field("ATOMOS_RENDERER"), Some("software"));
        assert!(
            records[0].text.contains(
                "0 frames presented, 0 refreshes missed at 60.00 Hz, fixed; drawing p50 none, \
                 p99 none; from a change to the screen p50 none, p99 none; drawn on the \
                 processor; no drop"
            ),
            "{}",
            records[0].text
        );
        assert_eq!(record.deadline(), Some(T0 + 3 * PERIOD_US));
    }

    #[test]
    fn what_waits_for_a_slow_gpu_is_a_drop_said_once_with_its_cause_until_the_rate_is_back() {
        let mut record = record(Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        let at = slow(&mut record, at, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["gpu-drawing"]);
        let drop = &records[0];
        assert_eq!(drop.priority, Priority::Notice);
        let presented: u64 = drop
            .field("ATOMOS_FRAMES_PRESENTED")
            .and_then(|value| value.parse().ok())
            .unwrap_or(u64::MAX);
        let wanted: u64 = drop
            .field("ATOMOS_FRAMES_WANTED")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        assert!(presented < 30 && wanted >= 30, "{presented} of {wanted}");
        assert_eq!(drop.field("ATOMOS_APP_ID"), None);
        assert!(
            drop.text.starts_with(&format!(
                "eDP-1 showed {presented} new frames in a second at 60.00 Hz, where something \
                 waited at {wanted} refreshes: the compositor's frames took longer than their \
                 chance allowed, mostly on the GPU"
            )),
            "{}",
            drop.text
        );
        // Back at the refresh, the episode ends within a second, and the
        // period counts it and its time.
        steady(&mut record, at, 120, None);
        assert_eq!(said(&mut record), [], "said once");
        record.finish(at + 2 * WINDOW_US);
        let records = said(&mut record);
        let period = periods(&records);
        assert_eq!(period.len(), 1);
        assert_eq!(period[0].field("ATOMOS_DROPS"), Some("1"));
        assert_eq!(period[0].field("ATOMOS_DROPS_GPU_DRAWING"), Some("1"));
        let dropped: i64 = period[0]
            .field("ATOMOS_DROPPED_US")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        assert!(
            (2 * WINDOW_US..=4 * WINDOW_US).contains(&dropped),
            "{dropped} us"
        );
        let missed: u64 = period[0]
            .field("ATOMOS_FRAMES_MISSED")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        // Each of the thirty slow frames missed five blanks.
        assert_eq!(missed, 150);
        assert!(period[0].text.ends_with(&format!(
            "1 drop (1 gpu-drawing), {} ms in all",
            dropped / 1000
        )));
    }

    #[test]
    fn each_cause_is_found_by_what_the_slow_second_held() {
        let drawing = |late_us, processor_us, gpu_us, failed| Drawing {
            late_us,
            processor_us,
            gpu_us,
            failed,
        };
        // The processor's drawing; the same in software; the GPU's failure,
        // which its driver's reset or cancelled work both are; frames begun
        // five refreshes late, drawn in time; frames drawn in time and
        // shown late. Each said as a person reads it.
        for (renderer, drawn, cause, why) in [
            (
                Renderer::Gpu,
                drawing(0, 6 * I - 3_000, 0, false),
                "processor-drawing",
                "the compositor's frames took longer than their chance allowed, mostly on the \
                 processor",
            ),
            (
                Renderer::Software,
                drawing(0, 6 * I - 3_000, 0, false),
                "software-rendering",
                "the processor draws the frames, for want of a graphics unit",
            ),
            (
                Renderer::Gpu,
                drawing(0, 2_000, 6 * I - 3_000, true),
                "gpu-reset",
                "the GPU failed a frame: its driver reset the GPU or cancelled the work",
            ),
            (
                Renderer::Gpu,
                drawing(5 * I, 1_000, 1_000, false),
                "late-start",
                "the compositor began its frames too late: its loop was busy elsewhere or not \
                 given the processor",
            ),
            (
                Renderer::Gpu,
                drawing(0, 1_000, 1_000, false),
                "display",
                "frames drawn in time reached the screen late",
            ),
        ] {
            let mut record = record(renderer);
            let at = steady(&mut record, T0, 120, None);
            slow(&mut record, at, 3, drawn);
            let records = said(&mut record);
            assert_eq!(fell(&records), [cause]);
            assert!(
                records[0].text.ends_with(&format!("refreshes: {why}")),
                "{}",
                records[0].text
            );
        }
    }

    #[test]
    fn a_mode_set_anew_is_the_cause_of_the_second_it_fell_in() {
        let mut record = record(Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        // The same connector, set anew.
        record.set_outputs(&[head("eDP-1", 2, 60_000)], at);
        slow(&mut record, at, 3, GPU_SLOW);
        assert_eq!(fell(&said(&mut record)), ["mode-change"]);
        // A refresh changed is a mode set anew too.
        let mut record = self::record(Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        record.set_outputs(&[head("eDP-1", 1, 59_940)], at);
        slow(&mut record, at, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["mode-change"]);
        assert_eq!(records[0].field("ATOMOS_REFRESH_MILLIHERTZ"), Some("59940"));
    }

    #[test]
    fn a_frame_that_never_reaches_the_screen_is_found_by_the_record_s_own_deadline() {
        let mut record = record(Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        // Two frames drawn, the first shown, the second never: the GPU
        // hangs on it.
        record.changed(0, at + 1_000, ESTIMATE);
        let first = record.drawn(0, at + 2_000, at + 3_000);
        let _second = record.drawn(0, at + 3_000, at + 4_000);
        record.presented(
            0,
            &Shown {
                drawn: first,
                at_us: at + I,
                finished_us: at + 3_000,
            },
            at + I,
        );
        let mut found = Vec::new();
        let mut checks = 0;
        while found.is_empty() {
            let due = record.deadline().unwrap_or(i64::MAX);
            assert!(due < T0 + PERIOD_US, "a check is due");
            record.advance(due);
            found = fell(&said(&mut record));
            checks += 1;
        }
        assert_eq!(found, ["gpu-drawing"]);
        // Found within a second and a half of the hang, by a few checks.
        assert!(checks <= 4, "{checks} checks");
        // While it lasts, it is judged every quarter second.
        let due = record.deadline().unwrap_or(0);
        record.advance(due);
        assert_eq!(record.deadline(), Some(due + RECHECK_US));
        assert_eq!(said(&mut record), [], "said once");
    }

    #[test]
    fn a_window_whose_rate_fell_is_named_by_its_application() {
        let mut record = record(Renderer::Gpu);
        let window = WindowNumber(7);
        let at = steady(&mut record, T0, 120, Some(window));
        // The game gives a frame every 50 ms now, each shown at its first
        // chance.
        at_twenty_hertz(&mut record, at, 40, window);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["client"]);
        assert_eq!(records[0].field("ATOMOS_APP_ID"), Some("org.example.Game"));
        assert!(
            records[0].text.contains(
                "a window gave its frames slower while the compositor kept up: the window of \
                 org.example.Game, after "
            ) && records[0].text.ends_with(" frames the second before"),
            "{}",
            records[0].text
        );
        // A window gone, or without an id, is said as such.
        let mut record = self::record(Renderer::Gpu);
        let other = WindowNumber(8);
        let at = steady(&mut record, T0, 120, Some(other));
        at_twenty_hertz(&mut record, at, 40, other);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["client"]);
        assert_eq!(records[0].field("ATOMOS_APP_ID"), None);
        assert!(
            records[0]
                .text
                .contains("a window without an application's id")
        );
    }

    #[test]
    fn a_window_whose_rate_stays_fallen_is_one_drop_for_as_long_as_it_lasts() {
        // The game falls from the refresh to 20 frames a second for twenty
        // seconds and comes back: one drop, its time the twenty seconds.
        let mut record = record(Renderer::Gpu);
        let window = WindowNumber(7);
        let at = steady(&mut record, T0, 120, Some(window));
        let fallen = at_twenty_hertz(&mut record, at, 400, window);
        steady(&mut record, fallen, 180, Some(window));
        record.advance(T0 + PERIOD_US);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["client"]);
        let period = periods(&records);
        assert_eq!(period.len(), 1);
        assert_eq!(period[0].field("ATOMOS_DROPS_CLIENT"), Some("1"));
        let dropped = dropped_us(period[0]);
        assert!(
            (fallen - at - WINDOW_US..=fallen - at + WINDOW_US).contains(&dropped),
            "{dropped} us of {} us fallen",
            fallen - at
        );
        // One that stops while its rate is fallen leaves a still picture:
        // the drop ends a second after it stopped.
        let mut record = self::record(Renderer::Gpu);
        let at = steady(&mut record, T0, 120, Some(window));
        let stopped = at_twenty_hertz(&mut record, at, 200, window);
        wait_until(&mut record, stopped + 5 * WINDOW_US);
        assert_eq!(record.deadline(), Some(T0 + PERIOD_US), "the drop ended");
        record.advance(T0 + PERIOD_US);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["client"]);
        let dropped = dropped_us(periods(&records)[0]);
        assert!(
            (stopped - at - WINDOW_US..=stopped - at + 2 * WINDOW_US).contains(&dropped),
            "{dropped} us of {} us fallen",
            stopped - at
        );
    }

    #[test]
    fn content_of_a_slow_rate_of_its_own_and_a_window_that_stops_are_no_drop() {
        // A film at 24 frames a second from its start, shown at each frame's
        // first chance; a cursor blinking twice a second; a window that
        // drew at the refresh and stopped.
        let film = WindowNumber(3);
        let mut record = record(Renderer::Gpu);
        let mut commit = T0;
        for _ in 0..24 * 4 {
            commit += 41_667;
            record.committed(0, commit, film);
            record.changed(0, commit, ESTIMATE);
            let shown = (commit + ESTIMATE + I - 1 - T0) / I * I + T0;
            show(&mut record, commit + 500, 1_000, 1_000, shown, false);
        }
        for blink in 1..=8 {
            let at = commit + blink * 500_000;
            record.committed(0, at, film);
            record.changed(0, at, ESTIMATE);
            let shown = (at + ESTIMATE + I - 1 - T0) / I * I + T0;
            show(&mut record, at + 500, 1_000, 1_000, shown, false);
        }
        let at = steady(&mut record, commit + 5 * WINDOW_US, 120, Some(film));
        record.advance(at + 3 * WINDOW_US);
        assert_eq!(fell(&said(&mut record)), Vec::<String>::new());
        assert_eq!(record.deadline(), Some(T0 + PERIOD_US), "nothing waits");
    }

    #[test]
    fn nothing_is_judged_while_the_session_is_away_or_its_monitors_off() {
        let mut record = record(Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        record.set_active(false, at);
        record.set_active(false, at);
        slow(&mut record, at, 3, GPU_SLOW);
        record.changed(0, at, ESTIMATE);
        assert_eq!(record.deadline(), Some(T0 + PERIOD_US));
        assert_eq!(said(&mut record), []);
        // In front again, it is judged after a second watched; a drop that
        // goes on as the session leaves ends with its time counted.
        let at = at + 4 * WINDOW_US;
        record.set_active(true, at);
        let after = slow(&mut record, at, 2, GPU_SLOW);
        assert_eq!(fell(&said(&mut record)), ["gpu-drawing"]);
        record.set_active(false, after);
        record.finish(after);
        let records = said(&mut record);
        let dropped: i64 = records[0]
            .field("ATOMOS_DROPPED_US")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        // From a second before the drop was found, at a frame's blank.
        assert!(
            (2 * WINDOW_US..=2 * WINDOW_US + 6 * I).contains(&dropped),
            "{dropped} us"
        );
    }

    #[test]
    fn a_monitor_gone_says_its_frames_and_one_plugged_is_watched_from_then() {
        let mut record = FrameRecord::new(
            &[head("eDP-1", 1, 60_000), head("DP-1", 2, 144_000)],
            Renderer::Gpu,
            None,
            T0,
        );
        steady(&mut record, T0, 30, None);
        let at = T0 + WINDOW_US;
        record.set_outputs(&[head("HDMI-A-1", 3, 0), head("eDP-1", 1, 60_000)], at);
        let records = said(&mut record);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].field("ATOMOS_OUTPUT"), Some("DP-1"));
        assert_eq!(
            records[0].field("ATOMOS_REFRESH_MILLIHERTZ"),
            Some("144000")
        );
        assert_eq!(records[0].field("ATOMOS_PERIOD_US"), Some("1000000"));
        // eDP-1 kept its frames, now second; HDMI-A-1 says no refresh and
        // counts at the frame clock's 60 Hz.
        record.finish(at);
        let records = said(&mut record);
        let outputs: Vec<(Option<&str>, Option<&str>, Option<&str>)> = records
            .iter()
            .map(|record| {
                (
                    record.field("ATOMOS_OUTPUT"),
                    record.field("ATOMOS_FRAMES_PRESENTED"),
                    record.field("ATOMOS_REFRESH_MILLIHERTZ"),
                )
            })
            .collect();
        assert_eq!(
            outputs,
            [
                (Some("HDMI-A-1"), Some("0"), Some("60000")),
                (Some("eDP-1"), Some("30"), Some("60000")),
            ]
        );
        // An output the record does not have is no output of its.
        record.changed(5, at, ESTIMATE);
        record.unchanged(5);
        record.committed(5, at, WindowNumber(1));
        let drawn = record.drawn(5, at, at + 1);
        assert_eq!(drawn.carried.changed_us, at);
        record.presented(
            5,
            &Shown {
                drawn,
                at_us: at + I,
                finished_us: at + 1,
            },
            at + I,
        );
        assert_eq!(said(&mut record), []);
    }

    #[test]
    fn a_window_destroyed_leaves_every_span_at_once_and_what_it_was_counted_in_stays() {
        // Partition: the record's commits by output and by window -- a game
        // and a film drawing on eDP-1, the game on DP-1 too --, let go of as
        // an output goes and as each window is destroyed. Oracle: the
        // coordinator's ruling of 2026-12-26 -- what is kept of a window
        // lives as long as the window, with no later commit to help it; a
        // frame shown and a drop said stay counted.
        let mut record = FrameRecord::new(
            &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
            Renderer::Gpu,
            None,
            T0,
        );
        let (film, game) = (WindowNumber(3), WindowNumber(7));
        let at = steady(&mut record, T0, 120, Some(game));
        let fallen = at_twenty_hertz(&mut record, at, 40, game);
        record.committed(0, fallen, film);
        record.committed(1, fallen, game);
        assert_eq!(record.windows_held(), [film, game]);
        assert_eq!(fell(&said(&mut record)), ["client"]);
        let frames = record.outputs[0].frames.clone();
        assert!(!frames.is_empty());
        // DP-1 goes, and what it held of the game with it: eDP-1 alone holds
        // the game's commits now.
        record.set_outputs(&[head("eDP-1", 1, 60_000)], fallen);
        assert_eq!(said(&mut record).len(), 1, "DP-1's period");
        assert_eq!(record.outputs.len(), 1);
        assert_eq!(record.windows_held(), [film, game]);
        record.destroyed(game);
        assert_eq!(record.windows_held(), [film]);
        // The last window destroyed, at the same instant: nothing is held,
        // though no commit came after it and no deadline passed.
        record.destroyed(film);
        assert_eq!(record.windows_held(), []);
        assert_eq!(record.outputs[0].spans.capacity(), 0, "no room held");
        // A window the record never held is destroyed: nothing changes.
        record.destroyed(WindowNumber(9));
        assert_eq!(record.windows_held(), []);
        // What their commits were counted in stays: the frames shown, the
        // drop and its episode, the period's frames.
        assert_eq!(record.outputs[0].frames, frames);
        assert!(record.outputs[0].episode_us.is_some());
        record.finish(fallen);
        let records = said(&mut record);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("160"));
        assert_eq!(records[0].field("ATOMOS_DROPS_CLIENT"), Some("1"));
    }

    #[test]
    fn what_an_unchanged_frame_found_waits_no_more() {
        let mut record = record(Renderer::Gpu);
        record.changed(0, T0 + 1, ESTIMATE);
        assert!(record.deadline() < Some(T0 + PERIOD_US));
        record.unchanged(0);
        let drawn = record.drawn(0, T0 + 50, T0 + 60);
        assert_eq!(drawn.carried.changed_us, T0 + 50, "nothing waited");
        assert_eq!(drawn.carried.budget_us, 0);
    }

    #[test]
    fn a_record_is_said_as_its_catalogue_s_entry_with_its_fields() {
        /// A journal that keeps each entry as journald's protocol takes it.
        #[derive(Default)]
        struct Kept(Vec<String>);
        impl Journal for Kept {
            fn record(&mut self, entry: &Entry<'_>) {
                self.0
                    .push(String::from_utf8_lossy(&entry.native("atomos-compositor")).into_owned());
            }
        }
        let mut record = record(Renderer::Gpu);
        record.finish(T0 + 1_000_000);
        let mut kept = Kept::default();
        for said in said(&mut record) {
            said.say(&mut kept);
        }
        assert_eq!(kept.0.len(), 1);
        let entry = &kept.0[0];
        assert!(entry.starts_with("PRIORITY=6\nSYSLOG_IDENTIFIER=atomos-compositor\n"));
        assert!(entry.contains(&format!("MESSAGE_ID={}\n", FRAMES_PRESENTED.id())));
        assert!(entry.contains("\nATOMOS_OUTPUT=eDP-1\nATOMOS_PERIOD_US=1000000\n"));
        assert!(entry.ends_with("no drop\n"), "{entry}");
    }

    #[test]
    fn a_refresh_is_said_in_hertz_to_two_places() {
        assert_eq!(hertz(60_000), "60.00");
        assert_eq!(hertz(59_940), "59.94");
        assert_eq!(hertz(143_998), "143.99");
        assert_eq!(interval_of(60_000), I);
    }

    #[test]
    fn a_count_of_one_is_said_with_its_noun_in_the_singular() {
        // QEMU's software drawing shows one new frame in a second.
        assert_eq!(counted(1, "new frame", "new frames"), "1 new frame");
        assert_eq!(counted(0, "frame", "frames"), "0 frames");
        assert_eq!(counted(75, "refresh", "refreshes"), "75 refreshes");
    }

    #[test]
    fn a_window_stopping_beside_another_whose_rate_never_was_high_is_no_drop() {
        // A game at the refresh pauses while a progress bar beside it goes
        // on at ten frames a second: the game stopped, and the bar never
        // drew at half the refresh.
        let (game, bar) = (WindowNumber(7), WindowNumber(8));
        let mut record = record(Renderer::Gpu);
        let mut at = T0;
        for frame in 0..120 {
            at = steady(&mut record, at, 1, Some(game));
            if frame % 6 == 0 {
                record.committed(0, at - 2_000, bar);
            }
        }
        for _ in 0..20 {
            let commit = at + 100_000 - 2 * I;
            record.committed(0, commit, bar);
            record.changed(0, commit, ESTIMATE);
            at += 6 * I;
            show(&mut record, commit + 500, 1_000, 1_000, at, false);
        }
        assert_eq!(fell(&said(&mut record)), Vec::<String>::new());
        // Two windows at 20 frames a second each, one stopping: neither
        // drew at half the refresh by itself.
        let (one, other) = (WindowNumber(1), WindowNumber(2));
        let mut record = self::record(Renderer::Gpu);
        let mut at = T0;
        for step in 0..80 {
            let window = if step % 2 == 0 { one } else { other };
            let commit = at + I + 1_000;
            record.committed(0, commit, window);
            record.changed(0, commit, ESTIMATE);
            // 40 commits a second, each shown two blanks on.
            at += 2 * I;
            show(&mut record, commit + 500, 1_000, 1_000, at, false);
        }
        for _ in 0..40 {
            // 20 a second, each shown at its first chance.
            let commit = at + 2 * I + 1_000;
            record.committed(0, commit, one);
            record.changed(0, commit, ESTIMATE);
            at += 3 * I;
            show(&mut record, commit + 500, 1_000, 1_000, at, false);
        }
        assert_eq!(fell(&said(&mut record)), Vec::<String>::new());
    }

    #[test]
    fn a_frame_drawn_before_the_session_left_the_front_is_not_counted_as_it_comes_back() {
        let mut record = record(Renderer::Gpu);
        let at = steady(&mut record, T0, 60, None);
        // A frame on its way as the session leaves, shown -- answered --
        // ten minutes later, as it comes back.
        record.changed(0, at + 1_000, ESTIMATE);
        let drawn = record.drawn(0, at + 2_000, at + 3_000);
        record.set_active(false, at + 4_000);
        let back = at + PERIOD_US / 2;
        record.set_active(true, back);
        record.presented(
            0,
            &Shown {
                drawn,
                at_us: back,
                finished_us: at + 3_000,
            },
            back,
        );
        assert_eq!(record.deadline(), Some(T0 + PERIOD_US), "nothing waits");
        record.finish(back + 1);
        let records = said(&mut record);
        assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("60"));
        assert_eq!(records[0].field("ATOMOS_FRAMES_MISSED"), Some("0"));
        assert_eq!(records[0].field("ATOMOS_PRESENT_P99_US"), Some("15872"));
    }

    #[test]
    fn a_period_s_end_while_a_drop_recovers_moves_none_of_its_time() {
        // The same frames twice: once with a period ending while the rate,
        // fallen, recovers -- and falls again before a second of recovery
        // --, once with none ending. The time in drops is the same.
        let run = |record: &mut FrameRecord| {
            let at = steady(record, T0, 120, None);
            let at = slow(record, at, 3, GPU_SLOW);
            let at = steady(record, at, 36, None);
            assert!(record.outputs[0].recovering_us.is_some(), "recovering");
            record.advance(at);
            let at = slow(record, at, 1, GPU_SLOW);
            assert!(record.outputs[0].recovering_us.is_none(), "fallen again");
            let at = steady(record, at, 180, None);
            record.finish(at);
            said(record)
        };
        let dropped = |records: &[Record]| -> i64 {
            periods(records)
                .iter()
                .filter_map(|record| record.field("ATOMOS_DROPPED_US")?.parse::<i64>().ok())
                .sum()
        };
        let mut unbroken = record(Renderer::Gpu);
        let whole = run(&mut unbroken);
        assert_eq!(periods(&whole).len(), 1);
        let boundary = T0 + (120 + 30 * 6 + 36) * I;
        let mut broken = FrameRecord::new(
            &[head("eDP-1", 1, 60_000)],
            Renderer::Gpu,
            None,
            boundary - PERIOD_US,
        );
        let split = run(&mut broken);
        assert_eq!(periods(&split).len(), 2);
        assert!(dropped(&whole) > 3 * WINDOW_US, "{}", dropped(&whole));
        assert_eq!(dropped(&split), dropped(&whole));
        assert_eq!(fell(&split), ["gpu-drawing"], "one episode");
    }

    #[test]
    fn the_renderer_is_the_gpu_unless_the_processor_draws() {
        assert_eq!(Renderer::of(false), Renderer::Gpu);
        assert_eq!(Renderer::of(true), Renderer::Software);
        assert_eq!(Renderer::Gpu.word(), "gpu");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn content_shown_at_its_first_chance_is_no_drop_whatever_its_rate(
            rate in 1_i64..=60,
            phase in 0_i64..I,
        ) {
            let window = WindowNumber(2);
            let mut record = record(Renderer::Gpu);
            let mut commit = T0 + phase;
            let mut last = T0;
            while commit < T0 + 4 * WINDOW_US {
                record.committed(0, commit, window);
                record.changed(0, commit, ESTIMATE);
                let shown = ((commit + ESTIMATE + I - 1 - T0) / I * I + T0).max(last + I);
                show(&mut record, commit + 500, 1_000, 1_000, shown, false);
                last = shown;
                commit += 1_000_000 / rate;
            }
            record.advance(last + 3 * WINDOW_US);
            let records = said(&mut record);
            prop_assert!(fell(&records).is_empty(), "{:?}", records);
        }
    }

    /// The hardware asked as a drop begins (roadmap M7.83), its files laid
    /// out under a test's root as i915 and `therm_throt.c` write them.
    mod throttling {
        use std::path::Path;

        use super::{
            Cause, Evidence, FrameRecord, GPU_SLOW, I, PERIOD_US, Renderer, T0, WINDOW_US,
            cause_of, fell, head, periods, said, slow, slow_on, steady,
        };
        use crate::frame_record::Hardware;

        /// Requirement: M7.83 -- the hardware held back is the cause after
        /// software drawing and before how the frames were late. Technique:
        /// decision table, its row and the rows beside it. Oracle: the
        /// brief's order: a throttled machine draws slowly because it is
        /// throttled.
        #[test]
        fn thermal_or_power_comes_after_software_and_before_how_frames_were_late() {
            let waited = Evidence {
                content_waited: true,
                ..Evidence::default()
            };
            for (evidence, cause) in [
                (
                    Evidence {
                        software: true,
                        throttled: true,
                        ..waited
                    },
                    Cause::SoftwareRendering,
                ),
                (
                    Evidence {
                        throttled: true,
                        over_gpu_us: 5,
                        over_processor_us: 5,
                        late_starts: 3,
                        ..waited
                    },
                    Cause::ThermalOrPower,
                ),
                // Breaker: throttled where nothing waited is a window's.
                (
                    Evidence {
                        throttled: true,
                        ..Evidence::default()
                    },
                    Cause::Client,
                ),
            ] {
                assert_eq!(cause_of(&evidence), cause, "{evidence:?}");
            }
        }

        /// Writes `contents` at `path` under `root`, its directories made.
        fn put(root: &Path, path: &str, contents: &str) {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
            std::fs::write(at, contents).expect("written");
        }

        /// A laptop whose i915 GPU, `card0`, is held back by its PL1
        /// where `pl1`, and whose one core of two threads counted
        /// `events` throttles for heat over `ms` milliseconds; another
        /// GPU, `card1`, always held back by heat, which the record of
        /// `card0` never asks.
        fn laptop(root: &Path, pl1: bool, (events, ms): (u64, u64)) {
            for (card, held) in [("card0", pl1), ("card1", true)] {
                let gt = format!("sys/class/drm/{card}/gt/gt0");
                let reason = if card == "card0" { "pl1" } else { "thermal" };
                put(
                    root,
                    &format!("{gt}/throttle_reason_status"),
                    &format!("{}\n", u8::from(held)),
                );
                put(
                    root,
                    &format!("{gt}/throttle_reason_{reason}"),
                    &format!("{}\n", u8::from(held)),
                );
            }
            for cpu in ["cpu0", "cpu1"] {
                let at = format!("sys/devices/system/cpu/{cpu}");
                put(root, &format!("{at}/topology/core_cpus_list"), "0-1\n");
                put(root, &format!("{at}/topology/package_cpus_list"), "0-1\n");
                put(
                    root,
                    &format!("{at}/thermal_throttle/core_throttle_count"),
                    &format!("{events}\n"),
                );
                put(
                    root,
                    &format!("{at}/thermal_throttle/core_throttle_total_time_ms"),
                    &format!("{ms}\n"),
                );
            }
        }

        /// A record of one 60 Hz monitor drawn on the GPU of `card0` under
        /// `root`, by `renderer`.
        fn on(root: &Path, renderer: Renderer) -> FrameRecord {
            FrameRecord::new(
                &[head("eDP-1", 1, 60_000)],
                renderer,
                Some(Hardware {
                    root: root.to_path_buf(),
                    card: "card0".to_owned(),
                }),
                T0,
            )
        }

        /// Requirement: M7.83, M7.75 -- a drop while the GPU drawn on is
        /// held back for power is `thermal-or-power`, its reason named in
        /// its field, ahead of how the frames were late; a GPU not drawn
        /// on is not asked. Technique: decision table, with its breakers:
        /// the same frames unthrottled are the GPU's drawing, and
        /// throttled frames shown on time are no drop. Oracle: the table's
        /// order (brief throttlefacts) and i915's files.
        #[test]
        fn a_drop_while_the_gpu_is_held_back_is_thermal_or_power_with_its_reasons() {
            let root = tempfile::tempdir().expect("a directory");
            laptop(root.path(), true, (0, 0));
            let mut record = on(root.path(), Renderer::Gpu);
            let at = steady(&mut record, T0, 120, None);
            slow(&mut record, at, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["thermal-or-power"]);
            assert_eq!(
                records[0].field("ATOMOS_THROTTLE_REASONS"),
                Some("card0/gt0:pl1")
            );
            assert!(
                records[0].text.ends_with(
                    "refreshes: the hardware held the GPU or the processors back for heat or \
                     power: card0/gt0 pl1 (power) now"
                ),
                "{}",
                records[0].text
            );
            record.finish(at + 4 * WINDOW_US);
            let records = said(&mut record);
            assert_eq!(
                periods(&records)[0].field("ATOMOS_DROPS_THERMAL_OR_POWER"),
                Some("1")
            );
            // Breaker: the same frames, the GPU not held back.
            laptop(root.path(), false, (0, 0));
            let mut record = on(root.path(), Renderer::Gpu);
            let at = steady(&mut record, T0, 120, None);
            slow(&mut record, at, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["gpu-drawing"]);
            assert_eq!(records[0].field("ATOMOS_THROTTLE_REASONS"), None);
            // Breaker: held back, and every frame on time -- no drop.
            laptop(root.path(), true, (0, 0));
            let mut record = on(root.path(), Renderer::Gpu);
            steady(&mut record, T0, 300, None);
            assert_eq!(said(&mut record), []);
        }

        /// Requirement: M7.83 -- a processor's count tells throttling
        /// only by moving since the hardware was last asked: as the record
        /// began, a period began, or another drop did. Technique: counts
        /// moved before and after a period's start. Oracle:
        /// `therm_throt.c`'s counts, once per core.
        #[test]
        fn a_processor_counts_its_throttling_since_the_hardware_was_last_asked() {
            let root = tempfile::tempdir().expect("a directory");
            laptop(root.path(), false, (10, 4));
            let mut record = on(root.path(), Renderer::Gpu);
            laptop(root.path(), false, (13, 12));
            let at = steady(&mut record, T0, 120, None);
            slow(&mut record, at, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["thermal-or-power"]);
            assert_eq!(
                records[0].field("ATOMOS_THROTTLE_REASONS"),
                Some("core/0-1:thermal")
            );
            let (_, over) = records[0]
                .text
                .split_once(
                    "heat or power: core/0-1 thermal (thermal) 3 events, 8 ms, counted over the ",
                )
                .expect("the counts and how long they were counted over");
            let seconds: i64 = over
                .strip_suffix(" s before")
                .and_then(|seconds| seconds.parse().ok())
                .expect("whole seconds");
            assert!((2..=4).contains(&seconds), "{}", records[0].text);
            // Moved before the period began: the next period's drop is the
            // GPU's drawing.
            let mut record = on(root.path(), Renderer::Gpu);
            laptop(root.path(), false, (20, 30));
            record.advance(T0 + PERIOD_US);
            said(&mut record);
            let at = steady(&mut record, T0 + PERIOD_US, 120, None);
            slow(&mut record, at, 3, GPU_SLOW);
            assert_eq!(fell(&said(&mut record)), ["gpu-drawing"]);
        }

        /// Requirement: M7.83, the coordinator's ruling 1 (d) -- a count
        /// compared with a reading older than a few seconds is named beside
        /// the cause, never as it; compared with the reading of a drop just
        /// before, it decides. Technique: boundary of the reading's age,
        /// with the breaker on each side. Oracle: `COUNTED_WITHIN_US`.
        #[test]
        fn a_count_moved_since_long_before_is_named_beside_the_cause_and_decides_after_a_drop_just_before()
         {
            let root = tempfile::tempdir().expect("a directory");
            laptop(root.path(), false, (10, 4));
            let mut record = FrameRecord::new(
                &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
                Renderer::Gpu,
                Some(Hardware {
                    root: root.path().to_path_buf(),
                    card: "card0".to_owned(),
                }),
                T0,
            );
            laptop(root.path(), false, (13, 12));
            let from = T0 + 20 * WINDOW_US;
            slow_on(&mut record, 0, from, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["gpu-drawing"]);
            assert_eq!(
                records[0].field("ATOMOS_THROTTLE_REASONS"),
                Some("core/0-1:thermal")
            );
            assert!(
                records[0].text.contains(
                    "; held back besides: core/0-1 thermal (thermal) 3 events, 8 ms, counted \
                     over the 2"
                ),
                "{}",
                records[0].text
            );
            // The other monitor falls two seconds on, the count moved again
            // since the first drop's reading: it decides.
            laptop(root.path(), false, (14, 20));
            slow_on(&mut record, 1, from + 2 * WINDOW_US + 7 * I, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["thermal-or-power"]);
            assert!(
                records[0].text.contains(
                    ": core/0-1 thermal (thermal) 1 event, 8 ms, counted over the 2 s before"
                ),
                "{}",
                records[0].text
            );
        }

        /// Requirement: M7.83, the coordinator's ruling 2 (b) -- AMD's own
        /// firmware bits set are the cause, a limit of heat or power its
        /// chip does not say which; Intel's status set with no reason known
        /// is named, never the cause. Technique: decision table, one row's
        /// evidence per driver, with the breaker of bits all clear. Oracle:
        /// `SMU_THROTTLER_*`, each bit a limit of temperature, current or
        /// power.
        #[test]
        fn amd_s_own_bits_are_the_cause_and_intel_s_unnamed_status_is_not() {
            let renoir = |status: u32| {
                let mut table = vec![0xff_u8; 120];
                table[..4].copy_from_slice(&[120, 0, 2, 1]);
                table[108..112].copy_from_slice(&status.to_le_bytes());
                table
            };
            let drop_on = |files: &[(&str, Vec<u8>)]| {
                let root = tempfile::tempdir().expect("a directory");
                for (path, contents) in files {
                    let at = root.path().join(path);
                    std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
                    std::fs::write(at, contents).expect("written");
                }
                let mut record = on(root.path(), Renderer::Gpu);
                let at = steady(&mut record, T0, 120, None);
                slow(&mut record, at, 3, GPU_SLOW);
                let records = said(&mut record);
                (
                    fell(&records),
                    records[0]
                        .field("ATOMOS_THROTTLE_REASONS")
                        .map(str::to_owned),
                )
            };
            let metrics = "sys/class/drm/card0/device/gpu_metrics";
            assert_eq!(
                drop_on(&[(metrics, renoir(4))]),
                (
                    vec!["thermal-or-power".to_owned()],
                    Some("card0:firmware".to_owned())
                )
            );
            // Breaker: the same chip, its bits all clear.
            assert_eq!(
                drop_on(&[(metrics, renoir(0))]),
                (vec!["gpu-drawing".to_owned()], None)
            );
            // Intel's status set, no reason of it known: named, not the cause.
            assert_eq!(
                drop_on(&[(
                    "sys/class/drm/card0/gt/gt0/throttle_reason_status",
                    b"1\n".to_vec()
                )]),
                (
                    vec!["gpu-drawing".to_owned()],
                    Some("card0/gt0:unnamed".to_owned())
                )
            );
        }

        /// Requirement: M7.83 -- what a processor counted while the session
        /// was away from the front is no drop's, and a drop's finding is
        /// shared within its second though a period began between.
        /// Technique: state transitions: away and back; a period's end
        /// within a drop's second, with the breaker a second later.
        /// Oracle: the counts written, and when the hardware was asked.
        #[test]
        fn the_hardware_is_asked_anew_as_the_session_comes_back_and_a_drop_s_finding_outlives_a_period()
         {
            let root = tempfile::tempdir().expect("a directory");
            laptop(root.path(), false, (10, 4));
            let mut record = on(root.path(), Renderer::Gpu);
            record.set_active(false, T0 + WINDOW_US);
            laptop(root.path(), false, (13, 12));
            record.set_active(true, T0 + 60 * WINDOW_US);
            let found = record.throttled(T0 + 61 * WINDOW_US);
            assert_eq!(found.found, []);
            assert_eq!(found.over_us, WINDOW_US);
            // Breaker: a session that stays in front finds the count moved.
            let mut record = on(root.path(), Renderer::Gpu);
            laptop(root.path(), false, (14, 13));
            record.set_active(true, T0 + 60 * WINDOW_US);
            let found = record.throttled(T0 + 61 * WINDOW_US);
            let words: Vec<String> = found
                .found
                .iter()
                .map(atomos_hardware::throttling::Found::word)
                .collect();
            assert_eq!(words, ["core/0-1:thermal"]);
            assert_eq!(found.over_us, 61 * WINDOW_US);
            // A period begins within the drop's second: the drop of another
            // output shares its finding; a second on, nothing moved since
            // the period began.
            let mut record = on(root.path(), Renderer::Gpu);
            laptop(root.path(), false, (15, 14));
            let first = record.throttled(T0 + PERIOD_US - WINDOW_US / 2);
            record.advance(T0 + PERIOD_US);
            said(&mut record);
            assert_eq!(record.throttled(T0 + PERIOD_US + WINDOW_US / 4), first);
            assert_eq!(first.found.len(), 1);
            let later = record.throttled(T0 + PERIOD_US + WINDOW_US / 2);
            assert_eq!(later.found, []);
        }

        /// Requirement: M7.83 -- two monitors whose rates fall in the same
        /// second share what the hardware was found to do: asking again
        /// would find no count moved. Technique: two outputs, one count
        /// moved. Oracle: the first drop's reasons.
        #[test]
        fn two_monitors_falling_in_one_second_share_what_was_found() {
            let root = tempfile::tempdir().expect("a directory");
            laptop(root.path(), false, (1, 1));
            let mut record = FrameRecord::new(
                &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
                Renderer::Gpu,
                Some(Hardware {
                    root: root.path().to_path_buf(),
                    card: "card0".to_owned(),
                }),
                T0,
            );
            laptop(root.path(), false, (2, 3));
            let from = T0 + 2 * WINDOW_US;
            slow_on(&mut record, 0, from, 3, GPU_SLOW);
            slow_on(&mut record, 1, from, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["thermal-or-power", "thermal-or-power"]);
            let outputs: Vec<Option<&str>> = records
                .iter()
                .map(|record| record.field("ATOMOS_OUTPUT"))
                .collect();
            assert_eq!(outputs, [Some("eDP-1"), Some("DP-1")]);
            // A second later, a drop of a third kind finds nothing moved.
            let mut record = FrameRecord::new(
                &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
                Renderer::Gpu,
                Some(Hardware {
                    root: root.path().to_path_buf(),
                    card: "card0".to_owned(),
                }),
                T0,
            );
            laptop(root.path(), false, (3, 4));
            slow_on(&mut record, 0, from, 3, GPU_SLOW);
            slow_on(&mut record, 1, from + 2 * WINDOW_US + 7 * I, 3, GPU_SLOW);
            assert_eq!(
                fell(&said(&mut record)),
                ["thermal-or-power", "gpu-drawing"]
            );
        }

        /// Requirement: M7.83 -- what held the hardware back is named
        /// whatever the cause, and a part that said nothing is said:
        /// software drawing comes first, and AMD's processors count
        /// nothing. Technique: a higher row with throttling. Oracle: the
        /// table's order.
        #[test]
        fn what_held_the_hardware_back_is_named_beside_a_higher_cause() {
            let root = tempfile::tempdir().expect("a directory");
            put(
                root.path(),
                "sys/class/drm/card0/gt/gt0/throttle_reason_status",
                "1\n",
            );
            put(
                root.path(),
                "sys/class/drm/card0/gt/gt0/throttle_reason_prochot",
                "1\n",
            );
            let mut record = on(root.path(), Renderer::Software);
            let at = steady(&mut record, T0, 120, None);
            slow(&mut record, at, 3, GPU_SLOW);
            let records = said(&mut record);
            assert_eq!(fell(&records), ["software-rendering"]);
            assert_eq!(
                records[0].field("ATOMOS_THROTTLE_REASONS"),
                Some("card0/gt0:prochot")
            );
            assert!(
                records[0].text.ends_with(
                    "for want of a graphics unit; held back besides: card0/gt0 prochot (thermal) \
                     now; processors: nothing said of its throttling"
                ),
                "{}",
                records[0].text
            );
        }
    }
}
