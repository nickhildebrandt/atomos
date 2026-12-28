// SPDX-License-Identifier: GPL-3.0-or-later

//! The frame record of each output, as every machine that shows a desktop
//! keeps it (roadmap M7.75): how many frames each monitor showed, when its
//! rate fell, and why -- so that a machine at home that stutters says so
//! the morning after, with its cause, where the session's statistics
//! ([`crate::statistics`]) say the whole session once at its end and the
//! frame traces of the fluidity harness (decision 0225) need a test's
//! tracer.
//!
//! **One record of each frame** ([`Drawn`]) goes with the frame from its
//! dispatch to its presentation: what waited for it, when its drawing
//! began and its commit was made, whether the GPU failed it and when its
//! buffer's fences said the GPU finished it -- and, once shown, the blank
//! it was shown at ([`Shown`]). What each output counts below is taken
//! from that record as the frame is shown; while detail is asked for, the
//! same record also holds what desktop-quality FL-15 names of a frame
//! ([`Detail`]), and is said whole, at debug priority, as FL-15's object,
//! a line each: kept where the compositor's detail is debug as it starts
//! -- the image's `diagnostics` block, which tells its unit systemd's
//! `DEBUG_INVOCATION`, read by atomos-journal's one gate (decision 0352)
//! -- and said for every [`BOUND`] frames settled as one debug entry of
//! [`MESSAGE`], the records in its field [`FIELD`]. None is kept while the
//! session is locked or a greeter holds the screen (decision 0256). No
//! signal switches it while the compositor runs (the coordinator's ruling
//! of 2026-12-27, D-20261224-1421).
//!
//! **Read** by the program and its name from the diagnostic record, every
//! entry kept once the compositor stops or a bound is reached:
//! `journalctl --namespace=atomos-record _EXE=/usr/lib/atomos/atomos-compositor
//! --identifier=atomos-compositor --output=json --all`, whose entries the
//! harness's reader reads the field of
//! (`atomos_compositor_interface::frame_record::read_journal`). Not by the
//! unit (`--unit=`), whose cgroup the process left.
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
//! again), and `frames-presented` at information for each output, with
//! the drops counted by cause and their time: every ten minutes where
//! those minutes dropped a frame or missed a refresh; otherwise its counts
//! go on, and are said at the session's end, before the machine sleeps and
//! when the output goes -- also where nothing was shown. A desktop at rest
//! thus says nothing every ten minutes, and its journal writes nothing to
//! the pool (roadmap M7.75 and M19.78, the coordinator's ruling of
//! 2026-12-31); a compositor that crashes loses the counts it kept since it
//! last said them. Both are messages of atomos's catalogue
//! ([`atomos_journal::message`]). A record names an output by its connector
//! and a window by its application's id; never what a window shows, its
//! title or what is typed. While the session is away from the front or its
//! monitors are off, nothing is judged, and a frame drawn before it came
//! back is not counted.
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
//! exists (roadmap M22.9, M22.70); the ring of the last 4,096 frames'
//! records on the debug interface (M22.6), which replaces the journal's
//! lines and their switch once it exists; and those records kept around a
//! drop at debug detail, once the machine's switch for detail exists (M7.73;
//! M7.78 carries it). Variable refresh is not ported to the frame clock,
//! so every output says a fixed refresh.

mod detail;

/// The field of the debug entry the frames' records are said in, a line
/// each: times and counts alone, technical (decision 0352). The fluidity
/// harness's reader reads it by the same name
/// (`atomos_compositor_interface::frame_record::FIELD`), which the tests
/// hold it to.
pub const FIELD: FieldName = FieldName::new("ATOMOS_FRAME_RECORDS");

/// The message of the debug entry the frames' records are said in
/// (`atomos_compositor_interface::frame_record::MESSAGE`).
pub const MESSAGE: &str = "frames' records";

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::panic::Location;
use std::path::PathBuf;

use atomos_hardware::throttling::{Found, Gpus, Silence, Throttling, Unsaid};
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::compositor::{FRAME_RATE_FELL, FRAMES_PRESENTED};
use atomos_journal::{Journal, Priority};
use atomos_statistics::Level;

use crate::desktop::WindowNumber;
use crate::frame_clock::{FALLBACK_REFRESH_MILLIHERTZ, Target, interval_of};
use crate::logind::DeviceNumber;
use crate::session::Head;
use crate::statistics::{Histogram, P99, is_late};
use detail::{Settled, line};

pub use detail::{BOUND, Clocks, Detail, Profile, thread_time_us};

/// How often each output's frames are said, in microseconds, where they
/// dropped a frame or missed a refresh: ten minutes.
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

/// The record of a frame drawn for an output, which goes with it to its
/// presentation ([`FrameRecord::drawn`], [module docs](self)).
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
    /// When the GPU finished drawing it, as its buffer's fences said once
    /// its flip was read; none where they said nothing, or a time before
    /// its drawing began -- the kernel's stub fence of a buffer the
    /// processor drew, signalled once for good.
    pub fenced_us: Option<i64>,
    /// What FL-15 names of it beside, read only while detail is asked for
    /// ([`FrameRecord::detail`]).
    pub detail: Option<Detail>,
}

/// A frame shown on an output, as the session hands it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The frame, as it was drawn.
    pub drawn: Drawn,
    /// When it turned into light.
    pub at_us: i64,
    /// When its drawing ended: the GPU's, where its buffer's fences said
    /// it before it was shown, its commit where they did not.
    pub finished_us: i64,
    /// The output's vertical retrace counter at the blank it latched at,
    /// as its page flip's event said; none where it was shown without
    /// one.
    pub sequence: Option<u64>,
    /// Whether it showed a client's buffer as it is, copied by nobody
    /// (direct scanout, roadmap M22.70): FL-15's `zero_copy`.
    pub zero_copy: bool,
}

/// The frames' records said while detail is asked for: where the
/// profiles' clocks are read, and the lines of the frames settled since
/// they were last said.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Lines {
    clocks: Clocks,
    kept: Vec<String>,
    /// The pointer's moves committed alone after they were left to a
    /// frame, not yet in a line: each one's output's CRTC index and its
    /// lead to its latch.
    alone: Vec<(u32, i64)>,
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

    /// Whether it is said as its ten minutes end: where it dropped a
    /// frame -- an episode began or lasted in it -- or missed a refresh.
    fn is_worth_saying(&self) -> bool {
        self.missed > 0 || self.dropped_us > 0 || self.drops.iter().any(|&drops| drops > 0)
    }
}

/// One output, as the record watches it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Output {
    name: String,
    serial: u64,
    refresh_millihertz: u32,
    /// Its CRTC's index ([`Head::crtc`]).
    crtc: u32,
    /// Its GPU's device ([`Head::device`]).
    device: Option<DeviceNumber>,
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
            crtc: head.crtc,
            device: head.device,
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

    /// When it is next judged without a frame shown: while its rate is
    /// fallen, soon -- or, where its picture stands still, at the one moment
    /// a judgement can find anything new ([`Output::still_until`]), never
    /// sooner than soon --; while something waits unshown, once that could
    /// have filled half a second; never while its picture stands still.
    fn next_check(&self, now_us: i64) -> Option<i64> {
        let soon = now_us + RECHECK_US;
        if self.episode_us.is_some() {
            return Some(self.still_until(now_us).map_or(soon, |at| at.max(soon)));
        }
        let since = self.waiting_since()?;
        Some((since + WINDOW_US / 2).max(soon))
    }

    /// Where its rate is fallen at `now_us` and its picture stands still --
    /// nothing waits unshown or is on its way, the episode is no window's,
    /// and no window committed in the quarter second before or since --,
    /// when a judgement can next tell anything new: once the second of its
    /// recovery is over, where it recovers, else once its last frame shown
    /// leaves the second judged. Every judgement before then finds what the
    /// one before found, so the compositor is not woken for it: one late
    /// frame at a still picture is judged at three deadlines, not at one a
    /// quarter second until its recovery (block restwakes, the
    /// coordinator's ruling of 2026-12-27).
    fn still_until(&self, now_us: i64) -> Option<i64> {
        let committing = self
            .spans
            .back()
            .is_some_and(|span| span.index >= now_us.div_euclid(SPAN_US) - 1);
        if self.waiting_since().is_some() || self.episode_window.is_some() || committing {
            return None;
        }
        match self.recovering_us {
            Some(recovering) => Some(recovering + WINDOW_US),
            None => self.last_shown_us.map(|shown| shown + WINDOW_US),
        }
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
    pub message: &'static atomos_catalogue::Entry,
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
        // The class goes by the field: the application a person ran is
        // personal detail (the coordinator, 2026-12-27 18:26), its output,
        // counts and durations technical.
        let fields: Vec<Field> = self
            .fields
            .iter()
            .map(|(name, value)| {
                if *name == APP_ID {
                    Field::new(name.clone(), &Personal(value.as_str()))
                } else {
                    Field::new(name.clone(), &Technical(value))
                }
            })
            .collect();
        journal.record(
            &Entry::new(self.priority, self.message, &self.text)
                .with(&fields)
                .at(self.location),
        );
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
    /// Each frame's record said, while detail is asked for.
    lines: Option<Lines>,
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
            lines: None,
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

    /// Whether each frame's record is said ([module docs](self)).
    #[must_use]
    pub const fn is_detailed(&self) -> bool {
        self.lines.is_some()
    }

    /// Asks for each frame's record, its profile's clocks read from
    /// `clocks`, or, with none, for none: what was kept is then taken to
    /// say ([`FrameRecord::take_lines`]).
    pub fn set_detail(&mut self, clocks: Option<Clocks>) -> Option<String> {
        let said = self.take_lines(true);
        self.lines = clocks.map(|clocks| Lines {
            clocks,
            kept: Vec::new(),
            alone: Vec::new(),
        });
        said
    }

    /// What the record of the frame the clock of the output at `index`
    /// dispatched for `target` holds beside its drawing, where detail is
    /// asked for: dispatched at the time `now` reads, `ready_us` the
    /// clock's ready time before it dispatched. Nothing is read otherwise.
    pub fn detail(
        &self,
        index: usize,
        target: &Target,
        ready_us: Option<i64>,
        now: impl FnOnce() -> i64,
    ) -> Option<Detail> {
        self.lines.as_ref()?;
        let output = self.outputs.get(index)?;
        let dispatch_us = now();
        Some(Detail {
            output: output.crtc,
            count: target.count,
            target_us: target.presentation_time_us,
            deadline_us: target.deadline_us,
            dispatch_us,
            lateness_us: dispatch_us - ready_us.unwrap_or(dispatch_us),
            thread_us: thread_time_us(),
            profile: None,
        })
    }

    /// The lines of the frames settled, taken: every one kept where `all`
    /// are asked, else once [`BOUND`] are kept; none where there is
    /// nothing to say.
    pub fn take_lines(&mut self, all: bool) -> Option<String> {
        let lines = self.lines.as_mut()?;
        if lines.kept.is_empty() || !(all || lines.kept.len() >= BOUND) {
            return None;
        }
        Some(std::mem::take(&mut lines.kept).join("\n"))
    }

    /// The presentation of the frame `drawn` will not be reported: its
    /// monitor went before it was shown, the screen another session's
    /// dropped it, or detail is switched off or the screen given up while
    /// it is on its way. Said so, where its record holds detail.
    pub fn unreported(&mut self, drawn: &Drawn) {
        self.settle(drawn.detail.as_ref(), Settled::Unreported(*drawn));
    }

    /// Keeps the line of a frame with `detail`, settled as `settled`, where
    /// detail is still asked for.
    fn settle(&mut self, detail: Option<&Detail>, settled: Settled) {
        if let (Some(lines), Some(detail)) = (self.lines.as_mut(), detail) {
            let (alone, others): (Vec<_>, Vec<_>) = std::mem::take(&mut lines.alone)
                .into_iter()
                .partition(|(output, _)| *output == detail.output);
            lines.alone = others;
            let leads: Vec<i64> = alone.into_iter().map(|(_, lead)| lead).collect();
            lines.kept.push(line(detail, settled, &leads));
        }
    }

    /// The pointer's move on the output at `index` was committed alone on
    /// its cursor plane after it was left to a frame that did not take it,
    /// `lead_us` before the latch it was committed for (decision 0289,
    /// amended 2026-12-28): said in the next line of that output's frames,
    /// where detail is asked for.
    pub fn pointer_alone(&mut self, index: usize, lead_us: i64) {
        let Some(output) = self.outputs.get(index).map(|output| output.crtc) else {
            return;
        };
        if let Some(lines) = self.lines.as_mut() {
            lines.alone.push((output, lead_us));
        }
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
                    kept.crtc = head.crtc;
                    kept.device = head.device;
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

    /// The frame of the output at `index`, of `detail` where detail is
    /// asked for, drew nothing: what waited was nothing it shows.
    pub fn unchanged(&mut self, index: usize, detail: Option<Detail>) {
        if let Some(output) = self.outputs.get_mut(index) {
            output.waiting = None;
        }
        self.settle(detail.as_ref(), Settled::Unchanged);
    }

    /// A frame was drawn for the output at `index`, begun at `started_us`
    /// and committed at `committed_us`: its record carries what waited --
    /// or, where nothing was said to, what changed as it began -- to its
    /// presentation ([`FrameRecord::presented`]), and its `detail`, where
    /// detail is asked for, with its profile read now.
    pub fn drawn(
        &mut self,
        index: usize,
        started_us: i64,
        committed_us: i64,
        detail: Option<Detail>,
    ) -> Drawn {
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
        let device = self.outputs.get(index).and_then(|output| output.device);
        let detail = detail.zip(self.lines.as_ref()).map(|(detail, lines)| {
            let cpu = atomos_syscall::thread::processor().ok();
            Detail {
                profile: Some(Profile {
                    cpu,
                    run_us: thread_time_us()
                        .zip(detail.thread_us)
                        .map(|(now, then)| now - then),
                    render_us: committed_us - started_us,
                    cpu_khz: cpu.and_then(|cpu| lines.clocks.cpu_khz(cpu)),
                    gpu_mhz: device.and_then(|device| lines.clocks.gpu_mhz(device)),
                }),
                ..detail
            }
        });
        Drawn {
            carried,
            started_us,
            committed_us,
            failed: false,
            fenced_us: None,
            detail,
        }
    }

    /// A window, `window`, committed new pixels on the output at `index`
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

    /// at `at_us`.
    pub fn committed(&mut self, index: usize, at_us: i64, window: WindowNumber) {
        if self.active
            && let Some(output) = self.outputs.get_mut(index)
        {
            output.count(at_us, window);
        }
    }

    /// A frame was shown on the output at `index`, as `shown` says, at
    /// `now_us`: counted, and its output's last second judged. A frame
    /// drawn before the output was last watched from -- before the session
    /// came back to the front -- is not counted. Its record is said, where
    /// it holds detail: shown, or, without the blank its flip latched at,
    /// as one whose presentation was never reported.
    pub fn presented(&mut self, index: usize, shown: &Shown, now_us: i64) {
        let software = self.renderer == Renderer::Software;
        let interval_us = self.outputs.get(index).map(Output::interval_us);
        let drawn = shown.drawn;
        let settled = match (shown.sequence, interval_us) {
            (Some(sequence), Some(interval_us)) => Settled::Shown {
                drawn,
                sequence,
                at_us: shown.at_us,
                zero_copy: shown.zero_copy,
                missed: drawn
                    .detail
                    .and_then(|detail| detail.target_us)
                    .is_some_and(|target_us| is_late(target_us, shown.at_us, interval_us)),
            },
            _ => Settled::Unreported(drawn),
        };
        self.settle(drawn.detail.as_ref(), settled);
        let Some(output) = self.outputs.get_mut(index) else {
            return;
        };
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
            self.say_periods(now_us, false);
            // A loop that slept past several periods says one.
            while self.period_ends_us <= now_us {
                self.period_ends_us = self.period_ends_us.saturating_add(PERIOD_US);
            }
            // The next period's drops are judged against what the
            // hardware says as it begins.
            self.ask(now_us);
        }
    }

    /// The session ends, or the machine goes to sleep, at `now_us`: every
    /// output's frames kept since it last said them are said, also where
    /// they hold no drop and no missed refresh.
    pub fn finish(&mut self, now_us: i64) {
        self.say_periods(now_us, true);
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

    /// Says the frames of every output since its period began, until
    /// `now_us`, and begins the next: of each output, where `all` are
    /// asked, else of one whose period dropped a frame or missed a refresh
    /// ([`Period::is_worth_saying`]) -- another's counts go on, to be said
    /// with its next period that is, or at the session's end, before a
    /// sleep or when it goes (roadmap M7.75, the coordinator's ruling of
    /// 2026-12-31: a desktop at rest says nothing every ten minutes, and its
    /// journal writes nothing to the pool). An episode that goes on is
    /// counted to now -- to its recovery, where it recovers, the rest kept
    /// for the next period in case it falls again -- and goes on.
    fn say_periods(&mut self, now_us: i64, all: bool) {
        for output in &mut self.outputs {
            if !all && output.episode_us.is_none() && !output.period.is_worth_saying() {
                continue;
            }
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
    // The application is said by its field alone, personal detail, never
    // in the text.
    let mut why = match (judged.fallen, application.as_deref()) {
        (Some((_, before)), Some(_)) => format!(
            "{}: the window of the application ATOMOS_APP_ID names, after {} the second before",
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
    for (name, histogram, level) in [
        (DRAW_P50, &period.drawing, Level::MEDIAN),
        (DRAW_P99, &period.drawing, P99),
        (PRESENT_P50, &period.to_screen, Level::MEDIAN),
        (PRESENT_P99, &period.to_screen, P99),
    ] {
        if let Some(us) = histogram.percentile_us(level) {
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
            period.drawing.said(Level::MEDIAN),
            period.drawing.said(P99),
            period.to_screen.said(Level::MEDIAN),
            period.to_screen.said(P99),
        ),
        fields,
        location: Location::caller(),
    }
}

#[cfg(test)]
mod tests;
