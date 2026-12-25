// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ported from Mutter 51.1, clutter/clutter/clutter-frame-clock.c
// (Copyright (C) 2019 Red Hat Inc.) and mtk/mtk/mtk-time-utils.c
// (Copyright (C) 2025 Red Hat), both under the GNU Lesser General Public
// License, version 2 or later; this crate's ATTRIBUTION.md names them.

//! The frame clock of one output: when to draw the next frame, so that it
//! is ready just before the vertical blank it is meant for, and which
//! presentation time to tell the clients and animations it is for.
//!
//! A port of Clutter's `ClutterFrameClock` in its fixed-refresh mode, with
//! double and triple buffering, kept as Mutter has it:
//!
//! - The next presentation is the last one's flip time plus a whole number
//!   of refresh intervals, never `now` (desktop-quality FL-1).
//! - A frame is dispatched at that presentation time minus an estimate of
//!   how long an update takes: its dispatch lateness, its time to the flip
//!   or to KMS being ready -- the later of its commit and the end of its
//!   drawing on the GPU, which its buffer's fences say, as Mutter's
//!   `kms_ready_time_us` is when its frame's fence signalled --, the
//!   vertical blank, a fixed millisecond and a margin that rises fast and
//!   decays over a minute (FL-2).
//! - After an idle period, a frame is dispatched at once, which gives the
//!   lowest latency for sporadic input.
//! - While one frame waits for its flip, a second may be dispatched where
//!   the estimate says an update takes longer than a refresh (triple
//!   buffering); never a third.
//! - A time in the future may be asked for ([`FrameClock::add_future_time`],
//!   Clutter's deferred times, which Mutter's commit-timing-v1 asks with):
//!   a frame is then scheduled "later", to be presented at the first
//!   vertical blank at or after it, and no earlier frame is dispatched for
//!   it.
//!
//! The clock is a state machine with no clock of its own: every call is
//! given the time (`CLOCK_MONOTONIC`, in microseconds), so that tests drive
//! it through synthetic flip streams. Its owner arms a timer at
//! [`FrameClock::ready_time`] and calls [`FrameClock::dispatch`] when it
//! fires.
//!
//! What the port changes against Mutter:
//!
//! - Integer arithmetic throughout: Mutter divides in `float` and rounds,
//!   which this does exactly, rounding halves away from zero as `roundf`
//!   does.
//! - A refresh rate of zero, which `wl_output` uses for "unknown" and which
//!   Mutter turns into an infinite interval cast to an integer (undefined
//!   behaviour in C), counts as 60 Hz.
//! - No frame pool with reference counts: a frame in flight is a value.
//! - A frame is aimed anew as it is dispatched
//!   (`FrameClock::aim_past_the_last_flip`), where Mutter keeps the
//!   presentation chosen when its update was scheduled: past now, the last
//!   flip and half a refresh past the frame in flight, on the grid of the
//!   last flip synchronised to a blank, at its boundary nearest the time
//!   chosen -- up to half a refresh earlier or later than it. A time
//!   chosen while the frame before was on its way lies on an older flip's
//!   grid, off the last one's by their timestamps' error, or by a whole
//!   grid where a mode was set between them; left there, it could be the
//!   blank the frame before was shown at, a frame drawn for a time already
//!   shown. Where one frame is on its way at a time and each is shown no
//!   earlier than its blank, as on atomos's screens (porting record D-44
//!   (1), roadmap M22.358), every frame is so aimed past the blank of
//!   every frame aimed before it: no blank has two frames drawn for it. A
//!   frame shown before its blank leaves that blank to the next, which is
//!   aimed there.
//! - The next presentation is after now, never at it: Mutter takes the
//!   first boundary not before now, which is now itself where now falls on
//!   one, and so aims a frame not yet drawn at a blank that is passing --
//!   two frames for one refresh, where frames that change nothing follow
//!   each other at the boundaries their presentations are.
//! - The first measurement seeds both estimates, as Mutter's does, where
//!   the clock never measured before -- not where its maximum is nought,
//!   which Mutter takes for "never measured": on a clock a test holds,
//!   every frame takes no time, and a costly frame after such frames
//!   seeded the minimum anew, aiming the frames after it refreshes past
//!   the next blank (roadmap M22.358).
//! - A frame that set the display's mode is presented and not measured
//!   ([`Presentation::mode_set`]): its time is the mode set's (D-7).
//!   Mutter sets a mode apart from its frames; here the first frame of a
//!   configuration sets it, and its measurement, three refreshes when
//!   clamped, seeded both estimates and aimed the frames after it three
//!   refreshes ahead.
//! - An update may be asked ahead ([`FrameClock::schedule_update_ahead`]):
//!   at once, for the next presentation, never by the estimate. Clutter
//!   has no such update; its frames are all dispatched by an estimate
//!   measured on the frames before them, which a rest of light frames
//!   takes down below what an animation's frames cost.
//! - A future time asked for while a frame waits for its flip is taken up
//!   when the flip is presented, as every deferred time is: Mutter
//!   schedules an update for now then, which presents a frame before the
//!   time it was asked for, and asks again after it.
//! - At most [`DEFERRED_TIMES`] future times are kept, the earliest; Mutter
//!   keeps every one.
//! - A frame scheduled later holds its predicted presentation, which the
//!   frame is told as it is dispatched; Mutter's fixed mode leaves the last
//!   frame's in place. So a time asked for while such a frame is scheduled
//!   is judged against now, never taken as served by a frame not yet drawn.
//! - The times a frame serves are forgotten as it is dispatched, where
//!   Clutter forgets them only when the next frame is scheduled; and a
//!   frame scheduled later is not marked for a reschedule, which in Clutter
//!   draws one more frame a refresh after it for nothing.
//! - Not ported yet: variable refresh, the passive mode, timelines and
//!   inhibition (`docs/desktop/ports/compositor.md`).

/// The fixed part of the margin added to the estimate of an update's
/// duration, in microseconds: Clutter's `clutter_max_render_time_constant_us`.
pub const MARGIN_CONSTANT_US: i64 = 1000;

/// The refresh rate an output that reports none is drawn at, in millihertz.
pub const FALLBACK_REFRESH_MILLIHERTZ: u32 = 60_000;

/// Microseconds in a second.
const MICROSECONDS: i64 = 1_000_000;

/// How many future times the clock keeps ([`FrameClock::add_future_time`]):
/// the earliest. One asked for after them is dropped, to be asked again
/// once it is the earliest, as its asker asks for the earliest of its own.
pub const DEFERRED_TIMES: usize = 16;

/// The state of the clock: whether an update is scheduled, and how many
/// dispatched frames wait for their presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing dispatched yet.
    Init,
    /// Nothing scheduled and nothing in flight.
    Idle,
    /// An update is scheduled for the estimated time.
    Scheduled,
    /// An update is scheduled for now.
    ScheduledNow,
    /// An update is scheduled for a future time asked for.
    ScheduledLater,
    /// One frame waits for its presentation.
    DispatchedOne,
    /// One frame waits for its presentation, and the next is scheduled.
    DispatchedOneAndScheduled,
    /// One frame waits for its presentation, and the next is scheduled for
    /// now.
    DispatchedOneAndScheduledNow,
    /// One frame waits for its presentation, and the next is scheduled for
    /// a future time asked for.
    DispatchedOneAndScheduledLater,
    /// Two frames wait for their presentation (triple buffering).
    DispatchedTwo,
}

/// What a presentation reported, from a page flip or the headless
/// backend's simulated one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Presentation {
    /// When the frame was shown, in microseconds of `CLOCK_MONOTONIC`; zero
    /// where unknown.
    pub time_us: i64,
    /// Whether `time_us` is a vertical blank's: the flip was synchronised
    /// to the display.
    pub vsync: bool,
    /// Whether the frame was scanned out of a client's buffer directly, in
    /// which case nothing is gained from triple buffering.
    pub zero_copy: bool,
    /// When the update was ready for KMS, in microseconds: its commit made
    /// and its drawing finished on the GPU, as its buffer's fences said
    /// ([`crate::session::Drawing`]); zero where unknown. A GPU's drawing
    /// counts here alone: the commit returns while the GPU still draws.
    pub kms_ready_time_us: i64,
    /// The refresh rate the output reported with it, in millihertz; zero
    /// where it reported none.
    pub refresh_millihertz: u32,
    /// Whether the frame set the display's mode before it was committed:
    /// its time is the mode set's as much as its own, no update's, and it
    /// is not measured.
    pub mode_set: bool,
}

/// The frame a dispatch asks for: its number, and when it is meant to be
/// shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// The frame's number, counting from zero.
    pub count: u64,
    /// When it is expected to be shown, in microseconds, if known.
    pub presentation_time_us: Option<i64>,
    /// Whether that time is a target the clock aimed at rather than the
    /// earliest the display could do.
    pub is_target: bool,
    /// By when the frame must be submitted to make that presentation, in
    /// microseconds, if known.
    pub deadline_us: Option<i64>,
}

/// One dispatched frame on its way to the screen; times in microseconds.
#[derive(Debug, Clone, Copy, Default)]
struct InFlight {
    dispatched: i64,
    lateness: i64,
    target_presentation: i64,
    flipped: i64,
}

/// One presented frame.
#[derive(Debug, Clone, Copy, Default)]
struct Presented {
    time_us: i64,
    vsync: bool,
    zero_copy: bool,
}

/// The margin over the estimate of an update's maximum duration; times in
/// microseconds.
#[derive(Debug, Clone, Copy, Default)]
struct Margin {
    current: i64,
    target: i64,
    set_at: i64,
}

/// An update asked for while no buffer was free, made once one is: the
/// later in this order wins, being the earlier dispatched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reschedule {
    /// None asked.
    No,
    /// An update at the estimated time.
    Scheduled,
    /// An update at once, for the next presentation.
    Ahead,
    /// An update for now.
    Now,
}

/// When an update is dispatched against the presentation it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Aim {
    /// At that presentation less the estimate of an update's duration, or
    /// at once after an idle period.
    Estimated,
    /// At that presentation less the estimate, never at once.
    Throttled,
    /// At once, for the next presentation the display can make.
    Ahead,
}

/// The frame clock of one output.
#[derive(Debug, Clone)]
pub struct FrameClock {
    refresh_millihertz: u32,
    refresh_interval_us: i64,
    vblank_duration_us: i64,
    deadline_evasion_us: i64,
    state: State,
    ready_time_us: Option<i64>,
    next_update_time_us: i64,
    last_dispatch: Option<(i64, i64)>,
    next_presentation: Option<InFlight>,
    next_next_presentation: Option<InFlight>,
    prev_presentation: Option<Presented>,
    next_presentation_time_us: i64,
    is_target_presentation_time: bool,
    next_frame_deadline_us: i64,
    max_update_duration_us: i64,
    min_update_duration_us: i64,
    margin: Margin,
    ever_got_measurements: bool,
    reschedule: Reschedule,
    frame_count: u64,
    /// The future times asked for, earliest first, at most
    /// [`DEFERRED_TIMES`].
    deferred: Vec<i64>,
}

impl FrameClock {
    /// A clock for an output refreshing at `refresh_millihertz` whose
    /// vertical blank lasts `vblank_duration_us`.
    #[must_use]
    pub fn new(refresh_millihertz: u32, vblank_duration_us: i64) -> Self {
        let mut clock = Self {
            refresh_millihertz: 0,
            refresh_interval_us: 0,
            vblank_duration_us: vblank_duration_us.max(0),
            deadline_evasion_us: 0,
            state: State::Init,
            ready_time_us: None,
            next_update_time_us: 0,
            last_dispatch: None,
            next_presentation: None,
            next_next_presentation: None,
            prev_presentation: None,
            next_presentation_time_us: 0,
            is_target_presentation_time: false,
            next_frame_deadline_us: 0,
            max_update_duration_us: 0,
            min_update_duration_us: 0,
            margin: Margin::default(),
            ever_got_measurements: false,
            reschedule: Reschedule::No,
            frame_count: 0,
            deferred: Vec::new(),
        };
        clock.set_refresh_rate(refresh_millihertz);
        clock
    }

    /// The clock's state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// The length of one refresh, in microseconds.
    #[must_use]
    pub const fn refresh_interval_us(&self) -> i64 {
        self.refresh_interval_us
    }

    /// The refresh rate, in millihertz.
    #[must_use]
    pub const fn refresh_millihertz(&self) -> u32 {
        self.refresh_millihertz
    }

    /// When the clock wants [`FrameClock::dispatch`] called, in
    /// microseconds; `None` while it wants nothing.
    #[must_use]
    pub const fn ready_time(&self) -> Option<i64> {
        self.ready_time_us
    }

    /// The estimate of an update's longest duration, margin included, in
    /// microseconds; `None` before the first measurement.
    #[must_use]
    pub fn max_update_time_estimate_us(&self) -> Option<i64> {
        self.estimate_max_update_time_us()
    }

    /// How much earlier than the estimate a frame is to be dispatched, in
    /// microseconds: a margin an owner adds for work it knows is coming.
    pub fn set_deadline_evasion(&mut self, deadline_evasion_us: i64) {
        self.deadline_evasion_us = deadline_evasion_us.max(0);
    }

    fn set_refresh_rate(&mut self, refresh_millihertz: u32) {
        let refresh_millihertz = if refresh_millihertz == 0 {
            FALLBACK_REFRESH_MILLIHERTZ
        } else {
            refresh_millihertz
        };
        self.refresh_millihertz = refresh_millihertz;
        self.refresh_interval_us = interval_of(refresh_millihertz);
    }

    /// Schedules an update at the time the estimate gives, or at once after
    /// an idle period.
    pub fn schedule_update(&mut self, now_us: i64) {
        self.schedule(now_us, Aim::Estimated);
    }

    /// Schedules an update at the time the estimate gives, never at once:
    /// for work that would otherwise be dispatched over and over within
    /// one refresh.
    pub fn schedule_update_throttled(&mut self, now_us: i64) {
        self.schedule(now_us, Aim::Throttled);
    }

    /// Schedules an update at once, for the next presentation the display
    /// can make -- with a frame in flight, once a buffer is free: on a
    /// double-buffered head once that frame is presented --, where one is
    /// scheduled by the estimate or for a future time already, in its
    /// stead; a presentation
    /// that even the quickest update, by the clock's minimum estimate, can
    /// no longer reach is let go for the one after, as an update by the
    /// estimate lets it go. A clock that knows no blanks yet -- no
    /// measurement, or no presentation on a blank -- has nothing to be
    /// ahead on, and waits as by the estimate. For a frame
    /// whose content its presentation alone decides and which may cost
    /// more than the frames the estimate was measured on. An animation's
    /// frames are such (`desktop::transition`): each is drawn for its
    /// presentation whenever it is dispatched, and the earlier it is, the
    /// more of a refresh it has. Clutter's clock dispatches them by the
    /// estimate, measured on the frames before them -- after a rest, a
    /// clock's second or a cursor's blink, and it rises over a second to a
    /// frame dearer within its margin: in 399 openings of the overview on
    /// the test laptop 49 of the passages' frames missed their blank, 42
    /// of them the first after the start, 34 of the 49 in the 40 first
    /// openings after a rest; each would have been drawn within the
    /// refresh from the presentation of the frame before it, 8.1 ms left
    /// at the least (2026-12-26, roadmap M22.614).
    pub fn schedule_update_ahead(&mut self, now_us: i64) {
        match self.state {
            State::Scheduled | State::ScheduledLater => self.state = State::Idle,
            State::DispatchedOneAndScheduled | State::DispatchedOneAndScheduledLater => {
                // Nothing is due until it is scheduled anew below, or,
                // with no buffer free, once the frame in flight is shown.
                self.state = State::DispatchedOne;
                self.ready_time_us = None;
            }
            State::Init
            | State::Idle
            | State::ScheduledNow
            | State::DispatchedOne
            | State::DispatchedOneAndScheduledNow
            | State::DispatchedTwo => {}
        }
        self.schedule(now_us, Aim::Ahead);
    }

    /// Schedules an update for now.
    pub fn schedule_update_now(&mut self, now_us: i64) {
        match self.state {
            State::Init | State::Idle | State::Scheduled | State::ScheduledLater => {
                self.state = State::ScheduledNow;
            }
            State::ScheduledNow | State::DispatchedOneAndScheduledNow => return,
            State::DispatchedOneAndScheduled | State::DispatchedOneAndScheduledLater => {
                self.state = State::DispatchedOneAndScheduledNow;
            }
            State::DispatchedOne if self.want_triple_buffering() => {
                self.state = State::DispatchedOneAndScheduledNow;
            }
            State::DispatchedOne | State::DispatchedTwo => {
                self.reschedule = Reschedule::Now;
                return;
            }
        }
        self.next_presentation_time_us = 0;
        self.is_target_presentation_time = false;
        self.next_frame_deadline_us = 0;
        self.next_update_time_us = now_us;
        self.ready_time_us = Some(now_us);
    }

    fn schedule(&mut self, now_us: i64, aim: Aim) {
        match self.state {
            State::Init => {
                self.next_update_time_us = now_us;
                self.ready_time_us = Some(now_us);
                self.state = State::Scheduled;
                return;
            }
            State::Idle | State::ScheduledLater => self.state = State::Scheduled,
            State::Scheduled
            | State::ScheduledNow
            | State::DispatchedOneAndScheduled
            | State::DispatchedOneAndScheduledNow => {
                return;
            }
            // A frame scheduled later beside one in flight is so only where
            // triple buffering is wanted, which nothing changes before the
            // frame in flight is presented and the state left: the update
            // asked for now takes its place, as Clutter's check finds.
            State::DispatchedOneAndScheduledLater => {
                self.state = State::DispatchedOneAndScheduled;
            }
            State::DispatchedOne if self.want_triple_buffering() => {
                self.state = State::DispatchedOneAndScheduled;
            }
            State::DispatchedOne | State::DispatchedTwo => {
                let asked = if aim == Aim::Ahead {
                    Reschedule::Ahead
                } else {
                    Reschedule::Scheduled
                };
                self.reschedule = self.reschedule.max(asked);
                return;
            }
        }
        let next = self.calculate_next_update_time(now_us, aim);
        self.next_presentation_time_us = next.presentation_time_us;
        self.is_target_presentation_time = next.is_target;
        self.next_frame_deadline_us = next.deadline_us;
        self.next_update_time_us = next.update_time_us;
        self.ready_time_us = Some(next.update_time_us);
    }

    /// Dispatches a frame at `now_us`: the clock counts it as in flight and
    /// says which presentation it is for. `None` where no update was
    /// scheduled, as Mutter warns and ignores.
    pub fn dispatch(&mut self, now_us: i64) -> Option<Target> {
        match self.state {
            State::Init | State::Idle | State::DispatchedOne | State::DispatchedTwo => return None,
            State::Scheduled | State::ScheduledNow | State::ScheduledLater => {
                self.state = State::DispatchedOne;
            }
            State::DispatchedOneAndScheduled
            | State::DispatchedOneAndScheduledNow
            | State::DispatchedOneAndScheduledLater => {
                self.state = State::DispatchedTwo;
            }
        }
        let (previous_time_us, previous_lateness_us) = self.last_dispatch.unwrap_or((0, 0));
        let mut ideal_dispatch_time_us = self.next_update_time_us;
        if ideal_dispatch_time_us <= 0 {
            ideal_dispatch_time_us =
                previous_time_us - previous_lateness_us + self.refresh_interval_us;
        }
        let lateness_us = now_us - ideal_dispatch_time_us;
        let dispatch_lateness_us = if lateness_us < 0 || lateness_us >= self.refresh_interval_us / 4
        {
            0
        } else {
            lateness_us
        };
        self.aim_past_the_last_flip(now_us);
        let is_valid = self.next_presentation_time_us != 0;
        let frame = InFlight {
            dispatched: now_us,
            lateness: dispatch_lateness_us,
            target_presentation: if self.is_target_presentation_time {
                self.next_presentation_time_us
            } else {
                0
            },
            flipped: 0,
        };
        if self.next_presentation.is_none() {
            self.next_presentation = Some(frame);
        } else {
            self.next_next_presentation = Some(frame);
        }
        self.last_dispatch = Some((now_us, dispatch_lateness_us));
        self.ready_time_us = None;
        // The times this frame is presented at or after are served by it:
        // its presentation asks for no other frame for them.
        self.clean_deferred_times(now_us);
        let count = self.frame_count;
        self.frame_count += 1;
        Some(Target {
            count,
            presentation_time_us: is_valid.then_some(self.next_presentation_time_us),
            is_target: self.is_target_presentation_time,
            deadline_us: (self.next_frame_deadline_us != 0).then_some(self.next_frame_deadline_us),
        })
    }

    /// Aims the frame dispatched at `now_us` at a boundary of the refresh
    /// grid of the last flip synchronised to a blank, and past every time
    /// it can no longer be shown at; where no such flip is known, on the
    /// grid of its own presentation.
    ///
    /// The presentation chosen when its update was scheduled may have
    /// passed by its dispatch -- the frame before it, in flight then, was
    /// presented late meanwhile, or the dispatch came late. Such a frame
    /// is aimed at the first boundary of the grid after now, the last flip
    /// and half a refresh past the frame still in flight -- that frame's
    /// blank --, as the next presentation always is (FL-1). A frame aimed
    /// at a time already gone would be drawn for it: 2026-12-25, on a
    /// virtio GPU drawn in software, one was aimed 13 ms after a frame
    /// presented 146 ms late, and its fade drew the handover frame whole
    /// again ([`crate::desktop`]'s transitions).
    ///
    /// A presentation chosen while the frame before was on its way lies on
    /// the grid of an older flip: off the last flip's by what the two
    /// flips' timestamps were off their blanks, and by a whole grid where
    /// the display's mode changed between them. Such a frame is aimed at
    /// the boundary nearest its presentation where that is still to come
    /// -- the blank KMS's hold puts it on while the last flip is at most a
    /// refresh old ([`crate::kms::plan::blank_nearest`]) --, so that it is
    /// never drawn for the blank the last flip was shown at (the tests
    /// `a_frame_aimed_a_little_past_the_blank_the_last_was_shown_at_is_aimed_at_the_next`
    /// and
    /// `a_frame_aimed_before_the_refresh_rate_changed_is_aimed_at_a_blank_of_the_new_rate`).
    /// Its deadline moves with it.
    fn aim_past_the_last_flip(&mut self, now_us: i64) {
        let aimed_us = self.next_presentation_time_us;
        if aimed_us == 0 {
            return;
        }
        let interval_us = self.refresh_interval_us;
        let flipped_us = self
            .prev_presentation
            .map_or(0, |presented| presented.time_us);
        let in_flight_us = self
            .next_presentation
            .map_or(0, |frame| frame.target_presentation);
        let in_flight_blank_us = if in_flight_us > 0 {
            in_flight_us + interval_us / 2
        } else {
            0
        };
        let gone_us = now_us.max(flipped_us).max(in_flight_blank_us);
        let grid_us = self
            .prev_presentation
            .filter(|presented| presented.time_us > 0 && presented.vsync)
            .map_or(aimed_us, |presented| presented.time_us);
        let nearest_us = crate::kms::plan::blank_nearest(aimed_us, grid_us, interval_us);
        let moved_us = if nearest_us > gone_us {
            nearest_us
        } else {
            extrapolate_next_interval_boundary(grid_us, gone_us.saturating_add(1), interval_us)
        };
        if self.next_frame_deadline_us != 0 {
            self.next_frame_deadline_us += moved_us - aimed_us;
        }
        self.next_presentation_time_us = moved_us;
    }

    /// Dispatches a frame where one is due at `now_us`: the clock's ready
    /// time has come. `None` where none is.
    pub fn due(&mut self, now_us: i64) -> Option<Target> {
        self.ready_time_us
            .filter(|ready| *ready <= now_us)
            .and_then(|_| self.dispatch(now_us))
    }

    /// Records when the last dispatched frame was handed to the display
    /// (its buffer swap), in microseconds.
    pub fn record_flip_time(&mut self, flip_time_us: i64) {
        if let Some(frame) = self
            .next_next_presentation
            .as_mut()
            .or(self.next_presentation.as_mut())
        {
            frame.flipped = flip_time_us;
        }
    }

    /// The oldest frame in flight was presented; `now_us` is the time of
    /// the report. A report with no frame in flight is ignored.
    pub fn notify_presented(&mut self, presentation: &Presentation, now_us: i64) {
        let Some(presented) = self.next_presentation.take() else {
            return;
        };
        self.next_presentation = self.next_next_presentation.take();
        let mut shown = Presented::default();
        if presentation.time_us > 0 {
            shown = Presented {
                time_us: presentation.time_us,
                vsync: presentation.vsync,
                zero_copy: presentation.zero_copy,
            };
        }
        self.prev_presentation = Some(shown);
        if !presentation.mode_set
            && (presentation.kms_ready_time_us != 0 || self.ever_got_measurements)
        {
            let to_flip_us = presented.flipped - presented.dispatched;
            let to_kms_ready_us = if presentation.kms_ready_time_us == 0 {
                0
            } else {
                presentation.kms_ready_time_us - presented.dispatched
            };
            let update_duration_us = to_kms_ready_us
                .max(to_flip_us)
                .min(3 * self.refresh_interval_us);
            self.adjust_update_duration_estimates(update_duration_us, presented.lateness, now_us);
        }
        if presentation.refresh_millihertz > 1000 {
            self.set_refresh_rate(presentation.refresh_millihertz);
        }
        self.leave_dispatched(now_us);
    }

    /// The newest frame in flight was dropped without being presented.
    pub fn notify_discarded(&mut self, now_us: i64) {
        if self.next_next_presentation.take().is_none() {
            self.next_presentation = None;
        }
        self.leave_dispatched(now_us);
    }

    fn leave_dispatched(&mut self, now_us: i64) {
        self.state = match self.state {
            // Mutter warns here; a report out of turn changes nothing.
            State::Init
            | State::Idle
            | State::Scheduled
            | State::ScheduledNow
            | State::ScheduledLater => return,
            State::DispatchedOne => State::Idle,
            State::DispatchedOneAndScheduled => State::Scheduled,
            State::DispatchedOneAndScheduledNow => State::ScheduledNow,
            State::DispatchedOneAndScheduledLater => State::ScheduledLater,
            State::DispatchedTwo => State::DispatchedOne,
        };
        self.maybe_reschedule_update(now_us);
    }

    /// An update asked for while no buffer was free, made now; else the
    /// earliest future time not yet served scheduled later, or, where one
    /// was served since, an update now -- Clutter's
    /// `maybe_reschedule_update`.
    fn maybe_reschedule_update(&mut self, now_us: i64) {
        match std::mem::replace(&mut self.reschedule, Reschedule::No) {
            Reschedule::No => {}
            Reschedule::Scheduled => return self.schedule_update(now_us),
            Reschedule::Ahead => return self.schedule_update_ahead(now_us),
            Reschedule::Now => return self.schedule_update_now(now_us),
        }
        let cleaned = self.clean_deferred_times(now_us);
        if let Some(&earliest_us) = self.deferred.first() {
            self.schedule_update_later(earliest_us, now_us);
        } else if cleaned {
            self.schedule_update(now_us);
        }
    }

    /// Asks for a frame presented at or after `when_us` (Clutter's
    /// `clutter_frame_clock_add_future_time`): kept until a frame is
    /// scheduled for it, among the [`DEFERRED_TIMES`] earliest.
    pub fn add_future_time(&mut self, when_us: i64, now_us: i64) {
        let place = self.deferred.partition_point(|&kept| kept < when_us);
        if self.deferred.get(place) != Some(&when_us) {
            self.deferred.insert(place, when_us);
            self.deferred.truncate(DEFERRED_TIMES);
        }
        self.maybe_reschedule_update(now_us);
    }

    /// The future times asked for and not yet served, earliest first.
    #[must_use]
    pub fn future_times(&self) -> &[i64] {
        &self.deferred
    }

    /// Forgets the future times the next presentation serves -- those not
    /// after it, or not after `now_us` where none is predicted -- and says
    /// whether any was. Called as a frame is dispatched, for the frame's
    /// own, as one is presented or discarded, for those asked for while it
    /// was in flight, which its drawing did not see, and as a time is
    /// added. A frame scheduled later, for a future time, serves nothing
    /// yet: a time added before its presentation is one to schedule it
    /// anew for, not one it served -- where Mutter's fixed mode leaves the
    /// last frame's prediction in place, this clock holds the later frame's,
    /// and reads `now_us` while it is scheduled.
    fn clean_deferred_times(&mut self, now_us: i64) -> bool {
        let scheduled_later = matches!(
            self.state,
            State::ScheduledLater | State::DispatchedOneAndScheduledLater
        );
        let served_us = if self.next_presentation_time_us == 0 || scheduled_later {
            now_us
        } else {
            self.next_presentation_time_us
        };
        let served = self.deferred.partition_point(|&when| when <= served_us);
        self.deferred.drain(..served);
        served > 0
    }

    /// Schedules an update for the first vertical blank at or after
    /// `target_us` (Clutter's `clutter_frame_clock_schedule_update_later`
    /// in its fixed mode): dispatched that blank's interval of the
    /// estimate before it. A frame already scheduled for an earlier time
    /// is kept, and the target is taken up once it is presented; one due
    /// before the target is scheduled as any update.
    fn schedule_update_later(&mut self, target_us: i64, now_us: i64) {
        let next_state = match self.state {
            State::Init | State::Idle | State::ScheduledLater => State::ScheduledLater,
            State::DispatchedOne if self.want_triple_buffering() => {
                State::DispatchedOneAndScheduledLater
            }
            State::DispatchedOneAndScheduledLater => State::DispatchedOneAndScheduledLater,
            // Taken up when the frame in flight is presented, or served by
            // the update already scheduled.
            State::DispatchedOne
            | State::Scheduled
            | State::ScheduledNow
            | State::DispatchedOneAndScheduled
            | State::DispatchedOneAndScheduledNow
            | State::DispatchedTwo => return,
        };
        let next = self.calculate_next_update_time(now_us, Aim::Estimated);
        if next.presentation_time_us == 0 {
            // No blank known to count from: a refresh before the target,
            // the most an update is ever estimated at.
            let update_time_us = target_us
                .saturating_sub(self.refresh_interval_us)
                .max(now_us);
            self.next_presentation_time_us = 0;
            self.is_target_presentation_time = false;
            self.next_frame_deadline_us = 0;
            self.next_update_time_us = update_time_us;
            self.ready_time_us = Some(update_time_us);
            self.state = next_state;
            return;
        }
        if next.presentation_time_us >= target_us {
            if matches!(self.state, State::ScheduledLater) {
                self.state = State::Idle;
            } else if self.state == State::DispatchedOneAndScheduledLater {
                self.state = State::DispatchedOne;
            }
            self.schedule_update(now_us);
            return;
        }
        // A target as far ahead as a client may name -- commit-timing-v1's
        // seconds reach past what microseconds hold -- is aimed at the
        // latest time the clock can name, never past it.
        let interval_us = self.refresh_interval_us;
        let cycles =
            (target_us - next.presentation_time_us).saturating_add(interval_us - 1) / interval_us;
        let presentation_time_us = next
            .presentation_time_us
            .saturating_add(interval_us.saturating_mul(cycles));
        let estimate_us = next.presentation_time_us - next.update_time_us;
        let update_time_us = presentation_time_us - estimate_us;
        self.next_presentation_time_us = presentation_time_us;
        self.is_target_presentation_time = true;
        self.next_frame_deadline_us = presentation_time_us - self.vblank_duration_us;
        self.next_update_time_us = update_time_us;
        self.ready_time_us = Some(update_time_us);
        self.state = next_state;
    }

    fn margin_us(&self) -> i64 {
        MARGIN_CONSTANT_US + self.margin.current
    }

    fn adjust_update_duration_estimates(
        &mut self,
        update_duration_us: i64,
        dispatch_lateness_us: i64,
        now_us: i64,
    ) {
        let rate = i64::from(self.refresh_millihertz);
        // The first measurement seeds both, whatever its duration: one of
        // nought is a measurement too.
        if !self.ever_got_measurements {
            self.ever_got_measurements = true;
            self.max_update_duration_us = update_duration_us;
            self.min_update_duration_us = update_duration_us;
            return;
        }
        let delta_us = update_duration_us - self.max_update_duration_us;
        let target_margin_us = (delta_us + dispatch_lateness_us - MARGIN_CONSTANT_US)
            .max(self.margin.target)
            .min(self.refresh_interval_us / 4);
        self.margin.target = target_margin_us;
        // A fall is followed over four seconds, a rise within the margin
        // over one, a larger rise at once.
        self.max_update_duration_us += if delta_us < 0 {
            divide_rounded(delta_us * 1000, rate * 4)
        } else if delta_us < self.margin_us() {
            divide_rounded(delta_us * 1000, rate)
        } else {
            delta_us
        };
        let delta_us = update_duration_us - self.min_update_duration_us;
        self.min_update_duration_us += if delta_us > 0 {
            divide_rounded(delta_us * 1000, rate * 2)
        } else {
            divide_rounded(delta_us * 1000, rate)
        };
        let delta_us = target_margin_us - self.margin.current;
        let adjustment_us = if delta_us <= 0 {
            if now_us - self.margin.set_at < MICROSECONDS {
                return;
            }
            // Lowered over at least a minute.
            self.margin.target = 0;
            delta_us / 60
        } else if delta_us < MARGIN_CONSTANT_US {
            (delta_us / 2).max(1)
        } else {
            delta_us
        };
        if adjustment_us == 0 {
            return;
        }
        self.margin.current += adjustment_us;
        self.margin.set_at = now_us;
    }

    fn maybe_want_triple_buffering(&self) -> bool {
        !self
            .prev_presentation
            .is_some_and(|presented| presented.zero_copy)
    }

    fn want_triple_buffering(&self) -> bool {
        if !self.maybe_want_triple_buffering() {
            return false;
        }
        self.estimate_max_update_time_us()
            .is_none_or(|estimate| estimate >= self.refresh_interval_us)
    }

    fn estimate_min_update_time_us(&self) -> Option<i64> {
        self.ever_got_measurements.then(|| {
            self.min_update_duration_us + self.deadline_evasion_us + self.vblank_duration_us
        })
    }

    fn estimate_max_update_time_us(&self) -> Option<i64> {
        let maximum_us = if self.maybe_want_triple_buffering() {
            3
        } else {
            2
        } * self.refresh_interval_us;
        self.ever_got_measurements.then(|| {
            (self.max_update_duration_us
                + self.deadline_evasion_us
                + self.vblank_duration_us
                + self.margin_us())
            .clamp(0, maximum_us)
        })
    }

    fn should_update_now(
        &self,
        presented: Presented,
        next_presentation_time_us: i64,
        next_smooth_us: i64,
    ) -> bool {
        !matches!(
            self.state,
            State::DispatchedOne
                | State::DispatchedOneAndScheduled
                | State::DispatchedOneAndScheduledNow
                | State::DispatchedOneAndScheduledLater
                | State::DispatchedTwo
        ) && presented.vsync
            && next_presentation_time_us != next_smooth_us
    }

    fn calculate_next_update_time(&self, now_us: i64, aim: Aim) -> NextUpdate {
        let interval_us = self.refresh_interval_us;
        let (Some(presented), Some(max_estimate_us)) = (
            self.prev_presentation
                .filter(|presented| presented.time_us != 0 && presented.vsync),
            self.estimate_max_update_time_us(),
        ) else {
            let update_time_us = match self.last_dispatch {
                Some((time_us, lateness_us)) if time_us != 0 => time_us - lateness_us + interval_us,
                _ => now_us,
            };
            return NextUpdate {
                update_time_us,
                presentation_time_us: 0,
                is_target: false,
                deadline_us: 0,
            };
        };
        let last_us = presented.time_us;
        let next_smooth_us = match (
            self.state,
            self.next_presentation,
            self.next_next_presentation,
        ) {
            (State::DispatchedTwo, Some(next), Some(next_next)) => (next_next.target_presentation
                + interval_us)
                .max(next.target_presentation + 2 * interval_us)
                .max(last_us + 3 * interval_us),
            (
                State::DispatchedOne
                | State::DispatchedOneAndScheduled
                | State::DispatchedOneAndScheduledNow
                | State::DispatchedOneAndScheduledLater
                | State::DispatchedTwo,
                Some(next),
                _,
            ) => (next.target_presentation + interval_us).max(last_us + 2 * interval_us),
            _ => last_us + interval_us,
        };
        // The last presentation may lie several refreshes back (an idle
        // screen, or missed deadlines): the next one is the first boundary
        // after half a refresh before the smooth one, and after now. A
        // blank at this very microsecond is passing as the frame is asked
        // for, and nothing dispatched now reaches it: aimed at it, a frame
        // that changed nothing was presented at once and asked for the
        // same blank again, without end, on a clock that stood at a blank
        // (a test's clock moved to the session's deadlines, 2026-12-23;
        // one microsecond in 16,667 of a monitor's).
        let mut presentation_time_us = extrapolate_next_interval_boundary(
            last_us,
            (next_smooth_us - interval_us / 2).max(now_us.saturating_add(1)),
            interval_us,
        );
        // Ahead, the update is dispatched at once and aimed at that
        // presentation, or, where even the quickest update could no longer
        // make it -- a loop that came late to the presentation before, an
        // update slower than a refresh --, at the first on the grid it
        // can make, as the estimate's way extrapolates.
        if aim == Aim::Ahead {
            presentation_time_us = extrapolate_next_interval_boundary(
                presentation_time_us,
                now_us.saturating_add(self.estimate_min_update_time_us().unwrap_or(0)),
                interval_us,
            );
            return NextUpdate {
                update_time_us: now_us,
                presentation_time_us,
                is_target: true,
                deadline_us: presentation_time_us - self.vblank_duration_us,
            };
        }
        // After an idle period, at once for the earliest the display can
        // do.
        if aim == Aim::Estimated
            && self.should_update_now(presented, presentation_time_us, next_smooth_us)
        {
            return NextUpdate {
                update_time_us: now_us,
                presentation_time_us,
                is_target: false,
                deadline_us: presentation_time_us - self.vblank_duration_us,
            };
        }
        let mut update_time_us = presentation_time_us - max_estimate_us;
        if update_time_us < now_us {
            if let Some(min_estimate_us) = self
                .estimate_min_update_time_us()
                .filter(|_| aim != Aim::Throttled)
            {
                update_time_us = presentation_time_us - min_estimate_us;
                if update_time_us < now_us {
                    update_time_us =
                        extrapolate_next_interval_boundary(update_time_us, now_us, interval_us);
                    presentation_time_us = update_time_us + min_estimate_us;
                }
                if presentation_time_us - max_estimate_us < now_us {
                    update_time_us = now_us;
                }
            } else {
                update_time_us =
                    extrapolate_next_interval_boundary(update_time_us, now_us, interval_us);
                presentation_time_us = update_time_us + max_estimate_us;
            }
        }
        NextUpdate {
            update_time_us,
            presentation_time_us,
            is_target: true,
            deadline_us: presentation_time_us - self.vblank_duration_us,
        }
    }
}

/// What [`FrameClock::calculate_next_update_time`] decided.
#[derive(Debug, Clone, Copy)]
struct NextUpdate {
    update_time_us: i64,
    presentation_time_us: i64,
    is_target: bool,
    deadline_us: i64,
}

/// The refresh interval of an output refreshing at `refresh_millihertz`,
/// in microseconds -- (0.5 + 1e6 / rate), with the rate in hertz --, and of
/// one that reports no rate, [`FALLBACK_REFRESH_MILLIHERTZ`]'s; never
/// nought.
#[must_use]
pub fn interval_of(refresh_millihertz: u32) -> i64 {
    let refresh_millihertz = if refresh_millihertz == 0 {
        FALLBACK_REFRESH_MILLIHERTZ
    } else {
        refresh_millihertz
    };
    divide_rounded(MICROSECONDS * 1000, i64::from(refresh_millihertz)).max(1)
}

/// The first of `boundary_us + k * interval_us` (for `k >= 0`) that is not
/// before `reference_us`: Mutter's `mtk_extrapolate_next_interval_boundary`.
#[must_use]
pub fn extrapolate_next_interval_boundary(
    boundary_us: i64,
    reference_us: i64,
    interval_us: i64,
) -> i64 {
    let intervals = ((reference_us - boundary_us + interval_us - 1) / interval_us).max(0);
    boundary_us + intervals * interval_us
}

/// `numerator / denominator`, rounded to the nearest integer with halves
/// away from zero, as C's `roundf` of the quotient; `denominator` is
/// positive.
const fn divide_rounded(numerator: i64, denominator: i64) -> i64 {
    if numerator >= 0 {
        (numerator + denominator / 2) / denominator
    } else {
        -((-numerator + denominator / 2) / denominator)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Aim, FrameClock, MARGIN_CONSTANT_US, Presentation, State, Target, divide_rounded,
        extrapolate_next_interval_boundary, interval_of,
    };

    const SIXTY: u32 = 60_000;
    const INTERVAL: i64 = 16_667;

    fn flip(time_us: i64) -> Presentation {
        Presentation {
            time_us,
            vsync: true,
            ..Presentation::default()
        }
    }

    /// Dispatches, records the flip `render_us` later, and presents at the
    /// next boundary of the clock's grid after the flip; returns the
    /// target and the presentation time.
    fn run_frame(clock: &mut FrameClock, grid_us: i64, render_us: i64) -> (Target, i64) {
        let at = clock.ready_time().unwrap();
        let target = clock.dispatch(at).unwrap();
        clock.record_flip_time(at + render_us);
        let shown = extrapolate_next_interval_boundary(
            grid_us,
            at + render_us,
            clock.refresh_interval_us(),
        );
        // The backends report the end of rendering as the time KMS was
        // ready, which is what starts the measurements.
        clock.notify_presented(
            &Presentation {
                kms_ready_time_us: at + render_us,
                ..flip(shown)
            },
            shown,
        );
        (target, shown)
    }

    /// A frame through a display that waits for the buffer's fences, as
    /// KMS waits for its implicit ones: dispatched at the clock's time, its
    /// commit made `cpu_us` later, its drawing finished on the GPU `gpu_us`
    /// later, and latched at the first vertical blank of the grid from
    /// `grid_us` whose blanking period (`vblank_us`) begins after both.
    /// Told to the clock as the session tells it -- the commit as the flip,
    /// the later of the two as KMS being ready --; returns the target and
    /// the presentation time.
    fn run_fenced_frame(
        clock: &mut FrameClock,
        grid_us: i64,
        vblank_us: i64,
        cpu_us: i64,
        gpu_us: i64,
    ) -> (Target, i64) {
        let at = clock.ready_time().unwrap();
        let target = clock.dispatch(at).unwrap();
        clock.record_flip_time(at + cpu_us);
        let ready = at + cpu_us.max(gpu_us);
        let shown = extrapolate_next_interval_boundary(
            grid_us,
            ready + vblank_us,
            clock.refresh_interval_us(),
        );
        clock.notify_presented(
            &Presentation {
                kms_ready_time_us: ready,
                ..flip(shown)
            },
            shown,
        );
        (target, shown)
    }

    /// Runs `frames` frames of an animation -- each asks for the next as it
    /// is shown -- through [`run_fenced_frame`] on a grid from 0, and
    /// returns, for each after the first `settle`, its target, when it
    /// was dispatched and when it was shown.
    fn animate(
        clock: &mut FrameClock,
        frames: usize,
        settle: usize,
        (vblank_us, cpu_us, gpu_us): (i64, i64, i64),
    ) -> Vec<(Option<i64>, i64, i64)> {
        clock.schedule_update(0);
        let mut runs = Vec::new();
        for index in 0..frames {
            let at = clock.ready_time().unwrap();
            let (target, shown) = run_fenced_frame(clock, 0, vblank_us, cpu_us, gpu_us);
            if index >= settle {
                runs.push((target.presentation_time_us, at, shown));
            }
            clock.schedule_update(shown);
        }
        runs
    }

    /// One frame of a stream, in microseconds: when it was dispatched, the
    /// presentation it was aimed at, the display's blank that aim is on,
    /// the blank it was shown at, and the time its flip was said to be
    /// shown at.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Flipped {
        dispatched: i64,
        aimed: Option<i64>,
        drawn_for: Option<i64>,
        shown: i64,
        said: i64,
    }

    /// A [`Flipped`] of its times in the order of its fields.
    const fn flipped(
        dispatched_us: i64,
        aimed_us: Option<i64>,
        drawn_for_us: Option<i64>,
        shown_us: i64,
        said_us: i64,
    ) -> Flipped {
        Flipped {
            dispatched: dispatched_us,
            aimed: aimed_us,
            drawn_for: drawn_for_us,
            shown: shown_us,
            said: said_us,
        }
    }

    /// Runs `flips` through a clock at `rate` on a display that shows a
    /// frame whenever its flip comes, at any time: each frame dispatched
    /// once the clock asks for it and the frame before was shown, its flip
    /// its `late` after its dispatch -- a microsecond at the least --, and
    /// the next frame asked for as the frame is dispatched, while it is on
    /// its way, where `asked_on_its_way`, else as it is shown. Its blanks
    /// are its flips. Returns each frame.
    fn shown_as_drawn(rate: u32, flips: &[(i64, bool)]) -> Vec<Flipped> {
        let mut clock = FrameClock::new(rate, 0);
        clock.schedule_update(0);
        let mut now = 0_i64;
        let mut stream = Vec::new();
        for &(late, asked_on_its_way) in flips {
            if clock.ready_time().is_none() {
                clock.schedule_update(now);
            }
            now = now.max(clock.ready_time().unwrap());
            let dispatched_us = now;
            let target = clock.dispatch(now).unwrap();
            if asked_on_its_way {
                clock.schedule_update(now);
            }
            now += late.max(1);
            clock.record_flip_time(now);
            clock.notify_presented(
                &Presentation {
                    kms_ready_time_us: now,
                    ..flip(now)
                },
                now,
            );
            if !asked_on_its_way {
                clock.schedule_update(now);
            }
            let aimed_us = target.presentation_time_us;
            stream.push(flipped(dispatched_us, aimed_us, aimed_us, now, now));
        }
        stream
    }

    /// One frame through [`held_to_their_blanks`], times in microseconds:
    /// how long after its dispatch its drawing ends, how late after the
    /// clock's ready time it is dispatched, whether the next frame is
    /// asked for while it is on its way, how long after it is told shown
    /// the next is asked for otherwise, how far off its blank the kernel
    /// says its flip, how long after its latch the kernel tells it, how
    /// late after its point the session commits it where it is held, and
    /// the refresh rate it sets where it sets the display's mode.
    #[derive(Debug, Clone, Copy, Default)]
    struct Drawn {
        drawing_us: i64,
        dispatch_late_us: i64,
        asked_on_its_way: bool,
        idle_us: i64,
        said_off_us: i64,
        told_late_us: i64,
        commit_late_us: i64,
        mode: Option<u32>,
    }

    /// Any frame through [`held_to_their_blanks`]: drawn in up to 24
    /// refreshes at 60 Hz; dispatched in time, a little late or up to
    /// 40 ms late; the next asked for at once or after up to two seconds;
    /// its flip said up to half a millisecond off its blank either way --
    /// beyond `drm.timestamp_precision_usec`, the kernel's bound of 20 us
    /// on a timestamp read from the scanout position -- and told up to half
    /// a millisecond after its latch; committed in time, late within half
    /// a refresh at 60 Hz, or later; one in twenty setting a new mode.
    fn drawn() -> impl proptest::strategy::Strategy<Value = Drawn> {
        use proptest::prelude::{Just, Strategy, any, prop_oneof};
        (
            0_i64..400_000,
            prop_oneof![Just(0_i64), 0_i64..2_000, 0_i64..40_000],
            any::<bool>(),
            prop_oneof![Just(0_i64), 0_i64..20_000, 0_i64..2_000_000],
            -500_i64..=500,
            0_i64..=500,
            prop_oneof![Just(0_i64), 0_i64..8_000, 0_i64..40_000],
            proptest::option::weighted(
                0.05,
                proptest::sample::select(vec![
                    50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000,
                ]),
            ),
        )
            .prop_map(
                |(
                    drawing_us,
                    dispatch_late_us,
                    asked_on_its_way,
                    idle_us,
                    said_off_us,
                    told_late_us,
                    commit_late_us,
                    mode,
                )| Drawn {
                    drawing_us,
                    dispatch_late_us,
                    asked_on_its_way,
                    idle_us,
                    said_off_us,
                    told_late_us,
                    commit_late_us,
                    mode,
                },
            )
    }

    /// Runs `frames` through a clock at `rate` on a display as atomos's
    /// screens drive a monitor through KMS, its blanks `vblank_us` long on
    /// a grid through `phase_us`: one frame on its way at a time (porting
    /// record D-44 (1)), dispatched once the clock asks for it and the
    /// frame before was told shown; committed as it is drawn, or held to
    /// the point [`crate::kms::plan::hold_point`] names for the blank
    /// [`crate::kms::plan::blank_nearest`] puts its target on, where
    /// committed at once it would be taken at a latch before that blank's
    /// (roadmap M22.358) -- an atomic commit names no blank of its own, as
    /// `DRM_MODE_ATOMIC_FLAGS` holds no `DRM_MODE_PAGE_FLIP_TARGET` --;
    /// taken at the first latch after its commit; told at that latch, its
    /// time the blank's, both a little off as the kernel's timestamps and
    /// events are. A frame that sets a mode starts that mode's grid as its
    /// drawing ends and is said to have set it; the blank it was drawn for
    /// is the old mode's. Returns each frame.
    fn held_to_their_blanks(
        rate: u32,
        phase_us: i64,
        vblank_us: i64,
        frames: &[Drawn],
    ) -> Vec<Flipped> {
        let mut clock = FrameClock::new(rate, vblank_us);
        let mut rate = rate;
        let mut interval = clock.refresh_interval_us();
        let mut grid = phase_us % interval;
        clock.schedule_update(0);
        let mut now = 0_i64;
        let mut stream = Vec::new();
        for frame in frames {
            if clock.ready_time().is_none() {
                clock.schedule_update(now);
            }
            now = now.max(clock.ready_time().unwrap()) + frame.dispatch_late_us;
            let dispatched_us = now;
            let target = clock.dispatch(now).unwrap();
            if frame.asked_on_its_way {
                clock.schedule_update(now);
            }
            let drawn = now + frame.drawing_us;
            // The blank a frame is drawn for is the display's as it was
            // aimed; one that sets a mode is committed on the new mode's.
            let blank_of = |grid, interval| {
                target
                    .presentation_time_us
                    .map(|aimed| crate::kms::plan::blank_nearest(aimed, grid, interval))
            };
            let drawn_for_us = blank_of(grid, interval);
            if let Some(mode) = frame.mode {
                rate = mode;
                interval = interval_of(mode);
                grid = drawn;
            }
            let committed = blank_of(grid, interval)
                .and_then(|blank| crate::kms::plan::hold_point(blank, drawn, interval, vblank_us))
                .map_or(drawn, |point| point + frame.commit_late_us);
            let latch =
                extrapolate_next_interval_boundary(grid - vblank_us, committed + 1, interval);
            let shown_us = latch + vblank_us;
            let said_us = shown_us + frame.said_off_us;
            clock.record_flip_time(drawn);
            now = latch + frame.told_late_us;
            clock.notify_presented(
                &Presentation {
                    kms_ready_time_us: drawn,
                    refresh_millihertz: rate,
                    mode_set: frame.mode.is_some(),
                    ..flip(said_us)
                },
                now,
            );
            if !frame.asked_on_its_way {
                now += frame.idle_us;
                clock.schedule_update(now);
            }
            stream.push(flipped(
                dispatched_us,
                target.presentation_time_us,
                drawn_for_us,
                shown_us,
                said_us,
            ));
        }
        stream
    }

    /// Whether every frame of `stream` is aimed past its dispatch and past
    /// the time the flip before it was said at, and drawn for a blank
    /// after the one that flip was shown at; and, where `past_every_aim`,
    /// for a blank after every one a frame before it was drawn for.
    fn aimed_at_times_to_come(stream: &[Flipped], past_every_aim: bool) -> Result<(), String> {
        let (mut said_us, mut shown_us) = (0, 0);
        let mut drawn_for_before_us = None;
        for (index, frame) in stream.iter().enumerate() {
            if let (Some(aimed_us), Some(drawn_for_us)) = (frame.aimed, frame.drawn_for) {
                let gone = aimed_us <= frame.dispatched
                    || aimed_us <= said_us
                    || drawn_for_us <= shown_us
                    || (past_every_aim
                        && drawn_for_before_us.is_some_and(|before| drawn_for_us <= before));
                if gone {
                    return Err(format!("frame {index} aimed at a time gone: {stream:?}"));
                }
                drawn_for_before_us = drawn_for_before_us.max(Some(drawn_for_us));
            }
            (said_us, shown_us) = (frame.said, frame.shown);
        }
        Ok(())
    }

    #[test]
    fn the_frame_after_one_shown_before_its_blank_is_aimed_before_it() {
        // Requirement (FL-1): no blank has two frames drawn for it.
        // Technique: the failure of `no_frame_is_aimed_at_a_time_already_gone`
        // in its former form -- every frame aimed past the frame aimed
        // before it -- that the flakes stage met (2026-12-25; the seed a
        // stage 2 kept, beside this file, shrinks to 44 flips), at its
        // smallest, five flips, as a probe of a million cases shrank it:
        // at 60 Hz, a frame drawn in 17.2 ms raises the estimate past a
        // refresh; the next, asked for as it is shown, is aimed a refresh
        // on, and the one after it, asked for while that is on its way,
        // two refreshes on. Oracle: the clock's aims, on two displays. One
        // that shows every frame but the second a microsecond after its
        // dispatch -- any time, off the grid of blanks, which no monitor
        // does, and a refresh and more before its blank, which KMS does
        // where nothing holds it -- shows the third and the fourth before
        // their blanks, and the fifth is aimed a refresh after the
        // fourth's flip: 60,503 us, before the 66,206 the fourth was drawn
        // for.
        let flips = [
            (0, false),
            (17_204, false),
            (0, true),
            (0, false),
            (0, false),
        ];
        let early = shown_as_drawn(SIXTY, &flips);
        // A frame on a display whose blanks are its flips.
        let frame = |dispatched_us, aimed_us, shown_us| {
            flipped(dispatched_us, aimed_us, aimed_us, shown_us, shown_us)
        };
        assert_eq!(
            early,
            [
                frame(0, None, 1),
                frame(15_667, Some(16_668), 32_871),
                frame(32_871, Some(49_538), 32_872),
                frame(43_835, Some(66_206), 43_836),
                frame(43_836, Some(60_503), 43_837),
            ]
        );
        assert_eq!(aimed_at_times_to_come(&early, false), Ok(()));
        // The same frames on a display that holds each to its blank, as
        // atomos's screens do (M22.358), its blanks on a grid from nought,
        // each drawn in its flip's time, a microsecond at the least: the
        // late frame is shown a refresh after its blank, and every frame
        // after it at the blank it was aimed at, each aimed past every
        // frame before.
        let held = held_to_their_blanks(
            SIXTY,
            0,
            0,
            &flips.map(|(late_us, asked_on_its_way)| Drawn {
                drawing_us: late_us.max(1),
                asked_on_its_way,
                ..Drawn::default()
            }),
        );
        assert_eq!(
            held,
            [
                frame(0, None, INTERVAL),
                frame(2 * INTERVAL - 1001, Some(2 * INTERVAL), 3 * INTERVAL),
                frame(3 * INTERVAL, Some(4 * INTERVAL), 4 * INTERVAL),
                frame(4 * INTERVAL, Some(5 * INTERVAL), 5 * INTERVAL),
                frame(5 * INTERVAL, Some(6 * INTERVAL), 6 * INTERVAL),
            ]
        );
        assert_eq!(aimed_at_times_to_come(&held, true), Ok(()));
    }

    /// Verifies: FL-1. Technique: error guessing -- the case the clock's
    /// property of frames shown at once after their dispatch shrank to on
    /// build13 (2026-12-27, the review of block firstpassage, finding 3):
    /// the second frame drawn in 16,018 us, under a refresh at 60 Hz, unlike
    /// the 17,204 us of [`the_frame_after_one_shown_before_its_blank_is_aimed_before_it`],
    /// which raises the estimate past a refresh. Oracle: on a display that
    /// holds each frame to its blank, as atomos's screens do (M22.358),
    /// every frame aimed past every one before it
    /// ([`aimed_at_times_to_come`]).
    ///
    /// On a display that showed each frame its `late` after its dispatch,
    /// before the blank it was aimed at, the third, aimed at 65,019 us, was
    /// shown at 43,836, and the clock, measuring from that presentation,
    /// aimed the fourth at 60,503 -- before what the frame before was aimed
    /// at. A screen of the session shows no frame before its blank, so no
    /// aim goes back on one.
    #[test]
    fn frames_shown_at_once_after_their_dispatch_are_aimed_in_order() {
        let flips = [
            (0, false),
            (16_018, false),
            (0, true),
            (0, false),
            (0, false),
        ];
        let held = held_to_their_blanks(
            SIXTY,
            0,
            0,
            &flips.map(|(late_us, asked_on_its_way)| Drawn {
                drawing_us: late_us.max(1),
                asked_on_its_way,
                ..Drawn::default()
            }),
        );
        assert_eq!(aimed_at_times_to_come(&held, true), Ok(()));
    }

    #[test]
    fn a_frame_aimed_a_little_past_the_blank_the_last_was_shown_at_is_aimed_at_the_next() {
        // Requirement (FL-1): no frame is drawn for a blank already shown.
        // Technique: the case the clock's property on a display that holds
        // each frame to its blank found and proptest shrank (2026-12-25):
        // at 50 Hz on a grid from nought, a frame drawn in 14 ms -- a
        // refresh's estimate -- whose flip the kernel says 364 us after its
        // blank; after an idle while the next is dispatched at once, aimed
        // two refreshes past that said time, 364 us past a blank; the one
        // asked while it is on its way -- its aim no target, so not
        // counted -- is aimed at the same time. Oracle: the frames' aims
        // and blanks. Shown at the blank 364 us before its aim, the third
        // left the fourth aimed 364 us past the blank it was shown at:
        // drawn for that blank, and shown a refresh after it. The fourth is
        // aimed at the blank after it.
        let frames = [
            Drawn {
                dispatch_late_us: 1,
                ..Drawn::default()
            },
            Drawn {
                drawing_us: 14_000,
                idle_us: 20_165,
                said_off_us: 364,
                told_late_us: 199,
                ..Drawn::default()
            },
            Drawn {
                asked_on_its_way: true,
                ..Drawn::default()
            },
            Drawn::default(),
        ];
        let held = held_to_their_blanks(50_000, 0, 0, &frames);
        assert_eq!(
            held,
            [
                flipped(1, None, None, 20_000, 20_000),
                flipped(39_000, Some(40_000), Some(40_000), 60_000, 60_364),
                flipped(80_364, Some(100_364), Some(100_000), 100_000, 100_000),
                flipped(100_000, Some(120_000), Some(120_000), 120_000, 120_000),
            ]
        );
        assert_eq!(aimed_at_times_to_come(&held, true), Ok(()));
    }

    #[test]
    fn a_frame_aimed_before_the_refresh_rate_changed_is_aimed_at_a_blank_of_the_new_rate() {
        // Requirement (FL-1): a frame is aimed at a blank of the display it
        // is shown on, and never at the blank the last was shown at. A
        // clock whose rate changes is Mutter's case, not one atomos's
        // screens reach: a head whose mode changes is a new head with a new
        // clock (`kms::plan::carry`, the session's `lay_out`), and the
        // session passes no rate (porting record D-44 (3)); the form they
        // reach, a mode set again at one rate, is
        // `a_frame_aimed_before_its_display_set_its_mode_again_is_aimed_at_a_blank_of_the_new_phase`.
        // Technique: the case the clock's property on a display that holds
        // each frame to its blank found and proptest shrank (2026-12-25):
        // at 75 Hz with blanks of 556 us, a first frame of 40 ms -- three
        // refreshes, the estimate's bound --; the second, aimed three
        // refreshes ahead, sets the mode to 144 Hz as it is drawn and is
        // committed 3.5 ms after its point; the third was asked for while
        // the second was on its way, on the 75 Hz grid. Oracle: the
        // frames' aims and blanks. Left on the old grid, the third was
        // aimed half a 144 Hz refresh less a microsecond after the blank
        // the second was shown at -- drawn for that blank, shown at the
        // next. It is aimed at the next blank of the new grid, and shown
        // there.
        let frames = [
            Drawn {
                drawing_us: 39_999,
                ..Drawn::default()
            },
            Drawn {
                drawing_us: 29_585,
                asked_on_its_way: true,
                said_off_us: -2,
                commit_late_us: 3472,
                mode: Some(144_000),
                ..Drawn::default()
            },
            Drawn::default(),
        ];
        let held = held_to_their_blanks(75_000, 0, 556, &frames);
        assert_eq!(
            held,
            [
                flipped(0, None, None, 53_332, 53_332),
                flipped(52_776, Some(93_331), Some(93_331), 103_193, 103_191),
                flipped(102_637, Some(110_135), Some(110_137), 110_137, 110_137),
            ]
        );
        assert_eq!(aimed_at_times_to_come(&held, true), Ok(()));
    }

    #[test]
    fn a_frame_aimed_before_its_display_set_its_mode_again_is_aimed_at_a_blank_of_the_new_phase() {
        // Requirement (FL-1): a frame is aimed at a blank of the display it
        // is shown on, and never at the blank the last was shown at.
        // Technique: the form atomos's screens reach of the case above --
        // the display's mode set again at the same rate, by the first
        // frame of a configuration (D-7), which starts its blanks on a new
        // phase: at 60 Hz, a first frame of 50 ms -- three refreshes, the
        // estimate's bound --; the second, aimed three refreshes ahead,
        // sets the mode as it is drawn, the new blanks 8,333 us after the
        // old; the third was asked for while the second was on its way, on
        // the old grid. Oracle: the frames' aims and blanks. Left on the
        // old grid, the third was aimed half a refresh less half a
        // microsecond after the blank the second was shown at -- drawn for
        // that blank, shown at the next. It is aimed at the next blank of
        // the new phase, and shown there.
        let frames = [
            Drawn {
                drawing_us: 50_001,
                ..Drawn::default()
            },
            Drawn {
                drawing_us: 41_668,
                asked_on_its_way: true,
                mode: Some(SIXTY),
                ..Drawn::default()
            },
            Drawn::default(),
        ];
        let held = held_to_their_blanks(SIXTY, 0, 0, &frames);
        assert_eq!(
            held,
            [
                flipped(0, None, None, 66_668, 66_668),
                flipped(66_668, Some(116_669), Some(116_669), 125_003, 125_003),
                flipped(125_003, Some(141_670), Some(141_670), 141_670, 141_670),
            ]
        );
        assert_eq!(aimed_at_times_to_come(&held, true), Ok(()));
    }

    #[test]
    fn a_frame_aimed_at_a_time_gone_by_its_dispatch_is_aimed_anew() {
        let mut clock = FrameClock::new(60_000, 0);
        let interval = clock.refresh_interval_us();
        // Nothing aimed: nothing to move.
        clock.aim_past_the_last_flip(5_000);
        assert_eq!(clock.next_presentation_time_us, 0);
        // Aimed past now, with no flip yet: it stays.
        clock.next_presentation_time_us = 10_000;
        clock.aim_past_the_last_flip(5_000);
        assert_eq!(clock.next_presentation_time_us, 10_000);
        // Gone by its dispatch, with no flip yet: on its own grid, past now.
        clock.aim_past_the_last_flip(10_000);
        assert_eq!(clock.next_presentation_time_us, 10_000 + interval);
        // A flip since, 146 ms past the time aimed at, and a deadline: on
        // the flip's grid, past it, the deadline moved with it.
        clock.next_presentation_time_us = 20_000;
        clock.next_frame_deadline_us = 19_000;
        clock.prev_presentation = Some(super::Presented {
            time_us: 166_000,
            vsync: true,
            zero_copy: false,
        });
        clock.aim_past_the_last_flip(100_000);
        assert_eq!(clock.next_presentation_time_us, 166_000 + interval);
        assert_eq!(clock.next_frame_deadline_us, 165_000 + interval);
        // A frame still in flight aimed further: past it too.
        clock.next_presentation = Some(super::InFlight {
            target_presentation: 166_000 + 2 * interval,
            ..super::InFlight::default()
        });
        clock.next_frame_deadline_us = 0;
        clock.aim_past_the_last_flip(170_000);
        assert_eq!(clock.next_presentation_time_us, 166_000 + 3 * interval);
        assert_eq!(clock.next_frame_deadline_us, 0);
    }

    #[test]
    fn an_aim_off_the_last_flip_s_grid_is_put_on_its_nearest_blank_past_the_time_gone() {
        // Requirement (FL-1): the next presentation is the last flip's time
        // plus whole refreshes. Technique: boundary values around half a
        // refresh, on a flip synchronised to its blank, beside a frame in
        // flight and on a flip that was not; oracle: the boundary of the
        // flip's grid nearest the aim where that is still to come, the
        // first after the flip's and the frame in flight's blanks
        // otherwise, the deadline moved with it.
        let mut clock = FrameClock::new(SIXTY, 0);
        let interval = clock.refresh_interval_us();
        let shown = |vsync| super::Presented {
            time_us: 166_000,
            vsync,
            zero_copy: false,
        };
        clock.prev_presentation = Some(shown(true));
        // Up to half a refresh after the flip, the nearest boundary is the
        // blank the flip was shown at: the frame is aimed at the next. A
        // microsecond more, and the next is the nearest; a little before
        // the third, the third.
        for (aimed, nearest) in [
            (166_000 + interval / 2, 166_000 + interval),
            (166_000 + interval / 2 + 1, 166_000 + interval),
            (166_000 + 3 * interval - 364, 166_000 + 3 * interval),
        ] {
            clock.next_presentation_time_us = aimed;
            clock.next_frame_deadline_us = aimed - 1000;
            clock.aim_past_the_last_flip(166_100);
            assert_eq!(clock.next_presentation_time_us, nearest, "aimed at {aimed}");
            assert_eq!(clock.next_frame_deadline_us, nearest - 1000);
        }
        // A little after the frame in flight: at its blank, so the one
        // after.
        clock.next_presentation = Some(super::InFlight {
            target_presentation: 166_000 + 2 * interval,
            ..super::InFlight::default()
        });
        clock.next_presentation_time_us = 166_000 + 2 * interval + 364;
        clock.aim_past_the_last_flip(170_000);
        assert_eq!(clock.next_presentation_time_us, 166_000 + 3 * interval);
        // A frame in flight aimed off the grid, 364 us before a boundary:
        // that boundary is the blank it takes, held for it up to half a
        // refresh after its aim, so a frame aimed at it is aimed at the
        // next.
        clock.next_presentation = Some(super::InFlight {
            target_presentation: 166_000 + 2 * interval - 364,
            ..super::InFlight::default()
        });
        clock.next_presentation_time_us = 166_000 + 2 * interval;
        clock.aim_past_the_last_flip(170_000);
        assert_eq!(clock.next_presentation_time_us, 166_000 + 3 * interval);
        // A flip not synchronised to a blank is no grid: an aim past it
        // and past now stays where it is.
        clock.next_presentation = None;
        clock.prev_presentation = Some(shown(false));
        clock.next_presentation_time_us = 166_000 + interval / 2 + 1;
        clock.aim_past_the_last_flip(166_100);
        assert_eq!(clock.next_presentation_time_us, 166_000 + interval / 2 + 1);
    }

    #[test]
    fn a_frame_shown_ahead_of_its_time_leaves_it_to_the_next() {
        // A frame aimed two refreshes ahead, as the estimate of a slow
        // while asks, and shown at the first of them: the next frame is
        // aimed at the second, which nothing was shown at. Aimed past it,
        // every frame after would be predicted a refresh late. An
        // animation goes no step back for it: [`crate::desktop`]'s
        // transitions show no less than a frame before did.
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let (_, shown) = run_frame(&mut clock, 0, 1_000);
        clock.schedule_update(shown);
        clock.next_presentation_time_us = shown + 2 * INTERVAL;
        let (ahead, shown_ahead) = run_frame(&mut clock, 0, 1_000);
        assert_eq!(ahead.presentation_time_us, Some(shown + 2 * INTERVAL));
        assert_eq!(shown_ahead, shown + INTERVAL);
        clock.schedule_update(shown_ahead);
        let (next, _) = run_frame(&mut clock, 0, 1_000);
        assert_eq!(next.presentation_time_us, ahead.presentation_time_us);
    }

    #[test]
    fn after_an_idle_while_ending_on_a_boundary_the_next_presentation_is_the_one_after() {
        // Requirement: a frame is aimed at a blank still to come. Technique:
        // boundary value -- an update asked for exactly at a vertical blank
        // of the last presentation's grid, a refresh before it and after
        // it; oracle: the first boundary after now.
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let (_, shown) = run_frame(&mut clock, 0, 1_000);
        assert_eq!(shown, INTERVAL);
        for (now, next) in [
            (shown + 5 * INTERVAL - 1, shown + 5 * INTERVAL),
            (shown + 5 * INTERVAL, shown + 6 * INTERVAL),
            (shown + 5 * INTERVAL + 1, shown + 6 * INTERVAL),
        ] {
            let mut idle = clock.clone();
            idle.schedule_update(now);
            let target = idle.dispatch(idle.ready_time().unwrap()).unwrap();
            assert_eq!(target.presentation_time_us, Some(next), "asked at {now}");
        }
    }

    #[test]
    fn a_frame_the_gpu_draws_longer_than_the_cpu_commits_is_dispatched_for_its_drawing() {
        // The test laptop's panel and the overview's frames (laptopdelivery,
        // 2026-12-22): 60.038 Hz, a blanking period of 0.67 ms, 0.2 ms to
        // the commit and 2.62 ms of drawing on the GPU.
        let mut clock = FrameClock::new(60_038, 670);
        let interval = clock.refresh_interval_us();
        let runs = animate(&mut clock, 600, 3, (670, 200, 2620));
        for (target, at, shown) in runs {
            // Every frame is shown at the blank it was aimed at, one
            // refresh after the one before: the full rate.
            assert_eq!(target, Some(shown));
            assert_eq!(shown % interval, 0);
            // Dispatched before it by its drawing, the blank and the
            // constant margin at least: Clutter's deadline arithmetic.
            assert!(
                shown - at >= 2620 + 670 + MARGIN_CONSTANT_US,
                "dispatched {} us before its blank",
                shown - at
            );
        }
        // The estimate holds the GPU's time.
        assert!(clock.max_update_time_estimate_us().unwrap() >= 2620 + 670 + MARGIN_CONSTANT_US);
        assert_eq!(clock.max_update_duration_us, 2620);
    }

    #[test]
    fn the_interval_is_the_rounded_reciprocal_of_the_rate() {
        assert_eq!(FrameClock::new(SIXTY, 0).refresh_interval_us(), INTERVAL);
        assert_eq!(FrameClock::new(144_000, 0).refresh_interval_us(), 6944);
        assert_eq!(FrameClock::new(59_940, 0).refresh_interval_us(), 16_683);
        // An output that says no rate is drawn at 60 Hz.
        let unknown = FrameClock::new(0, 0);
        assert_eq!(unknown.refresh_millihertz(), SIXTY);
        assert_eq!(unknown.refresh_interval_us(), INTERVAL);
        // The same arithmetic, asked without a clock: a cursor plane's
        // commits are timed by it.
        assert_eq!(interval_of(SIXTY), INTERVAL);
        assert_eq!(interval_of(60_038), 16_656);
        assert_eq!(interval_of(0), INTERVAL);
        assert_eq!(interval_of(u32::MAX), 1, "never nought");
    }

    #[test]
    fn rounding_takes_halves_away_from_zero() {
        assert_eq!(divide_rounded(5, 2), 3);
        assert_eq!(divide_rounded(-5, 2), -3);
        assert_eq!(divide_rounded(4, 3), 1);
        assert_eq!(divide_rounded(-4, 3), -1);
        assert_eq!(divide_rounded(0, 7), 0);
    }

    #[test]
    fn boundaries_extrapolate_forward_and_never_back() {
        assert_eq!(extrapolate_next_interval_boundary(100, 100, 10), 100);
        assert_eq!(extrapolate_next_interval_boundary(100, 101, 10), 110);
        assert_eq!(extrapolate_next_interval_boundary(100, 110, 10), 110);
        assert_eq!(extrapolate_next_interval_boundary(100, 50, 10), 100);
    }

    #[test]
    fn the_first_update_is_dispatched_at_once() {
        let mut clock = FrameClock::new(SIXTY, 0);
        assert_eq!(clock.state(), State::Init);
        assert_eq!(clock.ready_time(), None);
        clock.schedule_update(1000);
        assert_eq!(clock.state(), State::Scheduled);
        assert_eq!(clock.ready_time(), Some(1000));
        let target = clock.dispatch(1000).unwrap();
        assert_eq!(
            target,
            Target {
                count: 0,
                presentation_time_us: None,
                is_target: false,
                deadline_us: None,
            }
        );
        assert_eq!(clock.state(), State::DispatchedOne);
        assert_eq!(clock.ready_time(), None);
    }

    #[test]
    fn a_frame_is_due_only_once_its_ready_time_has_come() {
        let mut clock = FrameClock::new(SIXTY, 0);
        assert_eq!(clock.due(100), None);
        clock.schedule_update_now(200);
        assert_eq!(clock.due(199), None);
        assert_eq!(clock.state(), State::ScheduledNow);
        assert_eq!(clock.due(200).map(|target| target.count), Some(0));
        assert_eq!(clock.due(300), None);
        // A flip recorded with nothing in flight changes nothing.
        let mut idle = FrameClock::new(SIXTY, 0);
        idle.record_flip_time(5);
        assert!(idle.next_presentation.is_none());
        assert_eq!(idle.state(), State::Init);
    }

    #[test]
    fn a_dispatch_out_of_turn_is_refused() {
        let mut clock = FrameClock::new(SIXTY, 0);
        assert_eq!(clock.dispatch(0), None);
        clock.schedule_update(10);
        clock.dispatch(10).unwrap();
        assert_eq!(clock.dispatch(20), None);
        assert_eq!(clock.state(), State::DispatchedOne);
    }

    #[test]
    fn updates_asked_during_a_flip_wait_for_it() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).unwrap();
        // Unmeasured, the estimate is unknown, so triple buffering is
        // wanted: the next update is scheduled beside the one in flight.
        clock.schedule_update(10);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        clock.schedule_update(11);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        assert_eq!(clock.state(), State::DispatchedTwo);
        // A third waits for a presentation.
        clock.schedule_update(20);
        assert_eq!(clock.state(), State::DispatchedTwo);
        clock.notify_presented(&flip(INTERVAL), INTERVAL);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        assert!(clock.ready_time().is_some());
    }

    #[test]
    fn an_update_for_now_waits_only_for_a_free_buffer() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update_now(5);
        assert_eq!(clock.state(), State::ScheduledNow);
        assert_eq!(clock.ready_time(), Some(5));
        clock.schedule_update_now(6);
        assert_eq!(clock.ready_time(), Some(5));
        clock.dispatch(5).unwrap();
        clock.schedule_update_now(7);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduledNow);
        clock.schedule_update(8);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduledNow);
        clock.dispatch(7).unwrap();
        clock.schedule_update_now(9);
        assert_eq!(clock.state(), State::DispatchedTwo);
        clock.notify_presented(&flip(INTERVAL), INTERVAL);
        // The pending update for now is scheduled for the report's time.
        assert_eq!(clock.state(), State::DispatchedOneAndScheduledNow);
        assert_eq!(clock.ready_time(), Some(INTERVAL));
    }

    #[test]
    fn a_scheduled_update_can_be_brought_forward() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.schedule_update_now(3);
        assert_eq!(clock.state(), State::ScheduledNow);
        assert_eq!(clock.ready_time(), Some(3));
        clock.dispatch(3).unwrap();
        clock.schedule_update(4);
        clock.schedule_update_now(5);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduledNow);
    }

    #[test]
    fn steady_frames_are_dispatched_before_their_vblank() {
        let mut clock = FrameClock::new(SIXTY, 500);
        clock.schedule_update(0);
        // Rendering takes 3 ms; the grid of vertical blanks starts at 0.
        let mut last = 0;
        for _ in 0..240 {
            let (_, shown) = run_frame(&mut clock, 0, 3000);
            assert!(shown > last, "presentations advance");
            last = shown;
            clock.schedule_update(shown + 100);
        }
        let ready = clock.ready_time().unwrap();
        let target = clock.dispatch(ready).unwrap();
        let presentation = target.presentation_time_us.unwrap();
        assert!(target.is_target);
        // Aimed at the next vertical blank after the last, on the grid.
        assert_eq!(presentation, last + INTERVAL);
        assert_eq!(target.deadline_us, Some(presentation - 500));
        // Dispatched late enough to be fresh and early enough for the
        // estimate: 3 ms of work, 0.5 ms of blank, the 1 ms constant.
        let slack = presentation - ready;
        assert!((4500..=6500).contains(&slack), "slack {slack}");
    }

    #[test]
    fn a_frame_after_an_idle_period_is_dispatched_at_once() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let mut last = 0;
        for _ in 0..10 {
            last = run_frame(&mut clock, 0, 1000).1;
            clock.schedule_update(last + 10);
        }
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        clock.record_flip_time(last + INTERVAL);
        last += INTERVAL;
        clock.notify_presented(&flip(last), last);
        assert_eq!(clock.state(), State::Idle);
        // Five refreshes later, input arrives: no frame waits, so the
        // update starts now and aims at the earliest boundary.
        let now = last + 5 * INTERVAL + 1234;
        clock.schedule_update(now);
        assert_eq!(clock.ready_time(), Some(now));
        let target = clock.dispatch(now).unwrap();
        assert!(!target.is_target);
        assert_eq!(target.presentation_time_us, Some(last + 6 * INTERVAL));
        // Throttled, the same request waits for the estimate.
        clock.notify_presented(&flip(last + 6 * INTERVAL), last + 6 * INTERVAL);
        clock.schedule_update_throttled(last + 6 * INTERVAL + 10);
        assert!(clock.ready_time().unwrap() > last + 6 * INTERVAL + 10);
    }

    /// A clock that drew ten frames of 1 ms on a grid from 0 and is idle:
    /// the last presentation's time.
    fn warmed(clock: &mut FrameClock) -> i64 {
        clock.schedule_update(0);
        let mut last = run_frame(clock, 0, 1000).1;
        for _ in 0..10 {
            clock.schedule_update(last + 10);
            last = run_frame(clock, 0, 1000).1;
        }
        assert_eq!(clock.state(), State::Idle);
        last
    }

    /// Verifies: R22.62. Technique: boundary. Oracle: specification.
    #[test]
    fn a_future_time_is_served_by_the_frame_presented_at_the_first_blank_at_or_after_it() {
        for (offset, blanks) in [(1, 1), (INTERVAL, 1), (INTERVAL + 1, 2), (3 * INTERVAL, 3)] {
            let mut clock = FrameClock::new(SIXTY, 0);
            let last = warmed(&mut clock);
            let target = last + offset;
            clock.add_future_time(target, last + 10);
            let presented = last + blanks * INTERVAL;
            if blanks == 1 {
                // The next blank serves it: an update as any other.
                assert_eq!(clock.state(), State::Scheduled, "{offset}");
            } else {
                assert_eq!(clock.state(), State::ScheduledLater, "{offset}");
            }
            let ready = clock.ready_time().expect("a frame scheduled");
            assert!(ready < presented && ready > presented - INTERVAL, "{ready}");
            let frame = clock.dispatch(ready).expect("the frame");
            assert_eq!(frame.presentation_time_us, Some(presented), "{offset}");
            assert!(frame.is_target);
            assert!(frame.presentation_time_us >= Some(target));
            // Served: its presentation asks for no other frame.
            assert_eq!(clock.future_times(), [0_i64; 0]);
            clock.record_flip_time(ready + 1000);
            clock.notify_presented(&flip(presented), presented);
            assert_eq!(clock.state(), State::Idle, "{offset}");
        }
    }

    /// Verifies: R22.62. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_update_asked_for_meanwhile_comes_first_and_the_future_time_after_it() {
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        let target = last + 10 * INTERVAL;
        clock.add_future_time(target, last + 10);
        assert_eq!(clock.state(), State::ScheduledLater);
        clock.schedule_update(last + 20);
        assert_eq!(clock.state(), State::Scheduled);
        let (frame, shown) = run_frame(&mut clock, 0, 1000);
        assert_eq!(frame.presentation_time_us, Some(last + INTERVAL));
        assert_eq!(shown, last + INTERVAL);
        // Presented, the future time is scheduled again.
        assert_eq!(clock.state(), State::ScheduledLater);
        assert_eq!(clock.future_times(), [target]);
        let ready = clock.ready_time().expect("a frame scheduled");
        assert_eq!(
            clock
                .dispatch(ready)
                .and_then(|frame| frame.presentation_time_us),
            Some(target)
        );
        // An update for now, asked while one is scheduled later, is one for
        // now.
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        clock.add_future_time(last + 5 * INTERVAL, last + 10);
        clock.schedule_update_now(last + 20);
        assert_eq!(clock.state(), State::ScheduledNow);
        assert_eq!(clock.ready_time(), Some(last + 20));
    }

    /// Verifies: R22.62. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_future_time_asked_while_a_frame_waits_for_its_flip_is_scheduled_once_it_is_presented() {
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        clock.schedule_update(last + 10);
        let at = clock.ready_time().expect("a frame scheduled");
        let frame = clock.dispatch(at).expect("the frame");
        assert_eq!(frame.presentation_time_us, Some(last + INTERVAL));
        assert_eq!(clock.state(), State::DispatchedOne);
        // Before the frame in flight is shown, and after it.
        clock.add_future_time(last + INTERVAL - 5, at + 10);
        clock.add_future_time(last + 4 * INTERVAL, at + 10);
        assert_eq!(clock.state(), State::DispatchedOne);
        assert_eq!(clock.ready_time(), None);
        clock.record_flip_time(at + 1000);
        clock.notify_presented(&flip(last + INTERVAL), last + INTERVAL);
        // The earlier one, which that frame's drawing did not see, asks for
        // the next frame at once; the later one waits for its own.
        assert_eq!(clock.state(), State::Scheduled);
        assert_eq!(clock.future_times(), [last + 4 * INTERVAL]);
        let (frame, shown) = run_frame(&mut clock, 0, 1000);
        assert_eq!(frame.presentation_time_us, Some(last + 2 * INTERVAL));
        assert_eq!(shown, last + 2 * INTERVAL);
        assert_eq!(clock.state(), State::ScheduledLater);
        let ready = clock.ready_time().expect("a frame scheduled");
        assert_eq!(
            clock
                .dispatch(ready)
                .and_then(|frame| frame.presentation_time_us),
            Some(last + 4 * INTERVAL)
        );
        // A normal update asked while the later one waits for a flip it
        // follows is taken up when the flip is presented.
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        clock.schedule_update(last + 10);
        let at = clock.ready_time().expect("a frame scheduled");
        clock.dispatch(at).expect("the frame");
        clock.add_future_time(last + 6 * INTERVAL, at + 10);
        clock.schedule_update(at + 20);
        clock.record_flip_time(at + 1000);
        clock.notify_presented(&flip(last + INTERVAL), last + INTERVAL);
        assert_eq!(clock.state(), State::Scheduled);
        assert_eq!(clock.future_times(), [last + 6 * INTERVAL]);
    }

    /// A clock with a frame in flight for the second blank, its first shown
    /// but not measured -- no estimate yet, so triple buffering is wanted.
    fn in_flight_unmeasured() -> FrameClock {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).expect("the first frame");
        clock.notify_presented(&flip(INTERVAL), INTERVAL);
        clock.schedule_update(INTERVAL + 10);
        let at = clock.ready_time().expect("a frame scheduled");
        clock.dispatch(at).expect("the second frame");
        assert_eq!(clock.state(), State::DispatchedOne);
        clock
    }

    /// Verifies: R22.62. Technique: state-transition. Oracle: specification
    /// -- Clutter's states for a time asked while a frame is in flight and
    /// a third buffer is wanted: the later frame is scheduled beside it,
    /// waits as one scheduled later once it is presented, gives way to an
    /// update for an earlier time the next blank serves, and to one asked
    /// for now; a time the next blank serves while one is scheduled later
    /// is an update as any other.
    #[test]
    fn a_future_time_asked_while_a_frame_is_in_flight_is_scheduled_beside_it() {
        let mut clock = in_flight_unmeasured();
        let now = 2 * INTERVAL - 1000;
        clock.add_future_time(6 * INTERVAL, now);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduledLater);
        assert!(clock.ready_time().is_some());
        // Once the frame in flight is shown, the later one waits alone.
        clock.notify_presented(&flip(2 * INTERVAL), 2 * INTERVAL);
        assert_eq!(clock.state(), State::ScheduledLater);
        assert_eq!(clock.future_times(), [6 * INTERVAL]);
        // An earlier time the frame after the one in flight serves, on a
        // clock whose frames take longer than a refresh: a blank is
        // predicted, and a third buffer still wanted.
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let mut last = run_frame(&mut clock, 0, 20_000).1;
        for _ in 0..4 {
            clock.schedule_update(last + 10);
            last = run_frame(&mut clock, 0, 20_000).1;
        }
        clock.schedule_update(last + 10);
        let at = clock.ready_time().expect("a frame scheduled");
        clock.dispatch(at).expect("the frame");
        assert_eq!(clock.state(), State::DispatchedOne);
        clock.add_future_time(at + 6 * INTERVAL, at + 10);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduledLater);
        clock.add_future_time(at + 20, at + 10);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        // An update asked for now.
        let mut clock = in_flight_unmeasured();
        clock.add_future_time(6 * INTERVAL, now);
        clock.schedule_update(now);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        // Scheduled later, then asked for a time the next blank serves.
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        clock.add_future_time(last + 3 * INTERVAL, last + 10);
        assert_eq!(clock.state(), State::ScheduledLater);
        clock.add_future_time(last + 20, last + 10);
        assert_eq!(clock.state(), State::Scheduled);
        let frame = clock
            .dispatch(clock.ready_time().expect("a frame scheduled"))
            .expect("the frame");
        assert_eq!(frame.presentation_time_us, Some(last + INTERVAL));
    }

    /// Verifies: R22.62. Technique: boundary. Oracle: specification.
    #[test]
    fn the_clock_keeps_the_earliest_future_times_once_each() {
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        let base = last + 100 * INTERVAL;
        let count = i64::try_from(super::DEFERRED_TIMES).expect("a small number");
        // Asked latest first, one twice.
        for step in (0..=count).rev() {
            clock.add_future_time(base + step, last + 10);
        }
        clock.add_future_time(base + 3, last + 10);
        let kept: Vec<i64> = (0..count).map(|step| base + step).collect();
        assert_eq!(clock.future_times(), kept);
        // Each earlier time scheduled the frame anew, for the earliest: as
        // a clock asked for it alone schedules it.
        let mut alone = FrameClock::new(SIXTY, 0);
        assert_eq!(warmed(&mut alone), last);
        alone.add_future_time(base, last + 10);
        assert_eq!(clock.state(), State::ScheduledLater);
        assert_eq!(clock.ready_time(), alone.ready_time());
        // A clock with no presentation to count from asks a refresh before.
        let mut fresh = FrameClock::new(SIXTY, 0);
        fresh.add_future_time(50_000, 0);
        assert_eq!(fresh.state(), State::ScheduledLater);
        assert_eq!(fresh.ready_time(), Some(50_000 - INTERVAL));
        let frame = fresh.dispatch(50_000 - INTERVAL).expect("the frame");
        assert_eq!(frame.presentation_time_us, None);
        // No presentation predicted, the time is served only once the
        // dispatch is at or past it: kept here, forgotten there.
        assert_eq!(fresh.future_times(), [50_000]);
        let mut soon = FrameClock::new(SIXTY, 0);
        soon.add_future_time(100, 0);
        assert_eq!(soon.ready_time(), Some(0));
        soon.dispatch(200).expect("the frame");
        assert_eq!(soon.future_times(), [0_i64; 0]);
    }

    /// Verifies: R22.62, R22.33. Technique: boundary. Oracle: specification
    /// -- the latest time a client can name, and the earliest, are asked
    /// for without the clock's arithmetic leaving its range: the frame for
    /// the latest is scheduled at the latest time the clock can name, less
    /// a refresh's estimate; a time long past is served at once, by the
    /// frame already scheduled or by an update as any other.
    #[test]
    fn a_future_time_at_either_end_of_the_clock_s_range_is_scheduled_within_it() {
        let mut clock = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut clock);
        clock.add_future_time(i64::MAX, last + 10);
        assert_eq!(clock.state(), State::ScheduledLater);
        let ready = clock.ready_time().expect("a frame scheduled");
        assert!(ready > i64::MAX - 2 * INTERVAL, "{ready}");
        let mut fresh = FrameClock::new(SIXTY, 0);
        fresh.add_future_time(i64::MAX, 0);
        assert_eq!(fresh.ready_time(), Some(i64::MAX - INTERVAL));
        // A time already past is served, as Clutter takes it: the frame
        // stays scheduled for the time still ahead.
        fresh.add_future_time(i64::MIN, 0);
        assert_eq!(fresh.ready_time(), Some(i64::MAX - INTERVAL));
        assert_eq!(fresh.future_times(), [i64::MAX]);
        let mut past = FrameClock::new(SIXTY, 0);
        let last = warmed(&mut past);
        past.add_future_time(i64::MIN, last + 10);
        assert_eq!(past.state(), State::Scheduled);
        assert_eq!(past.future_times(), [0_i64; 0]);
    }

    #[test]
    fn a_frame_asked_for_at_a_blank_aims_at_the_next() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let mut last = 0;
        for _ in 0..10 {
            last = run_frame(&mut clock, 0, 1000).1;
            clock.schedule_update(last + 10);
        }
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        clock.record_flip_time(last + INTERVAL);
        last += INTERVAL;
        clock.notify_presented(&flip(last), last);
        // Asked for at the very microsecond of a blank five refreshes on,
        // the frame is for the blank after it: the one passing now is out
        // of reach.
        let now = last + 5 * INTERVAL;
        clock.schedule_update(now);
        let target = clock.dispatch(clock.ready_time().unwrap()).unwrap();
        assert_eq!(target.presentation_time_us, Some(now + INTERVAL));
    }

    #[test]
    fn the_estimate_rises_at_once_and_falls_slowly() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        for _ in 0..30 {
            let shown = run_frame(&mut clock, 0, 2000).1;
            clock.schedule_update(shown);
        }
        let quiet = clock.max_update_time_estimate_us().unwrap();
        // One slow frame (7 ms) raises the estimate in a step.
        let shown = run_frame(&mut clock, 0, 7000).1;
        clock.schedule_update(shown);
        let raised = clock.max_update_time_estimate_us().unwrap();
        assert!(raised >= quiet + 4000, "{quiet} -> {raised}");
        // Fast frames bring it down a little each.
        let shown = run_frame(&mut clock, 0, 2000).1;
        clock.schedule_update(shown);
        let after_one = clock.max_update_time_estimate_us().unwrap();
        assert!(
            after_one < raised && after_one > raised - 200,
            "{raised} -> {after_one}"
        );
    }

    #[test]
    fn the_margin_decays_only_after_a_second() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.adjust_update_duration_estimates(1000, 0, 0);
        // A spike: the margin target jumps, the margin follows.
        clock.adjust_update_duration_estimates(4000, 0, 10);
        let raised = clock.margin.current;
        assert!(raised > 0);
        // Within the second it is held.
        clock.adjust_update_duration_estimates(1000, 0, 500_000);
        assert_eq!(clock.margin.current, raised);
        // After it, the target the spike set is let go of, and from the
        // next measurement on the margin falls by a sixtieth of the gap.
        clock.adjust_update_duration_estimates(1000, 0, 2_000_000);
        assert_eq!(clock.margin.current, raised);
        assert_eq!(clock.margin.target, 0);
        clock.adjust_update_duration_estimates(1000, 0, 3_000_000);
        assert_eq!(clock.margin.current, raised - raised / 60);
        assert_eq!(clock.margin.set_at, 3_000_000);
        // A rise the constant swallows leaves the margin alone.
        clock.margin.current = 0;
        clock.margin.target = 0;
        clock.max_update_duration_us = 1000;
        clock.adjust_update_duration_estimates(1100, 500, 3_500_000);
        assert_eq!(clock.margin.current, 0);
        // A small rise is taken half way.
        clock.margin.set_at = 0;
        clock.margin.target = 30;
        clock.margin.current = 0;
        clock.adjust_update_duration_estimates(clock.max_update_duration_us, 1030, 5_000_000);
        assert_eq!(clock.margin.current, 15);
        let before = clock.margin.current;
        clock.margin.target = 0;
        clock.adjust_update_duration_estimates(clock.max_update_duration_us, 0, 5_000_001);
        // Within the second of the last change: held.
        assert_eq!(clock.margin.current, before);
        clock.adjust_update_duration_estimates(clock.max_update_duration_us, 0, 7_000_000);
        // A gap below sixty rounds to nothing and keeps the time.
        assert_eq!(clock.margin.current, before);
        assert_eq!(clock.margin.set_at, 5_000_000);
    }

    #[test]
    fn kms_ready_time_counts_when_it_is_later_than_the_flip() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).unwrap();
        clock.record_flip_time(1000);
        clock.notify_presented(
            &Presentation {
                time_us: INTERVAL,
                vsync: true,
                kms_ready_time_us: 5000,
                ..Presentation::default()
            },
            INTERVAL,
        );
        assert_eq!(clock.max_update_duration_us, 5000);
        assert_eq!(clock.min_update_duration_us, 5000);
    }

    /// A frame through a display that shows a frame at the first vertical
    /// blank of the grid from `grid_us` after its drawing ends, and never
    /// before the presentation it was drawn for: dispatched at the clock's
    /// time, drawn in `render_us` -- a mode set first among it where
    /// `mode_set`. Returns the target and the presentation time.
    fn run_held_frame(
        clock: &mut FrameClock,
        grid_us: i64,
        render_us: i64,
        mode_set: bool,
    ) -> (Target, i64) {
        let at = clock.ready_time().unwrap();
        let target = clock.dispatch(at).unwrap();
        clock.record_flip_time(at + render_us);
        let shown = extrapolate_next_interval_boundary(
            grid_us,
            at + render_us + 1,
            clock.refresh_interval_us(),
        )
        .max(target.presentation_time_us.unwrap_or(0));
        clock.notify_presented(
            &Presentation {
                kms_ready_time_us: at + render_us,
                mode_set,
                ..flip(shown)
            },
            shown,
        );
        (target, shown)
    }

    /// Runs `renders` through [`run_held_frame`] on a grid from 0, from a
    /// microsecond on -- a drawing that ended at nought would be one whose
    /// end is unknown ([`Presentation::kms_ready_time_us`]) --, each frame
    /// asking for the next as it is shown, the first setting the display's
    /// mode where `mode_set_first`, and returns each frame's target and
    /// presentation.
    fn held_stream(
        clock: &mut FrameClock,
        renders: &[i64],
        mode_set_first: bool,
    ) -> Vec<(Option<i64>, i64)> {
        clock.schedule_update(1);
        renders
            .iter()
            .enumerate()
            .map(|(index, render)| {
                let mode_set = mode_set_first && index == 0;
                let (target, shown) = run_held_frame(clock, 0, *render, mode_set);
                clock.schedule_update(shown);
                (target.presentation_time_us, shown)
            })
            .collect()
    }

    #[test]
    fn a_costly_frame_after_frames_that_took_no_time_leaves_the_next_at_the_next_blank() {
        // Requirement (M22.358): after a frame drawn late, the next is aimed
        // at the blank after its presentation, so that a display holding
        // each frame to its blank shows a frame at every blank. Technique:
        // boundary values -- a frame of half a refresh, one and a half,
        // two and a half and four, at 60 and 144 Hz, after frames that took
        // no time on the clock, as on a clock a test holds; oracle: every
        // frame after it aimed at and shown at the blank after the one
        // before. Mutter's maximum of nought for "never measured" made the
        // costly frame the minimum too, and the frames after it were aimed
        // two refreshes past the next blank.
        for rate in [SIXTY, 144_000] {
            let interval = FrameClock::new(rate, 0).refresh_interval_us();
            for cost in [
                interval / 2,
                3 * interval / 2,
                5 * interval / 2,
                4 * interval,
            ] {
                let mut clock = FrameClock::new(rate, 0);
                let mut renders = vec![0; 10];
                renders.push(cost);
                renders.extend([0; 10]);
                let stream = held_stream(&mut clock, &renders, false);
                // The minimum rose by a share of the costly frame alone,
                // and fell back after it.
                assert!(
                    (1..=divide_rounded(cost.min(3 * interval) * 1000, i64::from(rate) * 2))
                        .contains(&clock.min_update_duration_us),
                    "{rate} mHz, {cost} us: {}",
                    clock.min_update_duration_us
                );
                let (_, late) = stream[10];
                for (index, (target, shown)) in stream[11..].iter().enumerate() {
                    let blank = late + (i64::try_from(index).unwrap() + 1) * interval;
                    assert_eq!(
                        (*target, *shown),
                        (Some(blank), blank),
                        "{rate} mHz, {cost} us: {stream:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_frame_that_set_the_mode_is_not_measured_and_every_frame_after_it_is_at_its_blank() {
        // Requirement (M22.358, D-7): the first frame of a configuration
        // sets the display's mode, and its time is the mode set's, three
        // refreshes and more. Technique: state transition from no
        // measurement; oracle: the frames after it, of 2 ms each, aimed at
        // and shown at every blank, the estimates those frames' alone.
        // Measured, the mode set seeded both estimates, and the minimum
        // aimed the frames three refreshes ahead.
        let mut clock = FrameClock::new(SIXTY, 500);
        let mut renders = vec![80_000];
        renders.extend([2000; 30]);
        let stream = held_stream(&mut clock, &renders, true);
        for pair in stream[1..].windows(2) {
            let (_, before) = pair[0];
            let (target, shown) = pair[1];
            assert_eq!(
                (target, shown),
                (Some(before + INTERVAL), before + INTERVAL),
                "{stream:?}"
            );
        }
        assert_eq!(
            (clock.max_update_duration_us, clock.min_update_duration_us),
            (2000, 2000)
        );
    }

    #[test]
    fn a_head_whose_every_frame_takes_longer_than_a_refresh_is_aimed_right_from_its_second_frame() {
        // Requirement (M22.358, its review's case): a head whose frames all
        // take 25 ms at 60 Hz -- llvmpipe, a weak GPU at 4K -- is aimed
        // right as soon as it measured one, as Mutter's clock aims it.
        // Technique: a stream of such frames from the first, after a mode
        // set and without one; oracle: from the second frame on, each
        // aimed at the blank it is shown at, two refreshes after the one
        // before -- a frame drawn while the one before is shown. A minimum
        // rising from nothing aimed each at the next blank for seconds,
        // shown a refresh late; one seeded by the mode set aimed them three
        // refreshes ahead.
        for mode_set in [false, true] {
            let mut clock = FrameClock::new(SIXTY, 500);
            let mut renders = if mode_set { vec![80_000] } else { Vec::new() };
            renders.extend([25_000; 30]);
            let stream = held_stream(&mut clock, &renders, mode_set);
            let frames = &stream[usize::from(mode_set)..];
            for pair in frames.windows(2) {
                let (_, before) = pair[0];
                let (target, shown) = pair[1];
                assert_eq!(
                    (target, shown),
                    (Some(before + 2 * INTERVAL), before + 2 * INTERVAL),
                    "mode set {mode_set}: {stream:?}"
                );
            }
        }
    }

    #[test]
    fn no_measurement_before_kms_says_when_it_was_ready() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(1000);
        clock.dispatch(1000).unwrap();
        clock.record_flip_time(2000);
        clock.notify_presented(&flip(INTERVAL), INTERVAL);
        assert_eq!(clock.max_update_time_estimate_us(), None);
        // Without a measurement, the next update follows the last dispatch
        // by a refresh.
        clock.schedule_update(INTERVAL + 1);
        assert_eq!(clock.ready_time(), Some(1000 + INTERVAL));
        // A dispatch at time zero counts as none, as in Mutter: the update
        // is then for now.
        let mut zero = FrameClock::new(SIXTY, 0);
        zero.schedule_update(0);
        zero.dispatch(0).unwrap();
        zero.notify_presented(&flip(INTERVAL), INTERVAL);
        zero.schedule_update(INTERVAL + 1);
        assert_eq!(zero.ready_time(), Some(INTERVAL + 1));
    }

    #[test]
    fn a_presentation_without_a_time_keeps_the_clock_on_dispatch_times() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(1000);
        clock.dispatch(1000).unwrap();
        clock.notify_presented(
            &Presentation {
                kms_ready_time_us: 1100,
                ..Presentation::default()
            },
            1050,
        );
        assert!(clock.max_update_time_estimate_us().is_some());
        clock.schedule_update(1060);
        assert_eq!(clock.ready_time(), Some(1000 + INTERVAL));
        let target = clock.dispatch(1000 + INTERVAL).unwrap();
        assert_eq!(target.presentation_time_us, None);
        assert_eq!(target.deadline_us, None);
    }

    /// A clock that measured ten frames of 1 ms, its last presented at
    /// the time answered, idle.
    fn rested() -> (FrameClock, i64) {
        let mut clock = FrameClock::new(SIXTY, 500);
        clock.schedule_update(0);
        for _ in 0..10 {
            let (_, shown) = run_frame(&mut clock, 0, 1000);
            clock.schedule_update(shown + 10);
        }
        let (_, shown) = run_frame(&mut clock, 0, 1000);
        assert_eq!(clock.state(), State::Idle);
        (clock, shown)
    }

    /// Verifies: FL-1, FL-2, M22.614. Technique: state transition -- an
    /// update asked ahead while a frame is in flight. Oracle: the
    /// specification of [`FrameClock::schedule_update_ahead`], held against
    /// the same clock asked by the estimate. Escape: ESC-7.
    #[test]
    fn an_update_asked_ahead_is_dispatched_as_the_frame_in_flight_is_presented() {
        let (mut clock, last) = rested();
        // A frame in flight, drawn for the next blank: an animation's
        // start frame.
        clock.schedule_update(last + 100);
        let dispatched = clock.ready_time().unwrap();
        let start = clock.dispatch(dispatched).unwrap();
        let start_us = start.presentation_time_us.unwrap();
        clock.record_flip_time(dispatched + 500);
        let mut by_estimate = clock.clone();
        by_estimate.schedule_update(dispatched + 600);
        clock.schedule_update_ahead(dispatched + 600);
        // Nothing is due while it is in flight.
        assert_eq!(clock.state(), State::DispatchedOne);
        assert_eq!(clock.ready_time(), None);
        let presented = start_us + 200;
        for asked in [&mut clock, &mut by_estimate] {
            asked.notify_presented(
                &Presentation {
                    kms_ready_time_us: dispatched + 500,
                    ..flip(start_us)
                },
                presented,
            );
        }
        // Ahead: due as the start frame is presented, aimed at the next
        // blank, its deadline that blank's.
        assert_eq!(clock.ready_time(), Some(presented));
        let ahead = clock.dispatch(presented).unwrap();
        assert_eq!(
            ahead,
            Target {
                count: ahead.count,
                presentation_time_us: Some(start_us + INTERVAL),
                is_target: true,
                deadline_us: Some(start_us + INTERVAL - 500),
            }
        );
        // By the estimate, the same frame waited until its 1 ms, the blank
        // and the margin before that blank.
        let estimated_us = by_estimate.ready_time().unwrap();
        assert!(estimated_us > presented + INTERVAL / 2, "{estimated_us}");
        assert_eq!(
            by_estimate
                .dispatch(estimated_us)
                .unwrap()
                .presentation_time_us,
            Some(start_us + INTERVAL)
        );
    }

    /// Verifies: FL-1, M22.614. Technique: state transition -- every state
    /// an update may be asked ahead in. Oracle: the specification of
    /// [`FrameClock::schedule_update_ahead`]: an update for now stays, one
    /// by the estimate is brought ahead, a first clock's update is now.
    #[test]
    fn an_update_asked_ahead_takes_the_place_of_one_by_the_estimate_and_not_of_one_for_now() {
        let (mut clock, last) = rested();
        let now = last + 50;
        clock.schedule_update(now);
        assert!(clock.ready_time().unwrap() > now + INTERVAL / 2);
        clock.schedule_update_ahead(now);
        assert_eq!(
            (clock.state(), clock.ready_time()),
            (State::Scheduled, Some(now))
        );
        let target = clock.dispatch(now).unwrap();
        assert_eq!(
            (target.presentation_time_us, target.is_target),
            (Some(last + INTERVAL), true)
        );
        // For now stays for now: no presentation chosen.
        let (mut clock, last) = rested();
        clock.schedule_update_now(last + 50);
        clock.schedule_update_ahead(last + 60);
        assert_eq!(
            (clock.state(), clock.ready_time()),
            (State::ScheduledNow, Some(last + 50))
        );
        assert_eq!(
            clock.dispatch(last + 50).unwrap().presentation_time_us,
            None
        );
        // A clock that never dispatched is asked for now, by either.
        let mut first = FrameClock::new(SIXTY, 0);
        first.schedule_update_ahead(70);
        assert_eq!(
            (first.state(), first.ready_time()),
            (State::Scheduled, Some(70))
        );
        // One whose presentation said no time keeps no grid to be ahead
        // on: ahead waits a refresh from the last dispatch, as the
        // estimate does, and draws no faster than the refresh.
        let mut timeless = FrameClock::new(SIXTY, 0);
        timeless.schedule_update(1000);
        timeless.dispatch(1000).unwrap();
        timeless.notify_presented(
            &Presentation {
                kms_ready_time_us: 1100,
                ..Presentation::default()
            },
            1050,
        );
        let mut by_estimate = timeless.clone();
        by_estimate.schedule_update(1060);
        timeless.schedule_update_ahead(1060);
        assert_eq!(by_estimate.ready_time(), Some(1000 + INTERVAL));
        assert_eq!(timeless.ready_time(), Some(1000 + INTERVAL));
    }

    /// Verifies: FL-1, M22.614. Technique: state transition -- a head
    /// whose updates take longer than a refresh, with one frame in flight
    /// and with two. Oracle: the specification: ahead, the second frame
    /// is dispatched at once for the blank after the first's; with two in
    /// flight, once a buffer is free.
    #[test]
    fn an_update_asked_ahead_on_a_triple_buffered_head_is_dispatched_once_a_buffer_is_free() {
        let mut clock = FrameClock::new(SIXTY, 500);
        let stream = held_stream(&mut clock, &[25_000; 6], false);
        let (_, last) = *stream.last().unwrap();
        assert!(clock.want_triple_buffering());
        clock.schedule_update(last + 10);
        let first = clock.dispatch(clock.ready_time().unwrap()).unwrap();
        let first_us = first.presentation_time_us.unwrap();
        // One in flight: asked by the estimate, then ahead.
        clock.schedule_update(first_us - INTERVAL);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        clock.schedule_update_ahead(first_us - INTERVAL + 5);
        assert_eq!(clock.ready_time(), Some(first_us - INTERVAL + 5));
        let second = clock.dispatch(first_us - INTERVAL + 5).unwrap();
        assert_eq!(second.presentation_time_us, Some(first_us + INTERVAL));
        // Two in flight: asked ahead, it waits for the first's
        // presentation, and is due then.
        clock.schedule_update_ahead(first_us - INTERVAL + 6);
        assert_eq!(
            (clock.state(), clock.ready_time()),
            (State::DispatchedTwo, None)
        );
        clock.notify_presented(&flip(first_us), first_us + 100);
        assert_eq!(clock.ready_time(), Some(first_us + 100));
        assert_eq!(
            clock.dispatch(first_us + 100).unwrap().presentation_time_us,
            Some(first_us + 2 * INTERVAL)
        );
    }

    /// Verifies: FL-1, M22.614. Technique: boundary values -- an update
    /// asked ahead with the next blank just within the quickest update's
    /// reach, and a microsecond past it. Oracle: the specification of
    /// [`FrameClock::schedule_update_ahead`]: a blank the quickest update
    /// can no longer reach is let go for the one after.
    #[test]
    fn an_update_asked_ahead_too_late_for_the_next_blank_is_aimed_at_the_one_after() {
        let (clock, last) = rested();
        let quickest = clock.estimate_min_update_time_us().unwrap();
        let next = last + INTERVAL;
        for (now, aimed) in [
            (next - quickest, next),
            (next - quickest + 1, next + INTERVAL),
        ] {
            let mut asked = clock.clone();
            asked.schedule_update_ahead(now);
            assert_eq!(asked.ready_time(), Some(now));
            let target = asked.dispatch(now).unwrap();
            assert_eq!(
                (target.presentation_time_us, target.deadline_us),
                (Some(aimed), Some(aimed - 500)),
                "asked at {now}"
            );
        }
    }

    /// Verifies: FL-1, M22.614. Technique: boundary values -- a head whose
    /// quickest update takes two refreshes and more, asked ahead.
    /// Oracle: the specification of [`FrameClock::schedule_update_ahead`]:
    /// the first presentation on the grid the quickest update can make,
    /// as the estimate's way extrapolates (the review of block
    /// firstpassage, finding 5: one refresh on was still out of reach).
    #[test]
    fn an_update_asked_ahead_on_a_head_slower_than_two_refreshes_is_aimed_where_it_can_be_shown() {
        let (mut clock, last) = rested();
        clock.min_update_duration_us = 2 * INTERVAL + 1000;
        let quickest = clock.estimate_min_update_time_us().unwrap();
        let now = last + 100;
        clock.schedule_update_ahead(now);
        let target = clock.dispatch(now).unwrap();
        let aimed = target.presentation_time_us.unwrap();
        assert_eq!(aimed, last + 3 * INTERVAL);
        assert!(aimed - quickest >= now, "{aimed} unreachable from {now}");
    }

    /// A passage of frames at 60 Hz, each drawn in `cost_us`, each next one
    /// asked `ahead` as the one before is drawn, or by the estimate: each
    /// frame's dispatch and the blank it was shown at, after a rest of
    /// frames that took 1 ms. A frame drawn by the deadline of the blank it
    /// was aimed at is shown there, a later one at the blank after its
    /// drawing ends, as the screens hold a frame to its blank.
    fn passage(cost_us: i64, ahead: bool) -> Vec<(i64, i64)> {
        let (mut clock, last) = rested();
        let mut now = last + 100;
        clock.schedule_update(now);
        let mut frames = Vec::new();
        for _ in 0..24 {
            now = now.max(clock.ready_time().unwrap());
            let target = clock.dispatch(now).unwrap();
            let drawn = now + cost_us;
            if ahead {
                clock.schedule_update_ahead(drawn);
            } else {
                clock.schedule_update(drawn);
            }
            let aimed = target.presentation_time_us.unwrap();
            let shown = if drawn <= aimed - 500 {
                aimed
            } else {
                extrapolate_next_interval_boundary(aimed, drawn + 500, INTERVAL)
            };
            clock.notify_presented(
                &Presentation {
                    kms_ready_time_us: drawn,
                    ..flip(shown)
                },
                shown,
            );
            frames.push((now, shown));
            now = shown;
        }
        frames
    }

    /// The blank at which a change made at `at_us` -- a client's commit, a
    /// pointer's move -- is first shown in `frames`: by the first frame
    /// dispatched at or after it.
    fn shown_after(frames: &[(i64, i64)], at_us: i64) -> i64 {
        frames
            .iter()
            .find(|(dispatched, _)| *dispatched >= at_us)
            .map(|(_, shown)| *shown)
            .unwrap()
    }

    /// Verifies: FL-1, FL-8, M22.614. Technique: boundary values -- a
    /// change made at every half millisecond across two refreshes of a
    /// passage asked ahead, its frames drawn in a fifth of a refresh and
    /// in a half. Oracle: the bound the coordinator set on the
    /// review of block firstpassage (finding 2): during a passage, a
    /// client's commit, or a pointer's move a frame carries, waits 0 or 1
    /// refresh more than by the estimate, never 2, and, while the frames
    /// make their blanks -- from the passage's ninth frame on here, the
    /// estimate risen to them --, is shown at the latest at the second
    /// blank after it is made.
    ///
    /// A frame asked ahead is dispatched as the one before it is shown, so
    /// a change made after that dispatch goes with the next frame, a
    /// refresh later than a frame dispatched by the estimate would have
    /// taken it where it came before that frame's later dispatch. The
    /// pointer's plane waits for a frame in flight (`kms::cursor::plan`,
    /// `Step::Busy`) only until its flip, after which the next frame,
    /// dispatched then, carries the move (`Step::Carried`): the frame
    /// bound is the pointer's too, by those steps, which
    /// `kms::cursor::plan`'s tests hold; this test models no plane.
    #[test]
    fn during_a_passage_asked_ahead_a_change_waits_at_most_a_refresh_more() {
        for cost in [INTERVAL / 5, INTERVAL / 2] {
            let ahead = passage(cost, true);
            let estimated = passage(cost, false);
            // Every frame of both at its blank, a refresh apart, once the
            // estimate has risen to the passage's frames.
            for frames in [&ahead[8..], &estimated[8..]] {
                assert!(
                    frames
                        .windows(2)
                        .all(|pair| pair[1].1 - pair[0].1 == INTERVAL),
                    "{frames:?}"
                );
            }
            let (from, _) = ahead[8];
            let mut waits = std::collections::BTreeSet::new();
            for at in (from..from + 2 * INTERVAL).step_by(500) {
                let next_blank = extrapolate_next_interval_boundary(ahead[8].1, at + 1, INTERVAL);
                let by_ahead = shown_after(&ahead, at);
                let by_estimate = shown_after(&estimated, at);
                assert!(
                    by_ahead <= next_blank + INTERVAL,
                    "a change at {at} shown at {by_ahead}, past the second blank after it"
                );
                waits.insert((by_ahead - by_estimate) / INTERVAL);
            }
            assert_eq!(
                waits.into_iter().collect::<Vec<_>>(),
                [0, 1],
                "cost {cost}: each change waits 0 or 1 refresh more, both seen"
            );
        }
    }

    #[test]
    fn a_new_refresh_rate_takes_effect_with_its_presentation() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).unwrap();
        clock.notify_presented(
            &Presentation {
                time_us: INTERVAL,
                vsync: true,
                refresh_millihertz: 120_000,
                ..Presentation::default()
            },
            INTERVAL,
        );
        assert_eq!(clock.refresh_interval_us(), 8333);
        // A rate of one hertz or less is not believed.
        clock.schedule_update(INTERVAL);
        clock.dispatch(INTERVAL).unwrap();
        clock.notify_presented(
            &Presentation {
                time_us: 2 * INTERVAL,
                vsync: true,
                refresh_millihertz: 1000,
                ..Presentation::default()
            },
            2 * INTERVAL,
        );
        assert_eq!(clock.refresh_interval_us(), 8333);
    }

    #[test]
    fn discarded_frames_free_their_buffer() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).unwrap();
        clock.schedule_update(1);
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        assert_eq!(clock.state(), State::DispatchedTwo);
        clock.notify_discarded(100);
        assert_eq!(clock.state(), State::DispatchedOne);
        assert!(clock.next_next_presentation.is_none());
        assert!(clock.next_presentation.is_some());
        clock.notify_discarded(200);
        assert_eq!(clock.state(), State::Idle);
        assert!(clock.next_presentation.is_none());
        // A report out of turn changes nothing.
        clock.notify_discarded(300);
        assert_eq!(clock.state(), State::Idle);
        clock.notify_presented(&flip(400), 400);
        assert_eq!(clock.state(), State::Idle);
    }

    #[test]
    fn discarding_keeps_what_was_scheduled_meanwhile() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).unwrap();
        clock.schedule_update(1);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        clock.notify_discarded(2);
        assert_eq!(clock.state(), State::Scheduled);
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        clock.schedule_update_now(3);
        clock.notify_discarded(4);
        assert_eq!(clock.state(), State::ScheduledNow);
    }

    #[test]
    fn zero_copy_frames_are_never_triple_buffered() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        clock.dispatch(0).unwrap();
        clock.record_flip_time(100);
        clock.notify_presented(
            &Presentation {
                time_us: INTERVAL,
                vsync: true,
                zero_copy: true,
                kms_ready_time_us: 200,
                ..Presentation::default()
            },
            INTERVAL,
        );
        clock.schedule_update(INTERVAL);
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        clock.schedule_update(INTERVAL + 10);
        assert_eq!(clock.state(), State::DispatchedOne);
        clock.schedule_update_now(INTERVAL + 11);
        assert_eq!(clock.state(), State::DispatchedOne);
        // Capped at two refreshes, not three.
        clock.max_update_duration_us = 10 * INTERVAL;
        assert_eq!(clock.max_update_time_estimate_us(), Some(2 * INTERVAL));
    }

    #[test]
    fn a_fast_update_is_double_buffered() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let shown = run_frame(&mut clock, 0, 1000).1;
        clock.schedule_update(shown);
        let shown = run_frame(&mut clock, 0, 1000).1;
        clock.schedule_update(shown);
        clock.dispatch(clock.ready_time().unwrap()).unwrap();
        clock.schedule_update(shown + 1);
        assert_eq!(clock.state(), State::DispatchedOne);
    }

    #[test]
    fn deadline_evasion_moves_the_dispatch_earlier() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let mut shown = 0;
        for _ in 0..30 {
            shown = run_frame(&mut clock, 0, 2000).1;
            clock.schedule_update(shown + 50);
        }
        let plain = clock.max_update_time_estimate_us().unwrap();
        clock.set_deadline_evasion(800);
        assert_eq!(clock.max_update_time_estimate_us(), Some(plain + 800));
        clock.set_deadline_evasion(-5);
        assert_eq!(clock.max_update_time_estimate_us(), Some(plain));
        assert!(shown > 0);
    }

    #[test]
    fn a_missed_estimate_falls_back_to_the_minimum() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let mut shown = 0;
        for _ in 0..20 {
            shown = run_frame(&mut clock, 0, 2000).1;
            clock.schedule_update(shown + 10);
        }
        assert!(shown > 0);
        // One frame of 12 ms raises the maximum past a refresh less 1 ms.
        let late = run_frame(&mut clock, 0, 12_000).1;
        let max = clock.max_update_time_estimate_us().unwrap();
        assert!(max > INTERVAL - 1000, "{max}");
        // Asked 1 ms after a presentation, the maximum no longer fits
        // before the next vertical blank. Unthrottled, the minimum does,
        // so the update starts now.
        let now = late + 1000;
        let mut eager = clock.clone();
        eager.schedule_update(now);
        assert_eq!(eager.ready_time(), Some(now));
        // Throttled, it aims a refresh further, as late as the maximum
        // allows.
        clock.schedule_update_throttled(now);
        let ready = clock.ready_time().unwrap();
        assert!(ready > now);
        let target = clock.dispatch(ready).unwrap();
        assert_eq!(target.presentation_time_us, Some(late + 2 * INTERVAL));
        assert_eq!(ready, late + 2 * INTERVAL - max);
    }

    #[test]
    fn a_frame_late_by_both_estimates_is_aimed_where_its_minimum_falls_and_dispatched_then() {
        // Clutter's minimum path where the blank the minimum moves a frame
        // to leaves the maximum room before it. Technique: a state set by
        // hand, estimates a refresh and a refresh less half a millisecond,
        // asked a millisecond after the last presentation; oracle: aimed
        // two refreshes on, dispatched at the minimum's time, not at once.
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let shown = run_frame(&mut clock, 0, 1000).1;
        clock.max_update_duration_us = INTERVAL;
        clock.min_update_duration_us = INTERVAL - 500;
        clock.margin.current = 0;
        clock.margin.target = 0;
        let next = clock.calculate_next_update_time(shown + 1000, Aim::Estimated);
        assert!(next.is_target);
        assert_eq!(next.presentation_time_us, shown + 2 * INTERVAL);
        assert_eq!(next.update_time_us, shown + 500 + INTERVAL);
    }

    #[test]
    fn a_frame_in_flight_moves_the_smooth_presentation_on() {
        let mut clock = FrameClock::new(SIXTY, 0);
        clock.schedule_update(0);
        let mut shown = 0;
        for _ in 0..5 {
            shown = run_frame(&mut clock, 0, 20_000).1;
            clock.schedule_update(shown);
        }
        // Slow frames: triple buffering, the second frame aims a refresh
        // past the first.
        let first = clock.dispatch(clock.ready_time().unwrap()).unwrap();
        clock.schedule_update(shown + 1);
        assert_eq!(clock.state(), State::DispatchedOneAndScheduled);
        let second = clock.dispatch(clock.ready_time().unwrap()).unwrap();
        assert!(second.presentation_time_us.unwrap() > first.presentation_time_us.unwrap());
        assert_eq!(clock.state(), State::DispatchedTwo);
        // The state machine has no third buffer.
        let estimate = clock.calculate_next_update_time(shown + 2, Aim::Estimated);
        assert!(estimate.presentation_time_us >= shown + 3 * INTERVAL);
    }

    /// The frames of shares of a thousand of a refresh at `rate`: `before`,
    /// one of `cost`, `after`, through [`held_stream`]; answers the first
    /// from the costly one on that was not aimed at and shown at the blank
    /// after the one before.
    fn after_a_costly_frame(
        rate: u32,
        before: &[i64],
        cost: i64,
        after: &[i64],
    ) -> Result<(), String> {
        let interval = FrameClock::new(rate, 0).refresh_interval_us();
        let of = |share: i64| interval * share / 1000;
        let mut renders: Vec<i64> = before.iter().map(|share| of(*share)).collect();
        renders.push(of(cost));
        renders.extend(after.iter().map(|share| of(*share)));
        let mut clock = FrameClock::new(rate, 0);
        let stream = held_stream(&mut clock, &renders, false);
        for pair in stream[before.len()..].windows(2) {
            let (_, last) = pair[0];
            let (target, shown) = pair[1];
            if (target, shown) != (Some(last + interval), last + interval) {
                return Err(format!(
                    "after {last}: aimed at {target:?}, shown at {shown}: {stream:?}"
                ));
            }
        }
        Ok(())
    }

    /// Verifies: M22.358. Technique: error guessing -- the case
    /// `after_a_costly_frame_every_blank_shows_the_frame_drawn_for_it`
    /// shrank to on build13 (2026-12-27, block firstpassage), its last frame
    /// within the property's bound and at it. Oracle: that property's.
    ///
    /// Before, the property's frames after the costly one went up to half
    /// a refresh. The costly frame, of half a refresh, rose within the
    /// margin above the frames before it and raised the maximum by a
    /// fiftieth of that (the estimate to 10,093 us at 50 Hz); seven that
    /// took nothing took it down, a two-hundredth of the maximum a frame,
    /// to 9,803; and the last, drawn in 9,820, missed its blank by 17 us:
    /// Clutter's estimate to the microsecond (D-44), a frame dearer than
    /// the estimate, as the overview's first frame after a rest was
    /// (M22.614), not a frame aimed wrong. The property's frames after the
    /// costly one go up to two fifths of a refresh, below what the estimate
    /// keeps over 40 frames that take nothing.
    #[test]
    fn cheap_frames_after_a_costly_one_and_a_long_rest_are_each_shown_at_their_blank() {
        let before = [353, 437, 0, 0, 0, 66, 174, 13, 281, 20, 58, 46];
        for last in [0, 399] {
            assert_eq!(
                after_a_costly_frame(50_000, &before, 500, &[0, 0, 0, 0, 0, 0, 0, last]),
                Ok(())
            );
        }
        // The case's own last frame, dearer than the estimate, misses.
        assert!(after_a_costly_frame(50_000, &before, 500, &[0, 0, 0, 0, 0, 0, 0, 491]).is_err());
    }

    /// Verifies: M22.358. Technique: error guessing -- the case the same
    /// property shrank to in block uiscene's search for unsteady tests
    /// (atomos-build21, 2026-12-27, round 2 of 20261227T045114Z), in 4 of 5
    /// rounds on train C's tip. Oracle: that property's.
    ///
    /// Sixteen frames that took nothing after the costly one took the
    /// estimate down, and the last, drawn in 484 thousandths of a refresh,
    /// was shown a refresh after its blank (aimed at 480,000 us, shown at
    /// 500,000): the same frame dearer than the estimate after a rest,
    /// beyond the property's two fifths, and at them none misses.
    #[test]
    fn cheap_frames_after_a_costly_one_and_sixteen_that_took_nothing_are_shown_at_their_blank() {
        let before = [391, 107, 85, 453, 429];
        let rest = [0; 16];
        for last in [0, 399] {
            let after: Vec<i64> = rest.iter().copied().chain([last]).collect();
            assert_eq!(after_a_costly_frame(50_000, &before, 500, &after), Ok(()));
        }
        let after: Vec<i64> = rest.iter().copied().chain([484]).collect();
        assert!(after_a_costly_frame(50_000, &before, 500, &after).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: FL-1, M22.614. Technique: property -- any quickest
        /// update up to three refreshes, asked ahead at any time up to
        /// three refreshes after the last presentation. Oracle: the
        /// specification of [`FrameClock::schedule_update_ahead`]: aimed
        /// after now, on the presentations' grid, where the quickest
        /// update can make it, and at the first such (the review of block
        /// firstpassage, finding 5).
        #[test]
        fn an_update_asked_ahead_is_aimed_at_the_first_blank_it_can_make(
            quickest in 0_i64..3 * INTERVAL,
            after in 1_i64..3 * INTERVAL,
        ) {
            let (mut clock, last) = rested();
            clock.min_update_duration_us = quickest;
            let reach = clock.estimate_min_update_time_us().unwrap();
            let now = last + after;
            clock.schedule_update_ahead(now);
            let aimed = clock.dispatch(now).unwrap().presentation_time_us.unwrap();
            prop_assert!(aimed > now);
            prop_assert_eq!((aimed - last) % INTERVAL, 0);
            prop_assert!(aimed - reach >= now, "{aimed} out of reach from {now}");
            prop_assert!(aimed - INTERVAL - reach < now || aimed - INTERVAL <= now);
        }
    }

    proptest! {
        // Each case runs a stream of up to sixty frames through the clock;
        // 64 streams reach every state and boundary the tier's count
        // would, at a fraction of its time.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Over any stream of render times and flips on the grid, every
        /// targeted presentation lies on the vertical-blank grid, every
        /// dispatch happens at the time the clock asked for, and
        /// presentations never repeat.
        #[test]
        fn targets_stay_on_the_vertical_blank_grid(
            renders in proptest::collection::vec(100_i64..40_000, 5..60),
            rate in proptest::sample::select(vec![60_000_u32, 120_000, 144_000]),
        ) {
            let mut clock = FrameClock::new(rate, 0);
            let interval = clock.refresh_interval_us();
            clock.schedule_update(0);
            let mut last_shown = -1;
            for render in renders {
                let at = clock.ready_time().unwrap();
                let target = clock.dispatch(at).unwrap();
                if let Some(presentation) = target.presentation_time_us {
                    prop_assert_eq!(presentation % interval, 0);
                    prop_assert!(presentation > last_shown);
                }
                clock.record_flip_time(at + render);
                let shown = extrapolate_next_interval_boundary(0, at + render, interval).max(last_shown + interval);
                clock.notify_presented(&super::Presentation { time_us: shown, vsync: true, ..super::Presentation::default() }, shown);
                prop_assert!(shown > last_shown);
                last_shown = shown;
                clock.schedule_update(shown);
                prop_assert!(clock.ready_time().is_some());
            }
        }

        /// Whatever the GPU's drawing takes, up to what one refresh holds
        /// beside the blank and the margin, an animation settles at the
        /// full rate: every frame is dispatched before its blank by its
        /// drawing, the blank and the margin, and shown at the blank it
        /// was aimed at, one refresh after the frame before.
        #[test]
        fn frames_drawn_on_the_gpu_are_shown_at_every_blank(
            rate in proptest::sample::select(vec![50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000]),
            vblank in 0_i64..900,
            cpu in 20_i64..1000,
            share in 0_i64..1000,
        ) {
            let interval = FrameClock::new(rate, 0).refresh_interval_us();
            // The GPU's time, from nothing to all one refresh leaves after
            // the blank, the margin and a millisecond of the margin's rise.
            let room = interval - vblank - 2 * MARGIN_CONSTANT_US;
            let gpu = room * share / 1000;
            let mut clock = FrameClock::new(rate, vblank);
            let runs = animate(&mut clock, 120, 3, (vblank, cpu, gpu));
            let mut last = None;
            for (target, at, shown) in runs {
                prop_assert_eq!(target, Some(shown));
                prop_assert!(shown - at >= cpu.max(gpu) + vblank + MARGIN_CONSTANT_US);
                if let Some(last) = last {
                    prop_assert_eq!(shown, last + interval);
                }
                last = Some(shown);
            }
        }

        /// However late the flips come, at any time, and whether the next
        /// update was asked for while a frame was on its way -- its
        /// presentation chosen then -- or after, every frame is aimed past
        /// its dispatch and past the last flip (FL-1). Not past every time
        /// aimed at before: where a display shows a frame before the blank
        /// it was aimed at, the next is aimed at the blank it left
        /// ([`super::a_frame_shown_ahead_of_its_time_leaves_it_to_the_next`],
        /// [`super::the_frame_after_one_shown_before_its_blank_is_aimed_before_it`]);
        /// a display that holds each frame to its blank, as atomos's
        /// screens do, never does
        /// ([`super::on_a_display_that_holds_each_frame_to_its_blank_every_frame_is_aimed_past_the_frames_before`]).
        #[test]
        fn no_frame_is_aimed_at_a_time_already_gone(
            rate in proptest::sample::select(vec![60_000_u32, 75_000, 144_000]),
            flips in proptest::collection::vec((0_i64..400_000, proptest::prelude::any::<bool>()), 2..60),
        ) {
            let stream = shown_as_drawn(rate, &flips);
            prop_assert_eq!(aimed_at_times_to_come(&stream, false), Ok(()));
        }

        /// Whatever cheap frames came before -- drawn in up to half a
        /// refresh -- and however costly one frame is, from half a refresh
        /// to five, every cheap frame after it -- drawn in up to two fifths
        /// of one, within what the estimate holds after it -- is aimed at
        /// the blank after the one before it and shown there by a display
        /// that holds each frame to its blank: a frame at every blank, none
        /// early and none late (M22.358).
        #[test]
        fn after_a_costly_frame_every_blank_shows_the_frame_drawn_for_it(
            rate in proptest::sample::select(vec![50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000]),
            before in proptest::collection::vec(0_i64..500, 1..40),
            cost in 500_i64..5000,
            after in proptest::collection::vec(0_i64..400, 2..40),
        ) {
            prop_assert_eq!(after_a_costly_frame(rate, &before, cost, &after), Ok(()));
        }

        /// Whatever each frame costs, up to five refreshes, no frame is
        /// drawn for a time already shown: each is aimed past the blank
        /// the frame before was shown at, from the presentation the display
        /// said, and a display that holds each frame to its blank shows
        /// every one later than the one before (M22.358).
        #[test]
        fn no_frame_is_drawn_for_a_time_already_shown(
            rate in proptest::sample::select(vec![50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000]),
            shares in proptest::collection::vec(0_i64..5000, 2..60),
        ) {
            // Shares of a thousand of the refresh.
            let interval = FrameClock::new(rate, 0).refresh_interval_us();
            let renders: Vec<i64> = shares.iter().map(|share| interval * share / 1000).collect();
            let mut clock = FrameClock::new(rate, 0);
            let stream = held_stream(&mut clock, &renders, false);
            for pair in stream.windows(2) {
                let (_, last) = pair[0];
                let (target, shown) = pair[1];
                prop_assert!(target.is_some_and(|target| target > last), "{stream:?}");
                prop_assert!(shown > last);
            }
        }

        /// The estimate never exceeds three refreshes and is never negative.
        #[test]
        fn the_estimate_stays_within_three_refreshes(
            durations in proptest::collection::vec(0_i64..200_000, 1..100),
        ) {
            let mut clock = FrameClock::new(60_000, 900);
            clock.ever_got_measurements = true;
            for (index, duration) in durations.into_iter().enumerate() {
                let now = i64::try_from(index).unwrap() * 700_000;
                clock.adjust_update_duration_estimates(duration.min(3 * clock.refresh_interval_us()), 0, now);
                let estimate = clock.max_update_time_estimate_us().unwrap();
                prop_assert!((0..=3 * clock.refresh_interval_us()).contains(&estimate));
            }
        }
    }

    proptest! {
        // The tier's count: the defects this property found took up to a
        // million cases to meet, and every deeper tier is to look further.
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// On a display as atomos's screens drive a monitor
        /// ([`super::held_to_their_blanks`]: one frame on its way at a
        /// time, each held to its blank) -- however long each frame is
        /// drawn, however late it is dispatched or committed, whether the
        /// next is asked for while it is on its way or after an idle
        /// while, its flip said up to half a millisecond off its blank and
        /// told up to half a millisecond after its latch, and across a
        /// change of the refresh rate --, every frame is aimed past its
        /// dispatch and past the time the last flip was said at, and drawn
        /// for a blank after the one the last frame was shown at and after
        /// every blank a frame before it was drawn for: no two frames are
        /// drawn for one blank (FL-1, roadmap M22.358).
        #[test]
        fn on_a_display_that_holds_each_frame_to_its_blank_every_frame_is_aimed_past_the_frames_before(
            rate in proptest::sample::select(vec![50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000]),
            phase in 0_i64..20_000,
            vblank in 0_i64..900,
            frames in proptest::collection::vec(drawn(), 2..60),
        ) {
            let stream = held_to_their_blanks(rate, phase, vblank, &frames);
            prop_assert_eq!(aimed_at_times_to_come(&stream, true), Ok(()));
        }
    }
}
