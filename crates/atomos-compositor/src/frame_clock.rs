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
//! - Not ported yet: variable refresh, the passive mode, timelines,
//!   deferred update times and inhibition (`docs/desktop/ports/compositor.md`).

/// The fixed part of the margin added to the estimate of an update's
/// duration, in microseconds: Clutter's `clutter_max_render_time_constant_us`.
pub const MARGIN_CONSTANT_US: i64 = 1000;

/// The refresh rate an output that reports none is drawn at, in millihertz.
pub const FALLBACK_REFRESH_MILLIHERTZ: u32 = 60_000;

/// Microseconds in a second.
const MICROSECONDS: i64 = 1_000_000;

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
    /// One frame waits for its presentation.
    DispatchedOne,
    /// One frame waits for its presentation, and the next is scheduled.
    DispatchedOneAndScheduled,
    /// One frame waits for its presentation, and the next is scheduled for
    /// now.
    DispatchedOneAndScheduledNow,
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
    /// scheduled by the estimate already, in its stead; a presentation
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
            State::Scheduled => self.state = State::Idle,
            State::DispatchedOneAndScheduled => {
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
            State::Init | State::Idle | State::Scheduled => self.state = State::ScheduledNow,
            State::ScheduledNow | State::DispatchedOneAndScheduledNow => return,
            State::DispatchedOneAndScheduled => self.state = State::DispatchedOneAndScheduledNow,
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
            State::Idle => self.state = State::Scheduled,
            State::Scheduled
            | State::ScheduledNow
            | State::DispatchedOneAndScheduled
            | State::DispatchedOneAndScheduledNow => {
                return;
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
            State::Scheduled | State::ScheduledNow => self.state = State::DispatchedOne,
            State::DispatchedOneAndScheduled | State::DispatchedOneAndScheduledNow => {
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
        let count = self.frame_count;
        self.frame_count += 1;
        Some(Target {
            count,
            presentation_time_us: is_valid.then_some(self.next_presentation_time_us),
            is_target: self.is_target_presentation_time,
            deadline_us: (self.next_frame_deadline_us != 0).then_some(self.next_frame_deadline_us),
        })
    }

    /// Aims the frame dispatched at `now_us` past every time it can no
    /// longer be shown at: the presentation chosen when its update was
    /// scheduled may have passed by its dispatch -- the frame before it,
    /// in flight then, was presented late meanwhile, or the dispatch came
    /// late. Such a frame is aimed at the first boundary of the refresh
    /// grid of the last flip after now, the last flip and the frame still
    /// in flight, as the next presentation always is (FL-1), its deadline
    /// moved with it. A frame aimed at a time already gone would be drawn
    /// for it: 2026-12-25, on a virtio GPU drawn in software, one was
    /// aimed 13 ms after a frame presented 146 ms late, and its fade drew
    /// the handover frame whole again ([`crate::desktop`]'s transitions).
    fn aim_past_the_last_flip(&mut self, now_us: i64) {
        let aimed_us = self.next_presentation_time_us;
        if aimed_us == 0 {
            return;
        }
        let flipped_us = self
            .prev_presentation
            .map_or(0, |presented| presented.time_us);
        let in_flight_us = self
            .next_presentation
            .map_or(0, |frame| frame.target_presentation);
        let gone_us = now_us.max(flipped_us).max(in_flight_us);
        if aimed_us > gone_us {
            return;
        }
        let grid_us = if flipped_us > 0 { flipped_us } else { aimed_us };
        let moved_us = extrapolate_next_interval_boundary(
            grid_us,
            gone_us.saturating_add(1),
            self.refresh_interval_us,
        );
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
            State::Init | State::Idle | State::Scheduled | State::ScheduledNow => return,
            State::DispatchedOne => State::Idle,
            State::DispatchedOneAndScheduled => State::Scheduled,
            State::DispatchedOneAndScheduledNow => State::ScheduledNow,
            State::DispatchedTwo => State::DispatchedOne,
        };
        self.maybe_reschedule_update(now_us);
    }

    fn maybe_reschedule_update(&mut self, now_us: i64) {
        match std::mem::replace(&mut self.reschedule, Reschedule::No) {
            Reschedule::No => {}
            Reschedule::Scheduled => self.schedule_update(now_us),
            Reschedule::Ahead => self.schedule_update_ahead(now_us),
            Reschedule::Now => self.schedule_update_now(now_us),
        }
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

    /// Runs `renders` through [`run_held_frame`] on a grid from 0, each
    /// frame asking for the next as it is shown, the first setting the
    /// display's mode where `mode_set_first`, and returns each frame's
    /// target and presentation. The first is asked a microsecond after the
    /// grid's start: a time of 0 is "none" to the clock, as to Mutter's (a
    /// fence's time not known), and no monotonic clock a session runs on
    /// reads it -- a first frame drawn in no time at 0 went unmeasured
    /// (2026-12-27, the review of block firstpassage).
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

    /// A stream of frames at `rate`: each dispatched when the clock asks,
    /// its next update asked while it is in flight or once it is shown,
    /// and shown `late` after its dispatch -- or at the blank it was aimed
    /// at, where that is later: no screen of the session shows a frame
    /// before the blank it was drawn for (the porting record's D-44 (2)).
    /// Answers the first frame aimed at a time already gone -- not past its
    /// dispatch, the last flip or the frame aimed before it --: where it
    /// was aimed, and the latest of those three.
    fn aims_over(rate: u32, flips: &[(i64, bool)]) -> Option<(i64, i64)> {
        let mut clock = FrameClock::new(rate, 0);
        clock.schedule_update(0);
        let (mut now, mut flipped, mut aimed) = (0_i64, 0_i64, i64::MIN);
        let mut aims = Vec::new();
        for &(late, asked_in_flight) in flips {
            now = now.max(clock.ready_time().unwrap());
            let target = clock.dispatch(now).unwrap();
            if let Some(presentation) = target.presentation_time_us {
                aims.push((presentation, now.max(flipped).max(aimed)));
                aimed = presentation;
            }
            if asked_in_flight {
                clock.schedule_update(now);
            }
            now = (now + late.max(1)).max(target.presentation_time_us.unwrap_or(i64::MIN));
            clock.record_flip_time(now);
            clock.notify_presented(
                &Presentation {
                    time_us: now,
                    vsync: true,
                    kms_ready_time_us: now,
                    ..Presentation::default()
                },
                now,
            );
            flipped = now;
            if !asked_in_flight {
                clock.schedule_update(now);
            }
        }
        aims.into_iter().find(|&(aimed, gone)| aimed <= gone)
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
    /// shrank to on build13 (2026-12-27), its last frame within the
    /// property's bound and at it. Oracle: that property's.
    ///
    /// Before, the property's frames after the costly one went up to half
    /// a refresh. The costly frame, of half a refresh, rose within the
    /// margin above the frames before it and raised the maximum by a
    /// fiftieth of that (the estimate to 10,093 us at 50 Hz); seven that
    /// took nothing took it down, a two-hundredth of the maximum a frame,
    /// to 9,803; and the last, drawn in 9,820, missed its blank by 17 us --
    /// on the base 3328527408 as on the change, Clutter's estimate to the
    /// microsecond (D-44): a frame dearer than the estimate, as the
    /// overview's first frame after a rest was (M22.614), not a frame
    /// aimed wrong. The property's frames after the costly one go up to
    /// two fifths of a refresh, below what the estimate keeps over 40
    /// frames that take nothing.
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

    /// Verifies: FL-1, M22.358. Technique: error guessing -- the case
    /// `no_frame_is_drawn_for_a_time_already_shown` shrank to on build13
    /// (2026-12-27): two frames drawn in no time from the stream's start.
    /// Oracle: that property's own: each frame after the first aimed past
    /// the blank the one before was shown at.
    ///
    /// Asked at the time 0, the first frame's drawing ended at 0, which
    /// the clock takes for "none": it went unmeasured, and the second
    /// frame was aimed at nothing. The base 3328527408 did the same; no
    /// clock a session runs on reads 0, and the streams start after it.
    #[test]
    fn frames_drawn_in_no_time_from_the_stream_s_start_are_each_aimed() {
        for rate in [50_000, SIXTY] {
            let mut clock = FrameClock::new(rate, 0);
            let stream = held_stream(&mut clock, &[0, 0, 0], false);
            for pair in stream.windows(2) {
                let (_, last) = pair[0];
                let (target, _) = pair[1];
                assert!(target.is_some_and(|target| target > last), "{stream:?}");
            }
        }
    }

    /// Verifies: FL-1. Technique: error guessing -- the case the property
    /// below shrank to on build13 (2026-12-27, the review of block
    /// firstpassage, finding 3): frames shown at once after their dispatch.
    /// Oracle: [`aims_over`]'s order.
    ///
    /// Before, the property showed each frame `late` after its dispatch
    /// even where that was before the blank it was aimed at: the third,
    /// aimed at 65,019 us, was shown at 43,836, and the clock, measuring
    /// from that presentation, aimed the fourth at 60,503 -- after what the
    /// screen showed, before what the frame before was aimed at. The base
    /// 3328527408 did the same, step for step; a screen of the session
    /// shows no frame before its blank, so no aim goes back on one.
    #[test]
    fn frames_shown_at_once_after_their_dispatch_are_aimed_in_order() {
        assert_eq!(
            aims_over(
                60_000,
                &[
                    (0, false),
                    (16_018, false),
                    (0, true),
                    (0, false),
                    (0, false)
                ]
            ),
            None
        );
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

        /// However late the flips come, and whether the next update was
        /// asked for while a frame was in flight -- its presentation chosen
        /// then -- or after, every frame is aimed past its dispatch, past
        /// the last flip and past the frame aimed before it (FL-1).
        #[test]
        fn no_frame_is_aimed_at_a_time_already_gone(
            rate in proptest::sample::select(vec![60_000_u32, 75_000, 144_000]),
            flips in proptest::collection::vec((0_i64..400_000, proptest::prelude::any::<bool>()), 2..60),
        ) {
            prop_assert_eq!(aims_over(rate, &flips), None);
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
}
