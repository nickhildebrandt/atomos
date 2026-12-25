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

/// An update asked for while no buffer was free, made once one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reschedule {
    /// None asked.
    No,
    /// An update at the estimated time.
    Scheduled,
    /// An update for now.
    Now,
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
        self.schedule(now_us, false);
    }

    /// Schedules an update at the time the estimate gives, never at once:
    /// for work that would otherwise be dispatched over and over within
    /// one refresh.
    pub fn schedule_update_throttled(&mut self, now_us: i64) {
        self.schedule(now_us, true);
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

    fn schedule(&mut self, now_us: i64, throttle: bool) {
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
                if self.reschedule == Reschedule::No {
                    self.reschedule = Reschedule::Scheduled;
                }
                return;
            }
        }
        let next = self.calculate_next_update_time(now_us, throttle);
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
        let next = self.calculate_next_update_time(now_us, false);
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

    fn calculate_next_update_time(&self, now_us: i64, throttle: bool) -> NextUpdate {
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
        if !throttle && self.should_update_now(presented, presentation_time_us, next_smooth_us) {
            return NextUpdate {
                update_time_us: now_us,
                presentation_time_us,
                is_target: false,
                deadline_us: presentation_time_us - self.vblank_duration_us,
            };
        }
        let mut update_time_us = presentation_time_us - max_estimate_us;
        if update_time_us < now_us {
            if let Some(min_estimate_us) = self.estimate_min_update_time_us().filter(|_| !throttle)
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
        FrameClock, MARGIN_CONSTANT_US, Presentation, State, Target, divide_rounded,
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

    /// Runs `renders` through [`run_held_frame`] on a grid from 0, each
    /// frame asking for the next as it is shown, the first setting the
    /// display's mode where `mode_set_first`, and returns each frame's
    /// target and presentation.
    /// How many frames of `renders`, run by [`held_stream`] on a clock from
    /// nought, the clock aims at no time: those dispatched before it
    /// measured a frame. The first is (it has measured nothing, as Mutter's
    /// clock); and where that frame cost nothing, its presentation's KMS
    /// time is the clock's nought too, which a presentation says where it
    /// knows none, and it is no measurement: the second frame, dispatched
    /// before the next presentation, is aimed at no time either. On a
    /// screen no frame is dispatched at the monotonic clock's nought.
    fn frames_before_a_measurement(renders: &[i64]) -> usize {
        if renders.first() == Some(&0) { 2 } else { 1 }.min(renders.len())
    }

    fn held_stream(
        clock: &mut FrameClock,
        renders: &[i64],
        mode_set_first: bool,
    ) -> Vec<(Option<i64>, i64)> {
        clock.schedule_update(0);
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
    fn two_frames_that_cost_nothing_from_the_clock_s_nought_are_aimed_at_no_time_then_the_next_is()
    {
        // The case QA's flake rounds found on 2026-12-25 (cc cdf250d9...,
        // rate 50000, shares [0, 0]): the first frame dispatched and ready
        // at the clock's nought, which a presentation says for a KMS time
        // it does not know, so that its presentation measured nothing, and
        // the second frame was aimed at no time either. The third is aimed
        // past the second's blank.
        let mut clock = FrameClock::new(50_000, 0);
        let stream = held_stream(&mut clock, &[0, 0, 0], false);
        assert_eq!(frames_before_a_measurement(&[0, 0, 0]), 2);
        assert_eq!(
            stream,
            [(None, 20_000), (None, 40_000), (Some(60_000), 60_000)]
        );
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
        let next = clock.calculate_next_update_time(shown + 1000, false);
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
        let estimate = clock.calculate_next_update_time(shown + 2, false);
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
        /// then -- or after, every frame is aimed past its dispatch and
        /// past the last flip (FL-1). Not past every time aimed at before:
        /// a frame shown ahead of its own leaves that blank to the next
        /// ([`super::a_frame_shown_ahead_of_its_time_leaves_it_to_the_next`]).
        #[test]
        fn no_frame_is_aimed_at_a_time_already_gone(
            rate in proptest::sample::select(vec![60_000_u32, 75_000, 144_000]),
            flips in proptest::collection::vec((0_i64..400_000, proptest::prelude::any::<bool>()), 2..60),
        ) {
            let mut clock = FrameClock::new(rate, 0);
            clock.schedule_update(0);
            let (mut now, mut flipped) = (0_i64, 0_i64);
            for (late, asked_in_flight) in flips {
                if clock.ready_time().is_none() {
                    clock.schedule_update(now);
                }
                now = now.max(clock.ready_time().unwrap());
                let target = clock.dispatch(now).unwrap();
                if let Some(presentation) = target.presentation_time_us {
                    prop_assert!(presentation > now);
                    prop_assert!(presentation > flipped);
                }
                if asked_in_flight {
                    clock.schedule_update(now);
                }
                now += late.max(1);
                clock.record_flip_time(now);
                clock.notify_presented(
                    &super::Presentation { time_us: now, vsync: true, kms_ready_time_us: now, ..super::Presentation::default() },
                    now,
                );
                flipped = now;
                if !asked_in_flight {
                    clock.schedule_update(now);
                }
            }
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
        /// drawn for a time already shown: each frame aimed at a time is
        /// aimed past the blank the frame before was shown at, from the
        /// presentation the display said, and a display that holds each
        /// frame to its blank shows every one later than the one before
        /// (M22.358). A frame dispatched before the clock measured any is
        /// aimed at no time ([`frames_before_a_measurement`]); every frame
        /// from the first aimed at one is aimed.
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
            let unaimed = frames_before_a_measurement(&renders);
            prop_assert!(
                stream.iter().take(unaimed).all(|(target, _)| target.is_none()),
                "{stream:?}"
            );
            for pair in stream.windows(2) {
                let (_, last) = pair[0];
                prop_assert!(pair[1].1 > last, "{stream:?}");
            }
            for pair in stream[unaimed.max(1) - 1..].windows(2) {
                let (_, last) = pair[0];
                let (target, _) = pair[1];
                prop_assert!(target.is_some_and(|target| target > last), "{stream:?}");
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
