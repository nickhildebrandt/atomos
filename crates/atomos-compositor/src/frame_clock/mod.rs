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

    /// The estimate of an update's longest duration alone, in microseconds:
    /// from its dispatch to its commit made and its drawing finished on the
    /// GPU, as measured -- the frame's own part of
    /// [`FrameClock::max_update_time_estimate_us`], without the blank, the
    /// evasion and the margin. A frame dispatched at
    /// [`FrameClock::ready_time`] is to be ready this long after it, before
    /// its latch. Unclamped, unlike the whole estimate: a frame measured past
    /// the clamp is ready after its latch, and no cursor move is left to it
    /// (decision 0289). `None` before the first measurement.
    #[must_use]
    pub const fn max_update_duration_us(&self) -> Option<i64> {
        if self.ever_got_measurements {
            Some(self.max_update_duration_us)
        } else {
            None
        }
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
mod tests;
