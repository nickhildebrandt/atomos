// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview's passage on a screen whose frames take the time a test
//! names ([`Costly`]): a first frame drawn late, a first moving frame and
//! every frame after it costing up to most of a refresh -- each blank
//! from the passage's start on shows it a refresh further, none dropped
//! (roadmap M22.358, M22.614).

use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Head, Rendered, Screen, Session};
use proptest::prelude::*;
use wayland_client::protocol::wl_seat::WlSeat;

use super::common;
use super::common::clock::Stepped;
use super::common::world::{HEIGHT, WIDTH, Window, World};
use super::{BLUE, Frame, RED, passage_alone, passage_every, progress, settled, super_alone};

/// A headless screen on a stepped clock whose drawing of a frame takes the
/// time `costs` names, frame by frame -- none once they are used up --,
/// as a GPU slower than a refresh draws: each frame is presented at the
/// first vertical blank after its drawing ends, as the headless screen
/// presents, and kept.
#[derive(Debug)]
pub(super) struct Costly {
    inner: Headless,
    clock: Stepped,
    costs: std::collections::VecDeque<i64>,
    /// When each frame drawn was presented.
    pub(super) shown: Vec<i64>,
    /// Each frame the session asked it to draw -- the overview's progress
    /// in it and the time it was drawn for -- and when it was presented,
    /// none where it changed nothing: two frames in one step of the clock,
    /// which a reading of the desktop after each step misses, are read
    /// here.
    asked: Vec<(Frame, Option<i64>)>,
}

impl Screen for Costly {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.inner.now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut atomos_compositor::desktop::Desktop,
        view: &atomos_compositor::paint::View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, atomos_compositor::session::Error> {
        let frame = Frame {
            progress: desktop.overview_progress(),
            at_us: desktop.frame_time_us(),
            lit: false,
        };
        self.clock
            .advance(self.costs.pop_front().unwrap_or_default());
        let rendered = self
            .inner
            .render(head, desktop, view, interval_us, presentation_us)?;
        let shown = match rendered {
            Rendered::Shown(at_us) => Some(at_us),
            Rendered::Flipping | Rendered::Unchanged => None,
        };
        self.shown.extend(shown);
        self.asked.push((frame, shown));
        Ok(rendered)
    }

    fn painted(&self, head: usize) -> atomos_compositor::scene::Painted {
        self.inner.painted(head)
    }

    fn is_busy(&self, head: usize) -> bool {
        self.inner.is_busy(head)
    }

    fn blank(&mut self) -> Result<(), atomos_compositor::session::Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// A world as [`with_seat`] makes it on a monitor refreshing at
/// `refresh_millihertz`, whose screen draws at `costs` ([`Costly`]) from
/// the frame after the window's first on.
pub(super) fn with_costly_screen(
    refresh_millihertz: u32,
    costs: &[i64],
) -> (World<Costly>, WlSeat, Window) {
    let (inner, clock) = common::world::stepped_headless(WIDTH, HEIGHT, refresh_millihertz);
    let screen = Costly {
        inner,
        clock: clock.clone(),
        costs: std::collections::VecDeque::new(),
        shown: Vec::new(),
        asked: Vec::new(),
    };
    let session = Session::new(screen, common::keyboard::us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, RED);
    settled(&mut world);
    world.told.take_heard();
    world.session.screen().costs = costs.iter().copied().collect();
    world.session.screen().shown.clear();
    world.session.screen().asked.clear();
    (world, seat, window)
}

/// The overview opened on a monitor refreshing at `refresh_millihertz`
/// whose first frame drawn takes `cost_us` to draw, every other none:
/// asserts that each blank from that frame's presentation on shows the
/// passage a refresh further than the blank before -- the very passage of
/// a session whose frames all came in time -- each frame shown at the
/// blank it was drawn for, none early and none late; answers each frame
/// asked and when it was presented, for the caller's own reading.
fn a_late_first_frame_s_passage(
    refresh_millihertz: u32,
    cost_us: i64,
) -> Vec<(Frame, Option<i64>)> {
    let (mut world, _seat, _window) = with_costly_screen(refresh_millihertz, &[0, cost_us]);
    let refresh_us = world.session.clock().refresh_interval_us();
    super_alone(&mut world);
    passage_alone(&mut world, 1.0, None);
    let asked = world.session.screen().asked.clone();
    let case = format!("{refresh_millihertz} mHz, {cost_us} us: {asked:?}");
    let [(start, None), (late, Some(late_shown_us)), after @ ..] = asked.as_slice() else {
        panic!("a first frame that drew nothing, then one presented: {case}");
    };
    // The first frame drawn, a refresh into the passage, was presented
    // where its drawing ended, as late as that is.
    assert_eq!(late.at_us - start.at_us, refresh_us, "{case}");
    assert!(*late_shown_us >= late.at_us, "{case}");
    // Every frame after it was drawn for the blank after the one before,
    // and shown there; only the last may change nothing, where the end
    // looks as the frame before it.
    let mut blank_us = *late_shown_us;
    for (index, (frame, shown)) in after.iter().enumerate() {
        blank_us += refresh_us;
        assert_eq!(frame.at_us, blank_us, "{case}");
        assert!(
            *shown == Some(blank_us) || (shown.is_none() && index + 1 == after.len()),
            "{case}"
        );
    }
    // So the passage the screen shows is the one of frames all in time:
    // the late frame's lateness counted out, each blank after it a refresh
    // further, to its end.
    let opening: Vec<Frame> = asked.iter().map(|(frame, _)| *frame).collect();
    assert_eq!(
        progress(&opening),
        passage_every(refresh_us, 0.0, 1.0),
        "{case}"
    );
    asked
}

#[test]
fn after_a_first_frame_drawn_late_each_blank_shows_the_passage_a_refresh_further() {
    // The passage's first frame shows its start, which the screen shows
    // already: it changes nothing. The next draws the overview anew, the
    // costliest of its frames: here in half a refresh, one and a half, two
    // and a half and four, at 60 and 144 Hz. Before roadmap M22.358 the
    // frame clock took that one frame for the minimum an update takes and
    // aimed the frames after it two refreshes past the blank the screen
    // showed them at: the overview at 0.2297 at the late frame's
    // presentation and at 0.7037 a refresh later. Technique: boundary
    // values on the test's clock; oracle: the passage of frames all in
    // time, each frame shown at the blank it was drawn for.
    for refresh_millihertz in [60_000, 144_000] {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        for cost_us in [
            refresh_us / 2,
            3 * refresh_us / 2,
            5 * refresh_us / 2,
            4 * refresh_us,
        ] {
            let asked = a_late_first_frame_s_passage(refresh_millihertz, cost_us);
            println!("{refresh_millihertz} mHz, {cost_us} us: {asked:?}");
        }
    }
}

/// The overview opened on a monitor refreshing at `refresh_millihertz`
/// after frames that took no time, as after a rest of light frames, its
/// start frame drawn -- a window drew anew as Super was pressed, as the
/// shell's captions are handed over on the laptop -- and its moving frames
/// taking `costs` to draw, one by one, none once they are used up:
/// asserts that every blank from the start frame's on shows the passage a
/// refresh further, none dropped.
fn a_passage_s_blanks(refresh_millihertz: u32, costs: &[i64]) {
    let drawing: Vec<i64> = std::iter::once(0).chain(costs.iter().copied()).collect();
    let (mut world, _seat, window) = with_costly_screen(refresh_millihertz, &drawing);
    let refresh_us = world.session.clock().refresh_interval_us();
    let buffer = world.buffer(100, 80, BLUE);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    window.surface.commit();
    // Read by the session, and no frame drawn yet: the next shows the
    // new picture and the passage's start together.
    world.connection.flush().expect("the commit sent");
    let now_us = world.now_us();
    world
        .session
        .dispatch_clients(now_us)
        .expect("the clients read");
    super_alone(&mut world);
    passage_alone(&mut world, 1.0, None);
    let asked = world.session.screen().asked.clone();
    let case = format!("{refresh_millihertz} mHz, {costs:?} us: {asked:?}");
    let [(start, Some(start_shown_us)), moving @ ..] = asked.as_slice() else {
        panic!("a start frame drawn and shown, then the passage: {case}");
    };
    assert_eq!(*start_shown_us, start.at_us, "{case}");
    // Each frame after the start was drawn for the blank after the one
    // before and shown there; only the last may change nothing, where the
    // end looks as the frame before it.
    let mut blank_us = start.at_us;
    for (index, (frame, shown)) in moving.iter().enumerate() {
        blank_us += refresh_us;
        assert_eq!(frame.at_us, blank_us, "{case}");
        assert!(
            *shown == Some(blank_us) || (shown.is_none() && index + 1 == moving.len()),
            "{case}"
        );
    }
    let opening: Vec<Frame> = asked.iter().map(|(frame, _)| *frame).collect();
    assert_eq!(
        progress(&opening),
        passage_every(refresh_us, 0.0, 1.0),
        "{case}"
    );
}

/// Verifies: FL-3, R22.53, M22.614. Technique: boundary values on the
/// test's clock -- a first moving frame costing a quarter of a refresh to
/// nine tenths of one, at 60 and 144 Hz, after a drawn start frame and
/// frames that cost nothing, as after a rest of light frames. Oracle: the
/// passage of frames all in time, each shown at the blank it was drawn
/// for. Escape: ESC-7.
///
/// The passage's start frame shows where it starts; the next draws it
/// anew, the costliest of its frames. Dispatched by the clock's estimate,
/// measured on the frames before it, it had a millisecond or two before
/// its deadline and missed its blank at any cost above that (on the test
/// laptop, 42 of 399 openings, 2026-12-26); dispatched as the start frame
/// is shown, it has the whole refresh.
#[test]
fn a_first_moving_frame_drawn_within_a_refresh_is_shown_at_the_blank_after_the_start() {
    for refresh_millihertz in [60_000, 144_000] {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        for cost_us in [
            refresh_us / 4,
            refresh_us / 2,
            3 * refresh_us / 4,
            9 * refresh_us / 10,
        ] {
            a_passage_s_blanks(refresh_millihertz, &[cost_us]);
        }
    }
}

/// Verifies: FL-3, R22.53, M22.614. Technique: boundary values on the
/// test's clock -- a passage whose first five moving frames grow dearer,
/// each above what the frames before it took, a quarter of a refresh to
/// nine tenths of one, and whose others stay at nine tenths, at 60 and
/// 144 Hz. Oracle: the passage of frames all in time,
/// each shown at the blank it was drawn for. Escape: ESC-7.
///
/// The clock's estimate takes a dearer frame's time at once only beyond
/// its margin, and rises over a second within it: frames each a little
/// dearer than the ones before missed their blanks inside the passage
/// after a rest (on the test laptop, 7 in the 40 first openings after a
/// rest, 2026-12-26); dispatched as the frame before is shown, each has
/// the whole refresh.
#[test]
fn every_moving_frame_drawn_within_a_refresh_is_shown_at_the_blank_after_the_one_before() {
    for refresh_millihertz in [60_000, 144_000] {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        let mut costs = vec![
            refresh_us / 4,
            refresh_us / 2,
            3 * refresh_us / 4,
            4 * refresh_us / 5,
        ];
        costs.resize(14, 9 * refresh_us / 10);
        a_passage_s_blanks(refresh_millihertz, &costs);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        16,
        "Each case is a session of its own; sixteen reach every rate below and costs across \
        a refresh."
    ))]

    /// Whatever the passage's frames cost below nine tenths of a refresh
    /// each, on any of the monitors' common rates, every blank from the
    /// start frame's on shows the passage a refresh further (M22.614).
    #[test]
    fn whatever_moving_frames_cost_within_a_refresh_no_blank_is_dropped(
        refresh_millihertz in proptest::sample::select(vec![50_000_u32, 60_000, 75_000, 120_000, 144_000]),
        shares in proptest::collection::vec(0_i64..900, 1..=14),
    ) {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        let costs: Vec<i64> = shares.iter().map(|share| refresh_us * share / 1000).collect();
        a_passage_s_blanks(refresh_millihertz, &costs);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        16,
        "Each case is a session of its own; sixteen reach every rate below and costs across \
        five refreshes."
    ))]

    /// Whatever the first frame drawn costs, up to five refreshes, on any
    /// of the monitors' common rates, each blank from its presentation on
    /// shows the passage a refresh further (M22.358).
    #[test]
    fn whatever_a_first_frame_costs_each_blank_after_it_shows_a_refresh_more(
        refresh_millihertz in proptest::sample::select(vec![50_000_u32, 60_000, 75_000, 120_000, 144_000]),
        share in 1_i64..5000,
    ) {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        a_late_first_frame_s_passage(refresh_millihertz, refresh_us * share / 1000);
    }
}
