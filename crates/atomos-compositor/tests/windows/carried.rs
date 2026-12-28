// SPDX-License-Identifier: GPL-3.0-or-later

//! A pointer moved while frames are drawn at the refresh -- the overview's
//! passage, asked ahead at each flip, and a client drawing a frame at each
//! of its callbacks, as a view scrolled does, asked by the estimate --, on
//! a screen of one head whose cursor plane shows the pointer, on the
//! test's clock ([`Planed`]): the blanks at which no new frame was shown,
//! by the frame records, and each move's time from its input to the
//! screen (block cursorcarry, decision 0289's amendment of 2026-12-28).
//!
//! The session is the real one; the plane's decisions are
//! `kms::cursor::plan`'s -- its step, and when the head's next frame is
//! ready (`frame_time`) -- and the frame's hold `kms::plan`'s, called as
//! the KMS screen calls them; what the device does is the screen's here: a
//! commit is taken at the first latch after it -- the start of a blank --,
//! and the CRTC takes no other until that blank's flip.

use std::collections::VecDeque;
use std::rc::Rc;

use atomos_compositor::desktop::Desktop;
use atomos_compositor::frame_clock::{MARGIN_CONSTANT_US, extrapolate_next_interval_boundary};
use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::kms::cursor::plan::{self as plane, Image, State, Step};
use atomos_compositor::kms::plan::hold_point;
use atomos_compositor::paint::View;
use atomos_compositor::session::{Drawing, Error, Flip, Head, Rendered, Screen, Session};
use atomos_display_scale::Scale;
use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_FRAME_RECORDS;
use atomos_monotonic::Now;

use super::common;
use super::common::clock::Stepped;
use super::common::world::{HEIGHT, WIDTH, Window, World};
use super::{BLUE, GREEN, RED, super_alone};

/// The head's vertical blank, in microseconds: a laptop panel's, about.
const VBLANK_US: i64 = 500;

/// The head's refresh, at 60 Hz, in microseconds.
const INTERVAL_US: i64 = 16_667;

/// The image the plane's buffers hold.
const IMAGE: Image = Image {
    texture: 1,
    revision: 1,
    size: (64, 64),
    hotspot: (0, 0),
};

/// A frame held for its blank: when it is committed, and the latch it is
/// for.
#[derive(Debug, Clone, Copy)]
struct HeldFrame {
    at_us: i64,
    latch_us: i64,
}

/// A headless screen of one head on a stepped clock, refreshing at 60 Hz
/// with blanks of [`VBLANK_US`], whose cursor plane shows the pointer, as
/// the KMS screen drives one: a frame's drawing takes `cost_us`; the frame
/// is committed as it is drawn, or held for a later blank ([`hold_point`]),
/// carrying the plane's move; a move is committed alone where the plane's
/// [`State::step`] says so, left to a frame held for the latch ahead or
/// to the next frame where the session says it is ready before the latch.
/// A commit is latched at the first latch after it and shown at that
/// blank's flip, which the test reads when the clock reaches it
/// ([`Planed::next_flip`]); until then the CRTC is busy.
#[derive(Debug)]
struct Planed {
    inner: Headless,
    clock: Stepped,
    epoch_us: i64,
    cost_us: i64,
    plane: State,
    numbered: u64,
    /// The frame committed and not yet shown: its commit's number and the
    /// blank it shows at.
    frame: Option<(u64, i64)>,
    /// The plane's own commit not yet shown, likewise.
    plane_flip: Option<(u64, i64)>,
    held: Option<HeldFrame>,
    moves: i32,
    /// The blanks a new frame was shown at.
    shown: Vec<i64>,
    /// What the plane was told to do at each of its turns.
    steps: Vec<Step>,
    /// Each move shown, from its input to the screen.
    to_screen: Vec<i64>,
    /// The moves committed alone after they were left to a frame, not
    /// yet taken by the session: their head and their lead to the latch.
    leads: Vec<(usize, i64)>,
}

impl Planed {
    /// The first blank whose latch comes after a commit at `commit_us`.
    fn blank_after(&self, commit_us: i64) -> i64 {
        extrapolate_next_interval_boundary(self.epoch_us, commit_us + VBLANK_US + 1, INTERVAL_US)
    }

    /// The last blank at or before `now_us`, as the CRTC says it.
    fn last_blank(&self, now_us: i64) -> i64 {
        extrapolate_next_interval_boundary(self.epoch_us, now_us - INTERVAL_US + 1, INTERVAL_US)
    }

    /// When the next flip completes, where a commit waits for one.
    fn next_flip(&self) -> Option<i64> {
        [self.frame, self.plane_flip]
            .into_iter()
            .flatten()
            .map(|(_, at)| at)
            .min()
    }

    /// The frame committed at `now_us`, carrying the plane where it is to
    /// change.
    fn commit_frame(&mut self, now_us: i64) {
        self.numbered += 1;
        let (target, _) = self.plane.target(Some(IMAGE));
        if target != self.plane.committed() {
            self.plane.commit(target, self.numbered, now_us);
        }
        self.frame = Some((self.numbered, self.blank_after(now_us)));
    }

    /// The commit numbered `number` shown at `at_us`: a move it carried
    /// measured.
    fn latched(&mut self, number: u64, at_us: i64) {
        let now = self.clock.now();
        let measured =
            self.plane
                .latched(number, at_us, now, Some(IMAGE), (INTERVAL_US, VBLANK_US));
        self.to_screen
            .extend(measured.map(|(_, to_screen)| to_screen));
    }
}

impl Screen for Planed {
    fn clock(&self) -> Rc<dyn Now> {
        self.inner.clock()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner
            .heads()
            .into_iter()
            .map(|head| Head {
                vblank_duration_us: VBLANK_US,
                ..head
            })
            .collect()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, Error> {
        if self
            .inner
            .render(head, desktop, view, interval_us, presentation_us)?
            == Rendered::Unchanged
        {
            return Ok(Rendered::Unchanged);
        }
        self.clock.advance(self.cost_us);
        let now = self.clock.now();
        match presentation_us.and_then(|presentation| {
            hold_point(presentation, now, INTERVAL_US, VBLANK_US)
                .map(|at_us| (at_us, presentation - VBLANK_US))
        }) {
            Some((at_us, latch_us)) => self.held = Some(HeldFrame { at_us, latch_us }),
            None => self.commit_frame(now),
        }
        Ok(Rendered::Flipping)
    }

    fn painted(&self, head: usize) -> atomos_compositor::scene::Painted {
        self.inner.painted(head)
    }

    fn is_busy(&self, _head: usize) -> bool {
        self.frame.is_some() || self.held.is_some() || self.plane_flip.is_some()
    }

    fn flips(&mut self) -> Result<Vec<(usize, Flip)>, Error> {
        let now = self.clock.now();
        if let Some((number, at)) = self.plane_flip.filter(|(_, at)| *at <= now) {
            self.plane_flip = None;
            self.latched(number, at);
        }
        let Some((number, at)) = self.frame.filter(|(_, at)| *at <= now) else {
            return Ok(Vec::new());
        };
        self.frame = None;
        self.latched(number, at);
        self.shown.push(at);
        Ok(vec![(
            0,
            Flip {
                time_us: at,
                sequence: u64::try_from((at - self.epoch_us) / INTERVAL_US).unwrap_or(0),
                drawing: Drawing::Unknown,
            },
        )])
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }

    fn place_cursor(
        &mut self,
        _desktop: &mut Desktop,
        views: &[View],
        input_us: Option<i64>,
    ) -> Vec<bool> {
        self.moves += 1;
        self.plane.place(Some((self.moves, 0)), input_us);
        vec![true; views.len()]
    }

    fn commit_deadline(&self) -> Option<i64> {
        let held = self
            .held
            .filter(|_| self.plane_flip.is_none())
            .map(|held| held.at_us);
        let plane = self.plane.due().filter(|_| self.frame.is_none());
        held.into_iter().chain(plane).min()
    }

    fn commit_held(&mut self, _head: usize, now_us: i64) -> Result<(), Error> {
        if self
            .held
            .is_some_and(|held| held.at_us <= now_us && self.plane_flip.is_none())
        {
            self.held = None;
            self.commit_frame(now_us);
        }
        Ok(())
    }

    fn commit_cursors(&mut self, now_us: i64, frames: &[Option<i64>]) -> Result<bool, Error> {
        let busy = self.frame.is_some();
        let frame_us = plane::frame_time(
            self.held.map(|held| (held.latch_us, held.at_us)),
            now_us,
            INTERVAL_US,
            frames.first().copied().flatten(),
        );
        let blank = self.last_blank(now_us);
        let step = self.plane.step(now_us, Some(IMAGE), busy, frame_us, || {
            plane::deadline(now_us, blank, INTERVAL_US, VBLANK_US)
        });
        self.steps.push(step);
        if step == Step::Commit {
            if self.plane.is_left_to_a_frame() {
                let latch = plane::latch_after(now_us, blank, INTERVAL_US, VBLANK_US);
                self.leads.push((0, latch - now_us));
            }
            self.numbered += 1;
            let (target, _) = self.plane.target(Some(IMAGE));
            self.plane.commit(target, self.numbered, now_us);
            self.plane.flip(self.numbered);
            self.plane_flip = Some((self.numbered, self.blank_after(now_us)));
        }
        Ok(true)
    }

    fn take_cursor_leads(&mut self) -> Vec<(usize, i64)> {
        std::mem::take(&mut self.leads)
    }
}

/// A world on a [`Planed`] screen whose frames take `cost_us` to draw, a
/// window of its client shown and the screen at rest, the frame records'
/// detail on.
fn planed(cost_us: i64) -> (World<Planed>, Window) {
    let clock = Stepped::new();
    let epoch_us = clock.now();
    let inner = Headless::new(
        atomos_graphics::Size {
            width: WIDTH,
            height: HEIGHT,
        },
        Scale::ONE,
        60_000,
        clock.moved(),
    )
    .expect("a headless screen");
    let mut plane = State::new();
    plane.hold(0, IMAGE);
    let screen = Planed {
        inner,
        clock: clock.clone(),
        epoch_us,
        cost_us,
        plane,
        numbered: 0,
        frame: None,
        plane_flip: None,
        held: None,
        moves: 0,
        shown: Vec::new(),
        steps: Vec::new(),
        to_screen: Vec::new(),
        leads: Vec::new(),
    };
    let session = Session::new(screen, common::keyboard::us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    assert_eq!(world.session.clock().refresh_interval_us(), INTERVAL_US);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.window();
    let buffer = world.buffer(100, 80, RED);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    window.surface.commit();
    let until = world.now_us() + 500_000;
    Driven::default().run(&mut world, until, None);
    assert!(
        !world.session.desktop().is_damaged(),
        "the window drawn and shown"
    );
    world.session.set_debug_detail(true);
    let _said = world.session.take_said();
    let screen = world.session.screen();
    screen.shown.clear();
    screen.steps.clear();
    screen.to_screen.clear();
    (world, window)
}

/// The session's loop on the test's clock, with the moves it is handed
/// and a client that draws a frame at each callback where it is given
/// its window.
#[derive(Debug, Default)]
struct Driven {
    /// The inputs still to come: their times.
    inputs: VecDeque<i64>,
    /// The callbacks the client had been answered.
    answered: usize,
    /// The frames the client drew.
    drawn: u32,
    /// Whether the client, at each callback, asks for the next and draws
    /// nothing: no buffer, no damage.
    idle: bool,
}

impl Driven {
    /// Moves the clock on, until `until_us`, from each time something is
    /// due to the next -- the session's own next time, the screen's next
    /// flip, the next input --, and does there what is due: the flip read,
    /// the input handed to the session, or the session's turn; between
    /// them the client is answered and, where `client` names its window,
    /// draws its next frame at each callback.
    fn run(&mut self, world: &mut World<Planed>, until_us: i64, client: Option<&Window>) {
        let clock = world.stepped().expect("a stepped clock");
        let mut turns = 0_u32;
        loop {
            self.exchange(world, client);
            let flip = world.session.screen().next_flip();
            let input = self.inputs.front().copied();
            let Some(next) = [world.session.deadline(), flip, input]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            if next > until_us {
                clock.reach(until_us);
                break;
            }
            turns += 1;
            assert!(turns < 100_000, "the loop turns without end at {next}");
            clock.reach(next);
            let now = clock.now();
            if flip.is_some_and(|at| at <= now) {
                world.session.flipped(now).expect("the flip read");
            } else if input.is_some_and(|at| at <= now) {
                self.inputs.pop_front();
                // Back and forth in the corner the windows leave free.
                let x = if self.inputs.len() % 2 == 0 { 4.0 } else { 6.0 };
                world.session.input(
                    Event::Position {
                        time_us: now,
                        x,
                        y: f64::from(HEIGHT) - 4.0,
                    },
                    now,
                );
                world.session.advance(now).expect("the session's turn");
            } else {
                world.session.advance(now).expect("the session's turn");
            }
        }
    }

    /// The client's requests read by the session and its answers by the
    /// client; where `client` names its window and a callback was
    /// answered, the window's next frame drawn, its callback asked.
    fn exchange(&mut self, world: &mut World<Planed>, client: Option<&Window>) {
        let now = world.now_us();
        world.connection.flush().expect("the requests sent");
        world
            .session
            .dispatch_clients(now)
            .expect("the clients read");
        if let Some(guard) = world.connection.prepare_read() {
            // Nothing to read is not an error here.
            let _read = guard.read();
        }
        world
            .queue
            .dispatch_pending(&mut world.told)
            .expect("the events read");
        let answered = world.told.done.len();
        if std::mem::replace(&mut self.answered, answered) == answered {
            return;
        }
        let Some(window) = client else {
            return;
        };
        if self.idle {
            let _frame = window.surface.frame(&world.handle(), ());
            window.surface.commit();
            world.connection.flush().expect("the callback asked");
            world
                .session
                .dispatch_clients(now)
                .expect("the clients read");
            return;
        }
        self.drawn += 1;
        let pixel = if self.drawn % 2 == 0 { GREEN } else { BLUE };
        let buffer = world.buffer(100, 80, pixel);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 100, 80);
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.connection.flush().expect("the frame sent");
        world
            .session
            .dispatch_clients(now)
            .expect("the clients read");
    }
}

/// The inputs of a pointer reporting at `rate_hz` from `from_us` until
/// `until_us`; none at a rate of nought.
fn moves(rate_hz: i64, from_us: i64, until_us: i64) -> VecDeque<i64> {
    if rate_hz == 0 {
        return VecDeque::new();
    }
    let every = usize::try_from(1_000_000 / rate_hz).expect("a positive gap");
    (from_us + 1..until_us).step_by(every).collect()
}

/// What a run saw: by the frame records, the frames shown and the blanks
/// from the first to the last at which none was, and the frames that
/// missed the blank they were aimed at; by the screen, the blanks it
/// flipped a frame at; the plane's turns that left a move to a frame
/// held; and the moves' times from input to screen, the longest last.
#[derive(Debug)]
struct Witnessed {
    frames: usize,
    without: i64,
    missed: usize,
    flipped: Vec<i64>,
    carried: usize,
    to_screen: Vec<i64>,
    /// By the frame records, the leads to their latches of the moves
    /// committed alone after they were left to a frame.
    alone: Vec<i64>,
}

/// What `world` saw since its screen was last cleared, its frame records
/// said and read.
fn witnessed(world: &mut World<Planed>) -> Witnessed {
    world.session.set_debug_detail(false);
    let records: Vec<atomos_compositor_interface::frame_record::Record> = world
        .session
        .take_said()
        .into_iter()
        .filter(|(priority, message, _)| {
            *priority == Priority::Debug && message.name == COMPOSITOR_FRAME_RECORDS.name
        })
        .flat_map(|(_, _, line)| {
            atomos_compositor_interface::frame_record::read(&line).expect("FL-15's records")
        })
        .collect();
    let mut presented: Vec<i64> = records
        .iter()
        .filter_map(|record| record.presented.as_ref())
        .map(|presented| presented.time_us)
        .collect();
    presented.sort_unstable();
    let alone = records
        .iter()
        .filter_map(|record| record.pointer_alone_us.clone())
        .flatten()
        .collect();
    let screen = world.session.screen();
    let mut to_screen = screen.to_screen.clone();
    to_screen.sort_unstable();
    Witnessed {
        frames: presented.len(),
        without: presented
            .windows(2)
            .map(|pair| (pair[1] - pair[0]) / INTERVAL_US - 1)
            .sum(),
        missed: records
            .iter()
            .filter(|record| record.missed == Some(true))
            .count(),
        flipped: screen.shown.clone(),
        carried: screen
            .steps
            .iter()
            .filter(|step| **step == Step::Carried)
            .count(),
        to_screen,
        alone,
    }
}

/// The overview's passage on a [`Planed`] screen whose frames cost
/// `cost_us`, the pointer reporting at `rate_hz` through it.
fn the_passage(cost_us: i64, rate_hz: i64) -> Witnessed {
    let (mut world, _window) = planed(cost_us);
    let start = world.now_us();
    let until = start + 300_000;
    let mut driven = Driven {
        inputs: moves(rate_hz, start, until),
        ..Driven::default()
    };
    super_alone(&mut world);
    driven.run(&mut world, until, None);
    assert!(!world.session.desktop().is_animating(), "the passage ended");
    witnessed(&mut world)
}

/// A client drawing a frame at each callback on a [`Planed`] screen whose
/// frames cost `cost_us`, for 200 ms, the pointer reporting at `rate_hz`.
fn the_client_s_frames(cost_us: i64, rate_hz: i64) -> Witnessed {
    let (mut world, window) = planed(cost_us);
    let start = world.now_us();
    let until = start + 200_000;
    let mut driven = Driven {
        inputs: moves(rate_hz, start, until),
        ..Driven::default()
    };
    // The first frame asked: each after it asked at the callback of the
    // one before.
    let buffer = world.buffer(100, 80, GREEN);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    driven.answered = world.told.done.len();
    driven.run(&mut world, until, Some(&window));
    witnessed(&mut world)
}

/// A client that asks for a callback at each callback and draws nothing,
/// on a [`Planed`] screen whose frames cost `cost_us`, for 200 ms, the
/// pointer reporting at `rate_hz`: what was seen, and the session's count
/// of the moves committed alone after a carry and their least lead.
fn the_idle_client(cost_us: i64, rate_hz: i64) -> (Witnessed, (u64, Option<i64>)) {
    let (mut world, window) = planed(cost_us);
    let start = world.now_us();
    let until = start + 200_000;
    let mut driven = Driven {
        inputs: moves(rate_hz, start, until),
        idle: true,
        ..Driven::default()
    };
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    driven.answered = world.told.done.len();
    let counted = world.session.statistics().pointer_alone();
    driven.run(&mut world, until, Some(&window));
    let after = world.session.statistics().pointer_alone();
    (witnessed(&mut world), (after.0 - counted.0, after.1))
}

/// The longest a move waits from its input to the screen while frames
/// are drawn at the refresh: one that comes just after a frame's commit
/// waits for that frame's flip (`Step::Busy`, decision 0289's departure
/// from R22.28, which the commit thread ends), goes with the next commit,
/// and is seen after the blank that latches it.
const LONGEST_US: i64 = 2 * INTERVAL_US + VBLANK_US;

/// Verifies: M22.721, FL-15 -- decision 0289's "A frame carries it",
/// amended 2026-12-28. Technique: scenario on the test's clock,
/// partitioned by what draws at the refresh -- the overview's passage,
/// asked ahead at each flip; a client at each callback, asked by the
/// estimate --, by the frames' cost -- none, half a millisecond, three
/// -- and by the pointer's report rate -- still, 125 Hz, 1000 Hz. Oracle:
/// the same frames shown at the same blanks as with the pointer still,
/// none missing a blank between them by the frame records; the client's
/// frames, ready before the latch, carry the moves; no move waits longer
/// than a frame's flip and the commit after it. Before the block, the
/// client's frames at no cost lost every second blank to the plane's own
/// commits until the frame clock's margin had risen by their lateness --
/// 7 frames of 11 in 200 ms, 10 at half a millisecond -- and no frame
/// ever carried a move.
#[test]
fn a_moving_pointer_costs_no_frame_drawn_at_the_refresh_its_blank() {
    for cost_us in [0, 500, 3_000] {
        let passage_still = the_passage(cost_us, 0);
        let client_still = the_client_s_frames(cost_us, 0);
        println!("cost {cost_us} us, still: {passage_still:?}; {client_still:?}");
        for still in [&passage_still, &client_still] {
            assert!(still.frames >= 11, "{still:?}");
            assert_eq!((still.without, still.missed), (0, 0), "{still:?}");
            assert_eq!(still.frames, still.flipped.len(), "{still:?}");
        }
        for rate_hz in [125, 1_000] {
            let passage = the_passage(cost_us, rate_hz);
            let client = the_client_s_frames(cost_us, rate_hz);
            println!("cost {cost_us} us, {rate_hz} Hz: {passage:?}; {client:?}");
            for (moving, still) in [(&passage, &passage_still), (&client, &client_still)] {
                assert_eq!(moving.flipped, still.flipped, "{moving:?}");
                assert_eq!(moving.frames, still.frames, "{moving:?}");
                assert_eq!((moving.without, moving.missed), (0, 0), "{moving:?}");
                assert!(!moving.to_screen.is_empty(), "{moving:?}");
                assert!(
                    moving.to_screen.iter().all(|took| *took <= LONGEST_US),
                    "{moving:?}"
                );
            }
            assert!(client.carried > 0, "moves left to frames: {client:?}");
            // The client's frames carry the moves of their refresh: none
            // waits past the refresh, the blank, the frame's drawing and a
            // millisecond. Before the block its moves took up to two
            // refreshes (33.3 ms), as they would again where a frame left
            // its move and did not take it.
            let carried_bound = INTERVAL_US + VBLANK_US + cost_us + 1_000;
            assert!(
                client.to_screen.iter().all(|took| *took <= carried_bound),
                "{client:?}"
            );
        }
    }
}

/// Verifies: M22.721, FL-15 -- decision 0289's amendment of 2026-12-28,
/// what it leaves until the commit thread. Technique: scenario on the
/// test's clock, partitioned by the frames' cost -- none, half a
/// millisecond, three -- with the pointer at 1000 Hz over a client that
/// asks for a callback at each one and draws nothing. Oracle: the frame
/// clock's aim -- such a frame is dispatched a margin of a millisecond and
/// more and its drawing's estimate before the latch, and draws nothing --
/// and the plane's point, 2 ms before the latch: a move left to the frame
/// goes alone at the dispatch where that is after the point, at the point
/// where it is before -- its lead to the latch the clock's margin and the
/// frame's drawing, at most the point's 2 ms: 1 ms at no cost, 1.5 at half
/// a millisecond, 2 at three, where today's every move has 2 --; every
/// such move is counted by the statistics and said in the frame records,
/// each by its lead.
#[test]
fn a_move_left_to_a_frame_that_draws_nothing_goes_alone_at_the_lead_the_frame_left() {
    for cost_us in [0, 500, 3_000] {
        let (idle, (counted, least)) = the_idle_client(cost_us, 1_000);
        println!("cost {cost_us} us, idle client: {idle:?}; {counted} alone, least {least:?}");
        assert!(idle.carried > 0, "moves left to frames: {idle:?}");
        assert!(counted > 0, "moves left and gone alone: {idle:?}");
        assert_eq!(
            u64::try_from(idle.alone.len()).expect("a count"),
            counted,
            "the frame records say every one the statistics count: {idle:?}"
        );
        assert_eq!(idle.alone.iter().min().copied(), least, "{idle:?}");
        let lead = (MARGIN_CONSTANT_US + cost_us).min(plane::EVASION_US);
        assert!(idle.alone.iter().all(|alone| *alone == lead), "{idle:?}");
    }
}
