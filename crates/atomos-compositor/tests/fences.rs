// SPDX-License-Identifier: GPL-3.0-or-later

//! A session whose frames a GPU draws after their commit, as a DRM
//! device's are: the display latches a frame only once its buffer's
//! fences signalled, and each flip says when they did
//! ([`Drawing`]). The frame clock counts that drawing in its estimate of
//! an update, so that a frame is dispatched early enough for its blank
//! (roadmap M22.241); a drawing that failed, was shown unfinished, or never
//! ends is said.

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use atomos_compositor::desktop::Desktop;
use atomos_compositor::frame_clock::{MARGIN_CONSTANT_US, extrapolate_next_interval_boundary};
use atomos_compositor::headless::Headless;
use atomos_compositor::session::{
    Drawing, Error, FLIP_OVERDUE_US, Flip, Head, Rendered, Screen, Session,
};
use atomos_compositor::time::now_us;
use atomos_journal::Priority;
use atomos_syscall::sync_file;
use atomos_syscall_process::Errno;
use atomos_wayland::geometry::{Logical, Rectangle};

use common::keyboard::us;
use common::screen::headless;

/// A screen whose frames a slow GPU draws: each frame drawn is committed at
/// once, at the test's time, and its drawing finishes `gpu_us` later; the
/// test latches it at the first vertical blank after that and flips it,
/// as KMS does with a buffer's implicit fences. Every frame leaves the
/// desktop to be drawn again, as an animation does.
#[derive(Debug)]
struct SlowGpu {
    inner: Headless,
    /// The test's time, in microseconds: what the session is told.
    now: Rc<Cell<i64>>,
    gpu_us: i64,
    /// How long drawing a frame and committing it takes the processor, in
    /// the monotonic clock's time: a mode set before a head's first frame.
    commit: Duration,
    /// When the frame in flight finishes drawing, where one is.
    drawing: Option<i64>,
    flips: Vec<Flip>,
}

impl Screen for SlowGpu {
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
        desktop: &mut Desktop,
        area: Rectangle<Logical>,
        interval_us: i64,
    ) -> Result<Rendered, Error> {
        self.inner.render(head, desktop, area, interval_us)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the render's commit made to take its time: a late commit is the test's subject"
        )]
        std::thread::sleep(self.commit);
        desktop.redraw();
        self.drawing = Some(self.now.get() + self.gpu_us);
        Ok(Rendered::Flipping)
    }

    fn is_busy(&self, _head: usize) -> bool {
        self.drawing.is_some()
    }

    fn flips(&mut self) -> Result<Vec<(usize, Flip)>, Error> {
        Ok(std::mem::take(&mut self.flips)
            .into_iter()
            .map(|flip| (0, flip))
            .collect())
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// Runs an animation of `frames` presentations on a [`SlowGpu`] whose
/// drawing takes `gpu_us`, and returns the times they were shown.
///
/// The test's time runs an hour ahead of the monotonic clock the session
/// reads for its commits, so that the commit's own time -- read from that
/// clock, before every dispatch of the test's -- counts for nothing, and
/// the GPU's drawing, as the flips say it, alone decides.
fn animate(gpu_us: i64, frames: usize) -> Vec<i64> {
    let now = Rc::new(Cell::new(0));
    let screen = SlowGpu {
        inner: headless(),
        now: Rc::clone(&now),
        gpu_us,
        commit: Duration::ZERO,
        drawing: None,
        flips: Vec::new(),
    };
    let mut session = Session::new(screen, us(), None).expect("a session");
    let interval = session.clock().refresh_interval_us();
    let grid = now_us().expect("the clock") + 3_600_000_000;
    let mut t = grid;
    let mut shown = Vec::new();
    let mut sequence = 0;
    now.set(t);
    session.dispatch_clients(t).expect("no clients to read");
    session.advance(t).expect("the first frame");
    while shown.len() < frames {
        // The blank that latches the frame in flight: the first whose
        // start finds its drawing done (a headless head has no blanking
        // period).
        let flip = session.screen().drawing.map(|done| {
            (
                extrapolate_next_interval_boundary(grid, done, interval),
                done,
            )
        });
        let due = session.deadline();
        match (flip, due) {
            (Some((at, done)), due) if due.is_none_or(|due| at <= due) => {
                t = at;
                now.set(t);
                sequence += 1;
                let screen = session.screen();
                screen.drawing = None;
                screen.flips.push(Flip {
                    time_us: at,
                    sequence,
                    drawing: Drawing::Finished(done),
                });
                session.flipped(t).expect("the flip read");
                shown.push(at);
            }
            (_, Some(due)) => {
                t = t.max(due);
                now.set(t);
                session.advance(t).expect("a frame");
            }
            (None, None) => panic!("an animation always has a frame to come"),
            (Some(_), None) => unreachable!("a flip with no deadline is taken above"),
        }
    }
    shown
}

#[test]
fn frames_a_slow_gpu_draws_are_dispatched_for_their_drawing_and_shown_at_every_blank() {
    // From the test laptop's overview (2.62 ms at its median, 1.69 to
    // 3.18 ms; laptopdelivery, 2026-12-22) to most of a refresh.
    for gpu_us in [1_690, 2_620, 3_180, 8_000, 12_000] {
        let shown = animate(gpu_us, 90);
        // After the first frames, which the clock measures from, every
        // frame is shown one refresh after the one before.
        let settled = &shown[10..];
        for pair in settled.windows(2) {
            assert_eq!(
                pair[1] - pair[0],
                16_667,
                "with {gpu_us} us of drawing, frames shown at {settled:?}"
            );
        }
    }
}

#[test]
fn a_sync_file_s_state_is_the_frame_s_drawing() {
    assert_eq!(
        Drawing::of_fences(Ok(sync_file::State::Signalled {
            at_ns: 1_234_567_891
        })),
        Drawing::Finished(1_234_567)
    );
    assert_eq!(
        Drawing::of_fences(Ok(sync_file::State::Pending)),
        Drawing::Unfinished
    );
    assert_eq!(
        Drawing::of_fences(Ok(sync_file::State::Failed(Errno::IO))),
        Drawing::Failed(Errno::IO)
    );
    // A buffer whose fences cannot be asked says nothing.
    assert_eq!(Drawing::of_fences(Err(Errno::NOTTY)), Drawing::Unknown);
}

/// A [`SlowGpu`] session after its first frame: drawn and waiting for its
/// flip, dispatched at the test's time `start`, its drawing and commit
/// taking `commit`.
fn first_frame(start: i64, commit: Duration) -> (Session<SlowGpu>, Rc<Cell<i64>>) {
    let now = Rc::new(Cell::new(start));
    let screen = SlowGpu {
        inner: headless(),
        now: Rc::clone(&now),
        gpu_us: 2_000,
        commit,
        drawing: None,
        flips: Vec::new(),
    };
    let mut session = Session::new(screen, us(), None).expect("a session");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame");
    session.take_said();
    (session, now)
}

/// Flips the frame in flight at `at` with `drawing`, and draws the next.
fn flip_with(session: &mut Session<SlowGpu>, now: &Cell<i64>, at: i64, drawing: Drawing) {
    now.set(at);
    let screen = session.screen();
    screen.drawing = None;
    screen.flips.push(Flip {
        time_us: at,
        sequence: 1,
        drawing,
    });
    session.flipped(at).expect("the flip read");
    // The animation's next frame, drawn at the flip or at its own time.
    if !session.screen().is_busy(0) {
        let due = session.deadline().expect("the next frame");
        now.set(due);
        session.advance(due).expect("the next frame");
    }
    assert!(session.screen().is_busy(0), "the next frame drawn");
}

fn warnings(session: &mut Session<SlowGpu>) -> Vec<String> {
    session
        .take_said()
        .into_iter()
        .filter(|(priority, _)| *priority == Priority::Warning)
        .map(|(_, line)| line)
        .collect()
}

#[test]
fn a_frame_the_gpu_failed_or_left_unfinished_is_said_once_until_one_is_drawn_whole() {
    let start = now_us().expect("the clock") + 3_600_000_000;
    let (mut session, now) = first_frame(start, Duration::ZERO);
    flip_with(
        &mut session,
        &now,
        start + 16_667,
        Drawing::Failed(Errno::IO),
    );
    assert_eq!(
        warnings(&mut session),
        [String::from(
            "a frame of HEADLESS-1 was shown though the GPU failed to draw it \
             (Input/output error (os error 5)): its driver reset the GPU or cancelled \
             the work"
        )]
    );
    // The same fault again is the same fault: said once.
    flip_with(&mut session, &now, start + 2 * 16_667, Drawing::Unfinished);
    assert_eq!(warnings(&mut session), Vec::<String>::new());
    // A frame drawn whole ends it; the next fault is said again.
    flip_with(
        &mut session,
        &now,
        start + 3 * 16_667,
        Drawing::Finished(start + 2 * 16_667 + 2_000),
    );
    flip_with(&mut session, &now, start + 4 * 16_667, Drawing::Unfinished);
    assert_eq!(
        warnings(&mut session),
        [String::from(
            "a frame of HEADLESS-1 was shown before the GPU finished drawing it: the \
             display did not wait for its buffer's fences"
        )]
    );
    // Drawing that finished only after the frame was shown is the same
    // fault, said after a frame drawn whole.
    flip_with(
        &mut session,
        &now,
        start + 5 * 16_667,
        Drawing::Finished(start + 4 * 16_667 + 2_000),
    );
    assert_eq!(warnings(&mut session), Vec::<String>::new());
    flip_with(
        &mut session,
        &now,
        start + 6 * 16_667,
        Drawing::Finished(start + 6 * 16_667 + 1),
    );
    assert_eq!(
        warnings(&mut session),
        [String::from(
            "a frame of HEADLESS-1 was shown before the GPU finished drawing it: the \
             display did not wait for its buffer's fences"
        )]
    );
    // A buffer that says nothing is no fault.
    flip_with(&mut session, &now, start + 7 * 16_667, Drawing::Unknown);
    flip_with(&mut session, &now, start + 8 * 16_667, Drawing::Unfinished);
    assert_eq!(warnings(&mut session).len(), 1);
}

#[test]
fn a_frame_whose_drawing_never_ends_is_said_once_after_its_bound_and_nothing_more_is_drawn() {
    let start = now_us().expect("the clock") + 3_600_000_000;
    let (mut session, now) = first_frame(start, Duration::ZERO);
    // The frame waits for its flip: the session's next deadline is the
    // bound past which it says so, counted from its commit -- the time
    // drawing it on the processor took after its dispatch.
    let bound = session.deadline().expect("the bound");
    assert!(
        (start + FLIP_OVERDUE_US..start + FLIP_OVERDUE_US + 500_000).contains(&bound),
        "the bound {} us after the dispatch",
        bound - start
    );
    now.set(bound - 1);
    session.advance(bound - 1).expect("nothing due");
    assert_eq!(warnings(&mut session), Vec::<String>::new());
    now.set(bound);
    session.advance(bound).expect("the bound");
    assert_eq!(
        warnings(&mut session),
        [String::from(
            "a frame of HEADLESS-1 has waited 1000 ms for its page flip: the GPU has \
             not finished drawing it, or the display has not shown it; nothing more is \
             drawn there until it has"
        )]
    );
    // Said once: nothing more is due, and nothing more was drawn.
    assert_eq!(session.deadline(), None);
    session
        .advance(start + 10 * FLIP_OVERDUE_US)
        .expect("nothing");
    assert_eq!(warnings(&mut session), Vec::<String>::new());
    assert_eq!(session.statistics().drawn(), 1);
    // Its driver's reset ends it at last: shown, failed, and drawing goes on.
    flip_with(
        &mut session,
        &now,
        start + 10 * FLIP_OVERDUE_US + 16_667,
        Drawing::Failed(Errno::IO),
    );
    assert_eq!(warnings(&mut session).len(), 1);
    assert_eq!(session.statistics().drawn(), 2);
}

#[test]
fn a_frame_s_wait_for_its_flip_is_counted_from_its_commit() {
    // A head's first frame sets its mode first, which takes a monitor's
    // link the better part of a second: the frame is not overdue for it.
    let commit = Duration::from_micros(
        u64::try_from(FLIP_OVERDUE_US + FLIP_OVERDUE_US / 10).expect("a positive bound"),
    );
    let start = now_us().expect("the clock") + 3_600_000_000;
    let (mut session, now) = first_frame(start, commit);
    let deadline = session.deadline().expect("the bound");
    let took = deadline - start - FLIP_OVERDUE_US;
    assert!(
        (FLIP_OVERDUE_US + FLIP_OVERDUE_US / 10..2 * FLIP_OVERDUE_US).contains(&took),
        "the commit took {took} us"
    );
    now.set(start + FLIP_OVERDUE_US);
    session
        .advance(start + FLIP_OVERDUE_US)
        .expect("not yet due");
    assert_eq!(warnings(&mut session), Vec::<String>::new());
    now.set(deadline);
    session.advance(deadline).expect("the bound");
    assert_eq!(warnings(&mut session).len(), 1);
}

/// The lines of `priority` the session said since the last call.
fn said_at(session: &mut Session<SlowGpu>, priority: Priority) -> Vec<String> {
    session
        .take_said()
        .into_iter()
        .filter(|(said, _)| *said == priority)
        .map(|(_, line)| line)
        .collect()
}

#[test]
fn a_head_s_first_frame_says_once_what_its_frames_are_timed_by() {
    // Fences that say when the drawing ended: said as a notice.
    let start = now_us().expect("the clock") + 3_600_000_000;
    let (mut session, now) = first_frame(start, Duration::ZERO);
    flip_with(
        &mut session,
        &now,
        start + 16_667,
        Drawing::Finished(start + 2_000),
    );
    assert_eq!(
        said_at(&mut session, Priority::Notice),
        [String::from(
            "the frames of HEADLESS-1 are timed by the fences of their buffers"
        )]
    );
    flip_with(
        &mut session,
        &now,
        start + 2 * 16_667,
        Drawing::Finished(start + 16_667 + 2_000),
    );
    assert_eq!(
        said_at(&mut session, Priority::Notice),
        Vec::<String>::new()
    );
    // Fences that cannot be read: the fallback to the commits is a warning.
    let (mut session, now) = first_frame(start, Duration::ZERO);
    flip_with(&mut session, &now, start + 16_667, Drawing::Unknown);
    assert_eq!(
        warnings(&mut session),
        [String::from(
            "the frames of HEADLESS-1 are timed by their commits alone: their buffers' \
             fences cannot be read, so the time a GPU takes to draw them is not counted"
        )]
    );
    flip_with(&mut session, &now, start + 2 * 16_667, Drawing::Unknown);
    assert_eq!(warnings(&mut session), Vec::<String>::new());
}

#[test]
fn the_later_of_a_frame_s_commit_and_its_drawing_s_end_times_it_and_is_counted() {
    // On the monotonic clock itself: a frame whose commit takes the
    // processor some milliseconds, and whose fences signalled at its
    // dispatch, before the commit -- as a buffer the processor drew, with
    // the kernel's stub fence, does.
    let commit_us = FLIP_OVERDUE_US / 250;
    let commit = Duration::from_micros(u64::try_from(commit_us).expect("a positive time"));
    let start = now_us().expect("the clock");
    let (mut session, now) = first_frame(start, commit);
    let shown = now_us().expect("the clock");
    flip_with(&mut session, &now, shown, Drawing::Finished(start));
    // The commit, not the drawing's end, timed it: the estimate holds the
    // commit's time and the constant margin.
    let estimate = session
        .clock()
        .max_update_time_estimate_us()
        .expect("a measurement");
    assert!(
        estimate >= commit_us + MARGIN_CONSTANT_US,
        "an estimate of {estimate} us for a commit of {commit_us} us"
    );
    assert_eq!(session.statistics().fenced(), 1);
    assert_eq!(
        session.statistics().fenced_by_commit(),
        1,
        "drawn by its commit"
    );
    // A frame whose drawing ended after its commit is counted, not as
    // drawn by its commit.
    let later = now_us().expect("the clock") + 100_000;
    flip_with(&mut session, &now, later, Drawing::Finished(later));
    assert_eq!(session.statistics().fenced(), 2);
    assert_eq!(session.statistics().fenced_by_commit(), 1);
    // A frame whose fences say nothing is not counted at all.
    flip_with(&mut session, &now, later + 16_667, Drawing::Unknown);
    assert_eq!(session.statistics().fenced(), 2);
}
