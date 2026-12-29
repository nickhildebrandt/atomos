// SPDX-License-Identifier: GPL-3.0-or-later

//! A session whose frames a GPU draws after their commit, as a DRM
//! device's are: the display latches a frame only once its buffer's
//! fences signalled, and each flip says when they did
//! ([`Drawing`]). The frame clock counts that drawing in its estimate of
//! an update, so that a frame is dispatched early enough for its blank
//! (roadmap M22.241); a drawing that failed, was shown unfinished, or never
//! ends is said.

mod common;

use std::time::Duration;

use atomos_compositor::desktop::Desktop;
use atomos_compositor::frame_clock::{MARGIN_CONSTANT_US, extrapolate_next_interval_boundary};
use atomos_compositor::frame_record::Hardware;
use atomos_compositor::headless::Headless;
use atomos_compositor::paint::View;
use atomos_compositor::session::{
    Drawing, Error, FLIP_OVERDUE_US, Flip, Head, Rendered, Screen, Session, wait_of,
};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_FLIP_OVERDUE, COMPOSITOR_FRAME_FAULT, COMPOSITOR_FRAMES_TIMED_BY_COMMITS,
    COMPOSITOR_FRAMES_TIMED_BY_FENCES, FRAME_RATE_FELL, FRAMES_PRESENTED,
};
use atomos_syscall::sync_file;
use atomos_syscall_process::Errno;

use common::clock::{START_US, Stepped};
use common::keyboard::us;
use common::said::Parts as _;
use common::screen::headless_on;

/// A screen whose frames a slow GPU draws: each frame drawn is committed
/// `commit_us` after its dispatch on the test's stepped clock, and its
/// drawing finishes `gpu_us` after that; the test latches it at the first
/// vertical blank after that and flips it, as KMS does with a buffer's
/// implicit fences. Every frame leaves the desktop to be drawn again, as an
/// animation does.
#[derive(Debug)]
struct SlowGpu {
    inner: Headless,
    /// The test's clock, which the screen presents on.
    clock: Stepped,
    gpu_us: i64,
    /// How long drawing a frame and committing it takes the processor: a
    /// mode set before a head's first frame.
    commit_us: i64,
    /// When the frame in flight finishes drawing, where one is.
    drawing: Option<i64>,
    flips: Vec<Flip>,
    /// The hardware it draws on, laid out under a test's directory, where
    /// it has some.
    hardware: Option<Hardware>,
}

impl Screen for SlowGpu {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.inner.now_us()
    }

    fn hardware(&self) -> Option<Hardware> {
        self.hardware.clone()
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
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, Error> {
        self.inner
            .render(head, desktop, view, interval_us, presentation_us)?;
        self.clock.advance(self.commit_us);
        desktop.redraw();
        self.drawing = Some(self.clock.now() + self.gpu_us);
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

/// A [`SlowGpu`] whose drawing takes `gpu_us` and committing `commit_us`,
/// on a stepped clock moved on to `start`.
fn slow_gpu(start: i64, gpu_us: i64, commit_us: i64) -> SlowGpu {
    let clock = Stepped::new();
    clock.reach(start);
    SlowGpu {
        inner: headless_on(clock.clone()),
        clock,
        gpu_us,
        commit_us,
        drawing: None,
        flips: Vec::new(),
        hardware: None,
    }
}

/// Runs an animation of `frames` presentations on a [`SlowGpu`] whose
/// drawing takes `gpu_us` and whose commit takes nothing, and returns the
/// times they were shown: the GPU's drawing, as the flips say it, alone
/// decides.
fn animate(gpu_us: i64, frames: usize) -> Vec<i64> {
    animated(gpu_us, frames, false).1
}

/// [`animate`]'s session, after its last frame, and the times its frames
/// were shown; each flip saying the GPU failed the frame where `failing`.
fn animated(gpu_us: i64, frames: usize, failing: bool) -> (Session<SlowGpu>, Vec<i64>) {
    animated_on(gpu_us, frames, failing, None)
}

/// [`animated`], on the GPU of `hardware` where it names one.
fn animated_on(
    gpu_us: i64,
    frames: usize,
    failing: bool,
    hardware: Option<Hardware>,
) -> (Session<SlowGpu>, Vec<i64>) {
    let grid = START_US;
    let mut screen = slow_gpu(grid, gpu_us, 0);
    screen.hardware = hardware;
    let clock = screen.clock.clone();
    let mut session = Session::new(screen, us(), None).expect("a session");
    let interval = session.clock().refresh_interval_us();
    let mut t = grid;
    let mut shown = Vec::new();
    let mut sequence = 0;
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
                clock.reach(t);
                sequence += 1;
                let screen = session.screen();
                screen.drawing = None;
                screen.flips.push(Flip {
                    time_us: at,
                    sequence,
                    drawing: if failing {
                        Drawing::Failed(Errno::IO)
                    } else {
                        Drawing::Finished(done)
                    },
                });
                session.flipped(t).expect("the flip read");
                shown.push(at);
            }
            (_, Some(due)) => {
                t = t.max(due);
                clock.reach(t);
                session.advance(t).expect("a frame");
            }
            (None, None) => panic!("an animation always has a frame to come"),
            (Some(_), None) => unreachable!("a flip with no deadline is taken above"),
        }
    }
    (session, shown)
}

/// The causes of the `frame-rate-fell` records `session` said.
fn fallen(session: &mut Session<SlowGpu>) -> Vec<String> {
    session
        .take_records()
        .into_iter()
        .filter(|record| record.message == &FRAME_RATE_FELL)
        .map(|record| {
            assert_eq!(record.field("ATOMOS_OUTPUT"), Some("HEADLESS-1"));
            record.field("ATOMOS_CAUSE").unwrap_or("none").to_owned()
        })
        .collect()
}

#[test]
fn a_gpu_slower_than_two_refreshes_makes_the_rate_fall_said_once_with_its_cause() {
    // Breaker: drawn within a refresh, every frame is shown at its blank,
    // and nothing falls.
    let (mut session, _) = animated(8_000, 150, false);
    assert_eq!(fallen(&mut session), Vec::<String>::new());
    // Drawn in three refreshes and a bit, a frame is shown every fourth
    // blank -- 15 a second, where the animation wants 60. The headless
    // screen draws with Mesa's software rasteriser, which the table names
    // first.
    let (mut session, shown) = animated(3 * 16_667 + 2_000, 45, false);
    let (first, last) = (shown[0], shown[shown.len() - 1]);
    assert!(last - first > 2_000_000, "{first} to {last}");
    assert_eq!(fallen(&mut session), ["software-rendering"]);
    // The session's end says the output's frames, with the drop counted.
    session.finish_record(last);
    let records = session.take_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].message, &FRAMES_PRESENTED);
    assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("45"));
    assert_eq!(records[0].field("ATOMOS_RENDERER"), Some("software"));
    assert_eq!(
        records[0].field("ATOMOS_DROPS_SOFTWARE_RENDERING"),
        Some("1")
    );
    // Each flip saying the GPU failed its frame, the failure is the cause,
    // first in the table.
    let (mut session, _) = animated(3 * 16_667 + 2_000, 45, true);
    assert_eq!(fallen(&mut session), ["gpu-reset"]);
}

/// Requirement: M7.83 -- the session's frame record asks the hardware the
/// screen draws on, under the root it names, as the rate falls, and the
/// `frame-rate-fell` entry names what holds it back; the headless screen
/// draws with Mesa's software rasteriser, which the table names first, so
/// the reasons stand beside that cause here (the cause itself is the frame
/// record's unit tests'). Technique: an i915 GPU's files laid out under
/// the test's directory, with its breaker, the same GPU held back by
/// nothing. Oracle: `intel_gt_sysfs_pm.c`'s `throttle_reason_*`.
#[test]
fn the_gpu_drawn_on_is_asked_under_the_screen_s_root_as_the_rate_falls() {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let gt = root.path().join("sys/class/drm/card0/gt/gt0");
    std::fs::create_dir_all(&gt).expect("laid out");
    let held = |held: &str| {
        for file in [
            "throttle_reason_status",
            "throttle_reason_pl1",
            "throttle_reason_thermal",
        ] {
            std::fs::write(gt.join(file), held).expect("written");
        }
    };
    let hardware = Hardware {
        root: root.path().to_path_buf(),
        card: String::from("card0"),
    };
    let reasons_said = |hardware: Option<Hardware>| {
        let (mut session, _) = animated_on(3 * 16_667 + 2_000, 45, false, hardware);
        session
            .take_records()
            .into_iter()
            .filter(|record| record.message == &FRAME_RATE_FELL)
            .map(|record| {
                (
                    record.field("ATOMOS_CAUSE").unwrap_or("none").to_owned(),
                    record.field("ATOMOS_THROTTLE_REASONS").map(str::to_owned),
                )
            })
            .collect::<Vec<_>>()
    };
    held("1\n");
    assert_eq!(
        reasons_said(Some(hardware.clone())),
        [(
            String::from("software-rendering"),
            Some(String::from("card0/gt0:pl1 card0/gt0:thermal"))
        )]
    );
    // Breaker: held back by nothing.
    held("0\n");
    assert_eq!(
        reasons_said(Some(hardware)),
        [(String::from("software-rendering"), None)]
    );
    // A screen of no hardware asks none.
    assert_eq!(
        reasons_said(None),
        [(String::from("software-rendering"), None)]
    );
}

#[test]
fn the_loop_waits_for_the_frame_record_s_deadline_where_it_comes_first() {
    // A frame on its way: the session's own next time is the bound of its
    // flip, a second after its commit; the record judges the head before.
    let (session, now) = first_frame(START_US, 0);
    let at = now.now();
    let own = session.deadline().expect("the flip's bound");
    let record = session.record_deadline().expect("the record's judgement");
    assert!(record < own, "the record's {record}, the session's {own}");
    let until = Duration::from_micros(u64::try_from(record - at).expect("ahead"));
    assert_eq!(wait_of(&session, at, until * 2), until);
    // Never longer than the turn's longest.
    assert_eq!(wait_of(&session, at, until / 2), until / 2);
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
/// taking `commit_us`; and the test's clock.
fn first_frame(start: i64, commit_us: i64) -> (Session<SlowGpu>, Stepped) {
    let screen = slow_gpu(start, 2_000, commit_us);
    let clock = screen.clock.clone();
    let mut session = Session::new(screen, us(), None).expect("a session");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame");
    session.take_said();
    (session, clock)
}

/// Flips the frame in flight at `at` with `drawing`, and draws the next.
fn flip_with(session: &mut Session<SlowGpu>, now: &Stepped, at: i64, drawing: Drawing) {
    now.reach(at);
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
        now.reach(due);
        session.advance(due).expect("the next frame");
    }
    assert!(session.screen().is_busy(0), "the next frame drawn");
}

/// The warnings the session said since the last call: each one's message
/// by its name, and its text.
fn warnings(session: &mut Session<SlowGpu>) -> Vec<(&'static str, String)> {
    said_at(session, Priority::Warning)
}

#[test]
fn a_frame_the_gpu_failed_or_left_unfinished_is_said_once_until_one_is_drawn_whole() {
    let start = START_US;
    let (mut session, now) = first_frame(start, 0);
    flip_with(
        &mut session,
        &now,
        start + 16_667,
        Drawing::Failed(Errno::IO),
    );
    assert_eq!(
        warnings(&mut session),
        [(
            COMPOSITOR_FRAME_FAULT.name,
            String::from(
                "a frame of HEADLESS-1 was shown though the GPU failed to draw it \
                 (Input/output error (os error 5)): its driver reset the GPU or cancelled \
                 the work"
            )
        )]
    );
    // The same fault again is the same fault: said once.
    flip_with(&mut session, &now, start + 2 * 16_667, Drawing::Unfinished);
    assert_eq!(warnings(&mut session), Vec::<(&str, String)>::new());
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
        [(
            COMPOSITOR_FRAME_FAULT.name,
            String::from(
                "a frame of HEADLESS-1 was shown before the GPU finished drawing it: the \
                 display did not wait for its buffer's fences"
            )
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
    assert_eq!(warnings(&mut session), Vec::<(&str, String)>::new());
    flip_with(
        &mut session,
        &now,
        start + 6 * 16_667,
        Drawing::Finished(start + 6 * 16_667 + 1),
    );
    assert_eq!(
        warnings(&mut session),
        [(
            COMPOSITOR_FRAME_FAULT.name,
            String::from(
                "a frame of HEADLESS-1 was shown before the GPU finished drawing it: the \
                 display did not wait for its buffer's fences"
            )
        )]
    );
    // A buffer that says nothing is no fault.
    flip_with(&mut session, &now, start + 7 * 16_667, Drawing::Unknown);
    flip_with(&mut session, &now, start + 8 * 16_667, Drawing::Unfinished);
    assert_eq!(warnings(&mut session).len(), 1);
}

#[test]
fn a_frame_whose_drawing_never_ends_is_said_once_after_its_bound_and_nothing_more_is_drawn() {
    let start = START_US;
    let (mut session, now) = first_frame(start, 0);
    // The frame waits for its flip: the session's next deadline is the
    // bound past which it says so, counted from its commit -- the time
    // drawing it on the processor took after its dispatch.
    let bound = session.deadline().expect("the bound");
    assert_eq!(bound, start + FLIP_OVERDUE_US);
    now.reach(bound - 1);
    session.advance(bound - 1).expect("nothing due");
    assert_eq!(warnings(&mut session), Vec::<(&str, String)>::new());
    now.reach(bound);
    session.advance(bound).expect("the bound");
    assert_eq!(
        warnings(&mut session),
        [(
            COMPOSITOR_FLIP_OVERDUE.name,
            String::from(
                "a frame of HEADLESS-1 has waited 1000 ms for its page flip: the GPU has \
                 not finished drawing it, or the display has not shown it; nothing more is \
                 drawn there until it has"
            )
        )]
    );
    // Said once: nothing more is due, and nothing more was drawn.
    assert_eq!(session.deadline(), None);
    now.reach(start + 10 * FLIP_OVERDUE_US);
    session
        .advance(start + 10 * FLIP_OVERDUE_US)
        .expect("nothing");
    assert_eq!(warnings(&mut session), Vec::<(&str, String)>::new());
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
    let commit_us = FLIP_OVERDUE_US + FLIP_OVERDUE_US / 10;
    let start = START_US;
    let (mut session, now) = first_frame(start, commit_us);
    let deadline = session.deadline().expect("the bound");
    assert_eq!(deadline, start + commit_us + FLIP_OVERDUE_US);
    session
        .advance(start + FLIP_OVERDUE_US)
        .expect("not yet due");
    assert_eq!(warnings(&mut session), Vec::<(&str, String)>::new());
    now.reach(deadline);
    session.advance(deadline).expect("the bound");
    assert_eq!(warnings(&mut session).len(), 1);
}

/// The entries of `priority` the session said since the last call: each
/// one's message by its name, and its text.
fn said_at(session: &mut Session<SlowGpu>, priority: Priority) -> Vec<(&'static str, String)> {
    session
        .take_said()
        .parts()
        .into_iter()
        .filter(|(said, _, _)| *said == priority)
        .map(|(_, message, line)| (message.name, line))
        .collect()
}

#[test]
fn a_head_s_first_frame_says_once_what_its_frames_are_timed_by() {
    // Fences that say when the drawing ended: said as a notice.
    let start = START_US;
    let (mut session, now) = first_frame(start, 0);
    flip_with(
        &mut session,
        &now,
        start + 16_667,
        Drawing::Finished(start + 2_000),
    );
    assert_eq!(
        said_at(&mut session, Priority::Notice),
        [(
            COMPOSITOR_FRAMES_TIMED_BY_FENCES.name,
            String::from("the frames of HEADLESS-1 are timed by the fences of their buffers")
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
        Vec::<(&str, String)>::new()
    );
    // Fences that cannot be read: the fallback to the commits is a warning.
    let (mut session, now) = first_frame(start, 0);
    flip_with(&mut session, &now, start + 16_667, Drawing::Unknown);
    assert_eq!(
        warnings(&mut session),
        [(
            COMPOSITOR_FRAMES_TIMED_BY_COMMITS.name,
            String::from(
                "the frames of HEADLESS-1 are timed by their commits alone: their buffers' \
                 fences cannot be read, so the time a GPU takes to draw them is not counted"
            )
        )]
    );
    flip_with(&mut session, &now, start + 2 * 16_667, Drawing::Unknown);
    assert_eq!(warnings(&mut session), Vec::<(&str, String)>::new());
}

#[test]
fn the_later_of_a_frame_s_commit_and_its_drawing_s_end_times_it_and_is_counted() {
    // A frame whose commit takes the processor some milliseconds, and
    // whose fences signalled at its dispatch, before the commit -- as a
    // buffer the processor drew, with the kernel's stub fence, does.
    let commit_us = FLIP_OVERDUE_US / 250;
    let start = START_US;
    let (mut session, now) = first_frame(start, commit_us);
    let shown = now.now();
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
    let later = now.now() + 100_000;
    flip_with(&mut session, &now, later, Drawing::Finished(later));
    assert_eq!(session.statistics().fenced(), 2);
    assert_eq!(session.statistics().fenced_by_commit(), 1);
    // A frame whose fences say nothing is not counted at all.
    flip_with(&mut session, &now, later + 16_667, Drawing::Unknown);
    assert_eq!(session.statistics().fenced(), 2);
}
