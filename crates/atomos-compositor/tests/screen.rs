// SPDX-License-Identifier: GPL-3.0-or-later

//! A session over screens other than the headless one: one whose frames
//! are shown when a page flip says so, as a DRM device's are, one whose
//! source the loop refuses, and one whose device logind can take away, as
//! it takes DRM's master; and what the listening socket brings.

mod common;

use std::cell::RefCell;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use atomos_compositor::capture::{self, Asked, Delivery};
use atomos_compositor::compose::{Check, Composer, Target};
use atomos_compositor::desktop::Desktop;
use atomos_compositor::frame_clock::State;
use atomos_compositor::headless::Headless;
use atomos_compositor::logind::Logind;
use atomos_compositor::paint::View;
use atomos_compositor::session::{
    Drawing, Error, FLIP_OVERDUE_US, Flip, Head, Rendered, SWITCH_WAIT_US, Screen, Seat, Session,
};
use atomos_compositor::time::{Clock, now_us};
use atomos_event_loop::{EventLoop, Generic, LoopHandle, PostAction};
use atomos_graphics::{
    Colour, Display, Error as GraphicsError, Frame, Offscreen, Rect, Renderer, Size,
};
use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::output::Scale;
use atomos_wayland::socket::Accepted;
use atomos_wayland_protocols::role::ShellRole;
use wayland_client::protocol::wl_callback;

use common::clock::{START_US, Stepped};
use common::devices::{FakeDevices, Played, Queued};
use common::keyboard::us;
use common::logind::{
    Calls, FakeLogind, Keeping, Say, said_by_logind, seat, seat_with, system_bus,
};
use common::screen::headless;
use common::world::{Feedback, Window, World, background, covers, cursor_drawn, near};

/// The kernel's key numbers of Control+Alt+F3 and F4, which switch to the
/// third and the fourth virtual terminal.
const KEY_LEFTCTRL: u32 = 29;
const KEY_LEFTALT: u32 = 56;
const KEY_F3: u32 = 61;
const KEY_F4: u32 = 62;

/// A headless screen whose frames are shown when the test flips them:
/// what [`Screen::render`] returns of a frame drawn is
/// [`Rendered::Flipping`], and the screen is busy until its flip is read.
#[derive(Debug)]
struct Flipping {
    inner: Headless,
    busy: bool,
    flips: Vec<Flip>,
    /// How often the session read the screen's clock.
    clock_reads: std::cell::Cell<u64>,
}

/// The DRM card the test screen's GPU is said to be: the first card,
/// whose clock the frame records read where its driver says one.
const CARD: atomos_compositor::logind::DeviceNumber = atomos_compositor::logind::DeviceNumber {
    major: 226,
    minor: 0,
};

impl Screen for Flipping {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.clock_reads.set(self.clock_reads.get() + 1);
        self.inner.now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner
            .heads()
            .into_iter()
            .map(|head| Head {
                device: Some(CARD),
                ..head
            })
            .collect()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
    ) -> Result<Rendered, Error> {
        if self.inner.render(head, desktop, view, interval_us)? == Rendered::Unchanged {
            return Ok(Rendered::Unchanged);
        }
        self.busy = true;
        Ok(Rendered::Flipping)
    }

    fn is_busy(&self, head: usize) -> bool {
        self.busy || self.inner.is_busy(head)
    }

    fn flips(&mut self) -> Result<Vec<(usize, Flip)>, Error> {
        self.busy = false;
        Ok(std::mem::take(&mut self.flips)
            .into_iter()
            .map(|time| (0, time))
            .collect())
    }
}

/// A screen whose source is a regular file, which epoll refuses.
#[derive(Debug)]
struct Refusing(Headless);

impl Screen for Refusing {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.0.now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.0.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.0.renderer()
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.0.blank()
    }

    fn unblank(&mut self) {
        self.0.unblank();
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
    ) -> Result<Rendered, Error> {
        self.0.render(head, desktop, view, interval_us)
    }

    fn register<T: Screen + 'static>(&self, handle: &LoopHandle<Session<T>>) -> Result<(), Error> {
        let file = OwnedFd::from(File::open("/proc/self/stat")?);
        handle.insert_source(Generic::new(file), |(), _: &mut Session<T>| {
            Ok(PostAction::Continue)
        })?;
        Ok(())
    }
}

/// A headless screen whose device logind can take away: without DRM's
/// master (`master` false) it refuses every frame as a DRM device does;
/// paused, it is busy. It keeps whether it was told to draw or not, how
/// many frames it had drawn each time it was told to renew its buffers,
/// and -- where it reads a test's logind (`logind`) -- what logind had been
/// asked by the time it was told to let go of the picture.
#[derive(Debug)]
struct Mastered {
    inner: Headless,
    broken: bool,
    master: bool,
    active: bool,
    told: Vec<bool>,
    renders: usize,
    invalidated: usize,
    renewed: Vec<usize>,
    logind: Option<Calls>,
    asked_when_left: Vec<Vec<String>>,
}

impl Mastered {
    fn new() -> Self {
        Self {
            inner: headless(),
            broken: false,
            master: true,
            active: true,
            told: Vec::new(),
            renders: 0,
            invalidated: 0,
            renewed: Vec::new(),
            logind: None,
            asked_when_left: Vec::new(),
        }
    }

    /// One that reads what `logind` was asked whenever it is told to let
    /// go of the picture.
    fn reading(logind: &FakeLogind) -> Self {
        Self {
            logind: Some(logind.record()),
            ..Self::new()
        }
    }
}

impl Screen for Mastered {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.inner.now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
    ) -> Result<Rendered, Error> {
        if self.broken {
            return Err(Error::Io(std::io::Error::other("the device is gone")));
        }
        if !self.master {
            return Err(Error::Away);
        }
        self.renders += 1;
        self.inner.render(head, desktop, view, interval_us)
    }

    fn is_busy(&self, head: usize) -> bool {
        !self.active || self.inner.is_busy(head)
    }

    fn set_active(&mut self, active: bool) {
        self.active = active;
        self.told.push(active);
        if !active && let Some(logind) = &self.logind {
            self.asked_when_left.push(logind.read());
        }
    }

    fn renew(&mut self) {
        self.renewed.push(self.renders);
    }

    fn invalidate(&mut self) {
        self.invalidated += 1;
        self.inner.invalidate();
    }
}

#[test]
fn a_frame_is_presented_when_its_page_flip_is_read() {
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
        clock_reads: std::cell::Cell::new(0),
    };
    let mut session = Session::new(screen, us(), None).expect("a session");
    // The first frame: the desktop starts damaged, the background to draw.
    let start = now_us().expect("the clock");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame drawn");
    assert!(session.screen().is_busy(0), "the frame waits for its flip");
    assert_eq!(session.clock().state(), State::DispatchedOne);
    // Nothing is due before the flip but the bound past which it is said
    // overdue, a second after its commit: no time is known, no frame may
    // start.
    let bound = session.deadline().expect("the bound");
    let committed = now_us().expect("the clock");
    assert!(
        (start + FLIP_OVERDUE_US..=committed + FLIP_OVERDUE_US).contains(&bound),
        "the bound {} us after the dispatch",
        bound - start
    );
    // The flip: the frame drawn is shown.
    let later = now_us().expect("the clock");
    session.screen().flips.push(Flip {
        time_us: later,
        sequence: 7,
        drawing: Drawing::Unknown,
    });
    session.flipped(later).expect("the flip read");
    assert!(!session.screen().is_busy(0));
    assert_eq!(
        session.clock().state(),
        State::Idle,
        "the frame was presented at its flip"
    );
    // A flip read with no frame drawn waiting is no frame's.
    session.screen().flips.push(Flip {
        time_us: now_us().expect("the clock"),
        sequence: 8,
        drawing: Drawing::Unknown,
    });
    session
        .flipped(now_us().expect("the clock"))
        .expect("a flip of no frame read");
    assert_eq!(session.clock().state(), State::Idle);
}

/// A world of one window on a [`Flipping`] screen whose clock the test
/// moves, the background the session started with shown; and the clock.
fn flipping_on_a_stepped_clock() -> (World<Flipping>, Window, Stepped) {
    let clock = Stepped::new();
    let screen = Flipping {
        inner: Headless::new(
            atomos_graphics::Size {
                width: 64,
                height: 48,
            },
            Scale::ONE,
            60_000,
            clock.clone(),
        )
        .expect("a headless screen"),
        busy: false,
        flips: Vec::new(),
        clock_reads: std::cell::Cell::new(0),
    };
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock.clone());
    let window = world.window();
    // The background, drawn as the session started, is shown.
    assert!(world.session.screen().is_busy(0));
    flipped_now(&mut world, &clock);
    (world, window, clock)
}

/// The frame waiting for its flip shown now, on `clock`.
fn flipped_now(world: &mut World<Flipping>, clock: &Stepped) {
    flipped_now_at(world, clock, (1, Drawing::Unknown));
}

/// The frame waiting for its flip shown now, on `clock`, at the blank the
/// output's counter numbers `sequence`, its fences saying `drawing`.
fn flipped_now_at(
    world: &mut World<Flipping>,
    clock: &Stepped,
    (sequence, drawing): (u64, Drawing),
) {
    let shown = clock.now();
    world.session.screen().flips.push(Flip {
        time_us: shown,
        sequence,
        drawing,
    });
    world.session.flipped(shown).expect("the flip read");
}

/// A frame of `window` showing `pixel`, committed once `idle_us` passed
/// since the last flip, drawn when the session's clock says it is due,
/// and flipped `late_us` after it was drawn.
fn frame_flipped(
    world: &mut World<Flipping>,
    window: &Window,
    clock: &Stepped,
    pixel: u32,
    times: (i64, i64),
) {
    frame_flipped_at(world, window, clock, pixel, times, (1, None));
}

/// [`frame_flipped`], its flip at the blank numbered `sequence`, its
/// fences saying the GPU finished it `fenced_us` after it was drawn where
/// they say.
fn frame_flipped_at(
    world: &mut World<Flipping>,
    window: &Window,
    clock: &Stepped,
    pixel: u32,
    (idle_us, late_us): (i64, i64),
    (sequence, fenced_us): (u64, Option<i64>),
) {
    clock.advance(idle_us);
    let buffer = world.buffer(8, 8, pixel);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 8, 8);
    window.surface.commit();
    let drawn = world.session.statistics().drawn();
    world.until_session(
        |session| session.statistics().drawn() > drawn,
        "a frame drawn",
    );
    let drawn_us = clock.now();
    clock.advance(late_us);
    let drawing = fenced_us.map_or(Drawing::Unknown, |fenced_us| {
        Drawing::Finished(drawn_us + fenced_us)
    });
    flipped_now_at(world, clock, (sequence, drawing));
}

/// A refresh of the tests' 60 Hz screen, in microseconds.
const REFRESH_US: i64 = 16_667;

/// Twelve refreshes of 60 Hz, past the three the clock aims a frame ahead
/// at the most: the blank a frame flipped this long after it was drawn was
/// aimed at is long past.
const LONG_PAST_US: i64 = 200_000;

#[test]
fn a_frame_shown_after_the_blank_it_was_aimed_at_is_counted_late() {
    let (mut world, window, clock) = flipping_on_a_stepped_clock();
    // The first frames, each committed as the one before is shown and
    // flipped as soon as it is drawn, teach the clock the display's grid
    // and how long a frame takes; from then on each is aimed at a blank.
    for pixel in [0xff00_0001, 0xff00_0002, 0xff00_0003] {
        frame_flipped(&mut world, &window, &clock, pixel, (0, 0));
    }
    let before = world.session.statistics().clone();
    assert_eq!(
        (before.presented(), before.late()),
        (4, 0),
        "{}",
        before.said()
    );
    frame_flipped(&mut world, &window, &clock, 0xff00_0004, (0, LONG_PAST_US));
    let statistics = world.session.statistics();
    assert_eq!(
        (statistics.presented(), statistics.late()),
        (5, 1),
        "{}",
        statistics.said()
    );
}

/// The frame records the session said at debug priority since it was
/// last asked, read by the fluidity harness's own reader (FL-15): one
/// list a line said.
fn records_said<S: Screen>(
    world: &mut World<S>,
) -> Vec<Vec<atomos_frametrace::compositor::Record>> {
    world
        .session
        .take_said()
        .into_iter()
        .filter(|(priority, _)| *priority == Priority::Debug)
        .map(|(_, line)| atomos_frametrace::compositor::read(&line).expect("FL-15's records"))
        .collect()
}

#[test]
fn each_signal_the_session_takes_does_what_it_asks() {
    use atomos_compositor::session::{CHECK_SIGNAL, log_level_signals};
    let (mut world, _window, _clock) = flipping_on_a_stepped_clock();
    let [debug, configured] = log_level_signals();
    world.session.signalled(CHECK_SIGNAL);
    assert!(world.session.is_checking());
    world.session.signalled(CHECK_SIGNAL);
    assert!(!world.session.is_checking());
    world.session.signalled(debug);
    assert!(world.session.is_recording_frames());
    world.session.signalled(configured);
    assert!(!world.session.is_recording_frames());
    assert!(!world.session.is_stopping());
    world
        .session
        .signalled(atomos_syscall_process::process::Signal::TERM);
    assert!(world.session.is_stopping());
}

#[test]
fn at_the_bound_the_frames_shown_are_said_and_the_rest_as_the_screen_is_given_up() {
    // Technique: state transition on the test's clock; oracle: the frames
    // the test drew and flipped, counted.
    use atomos_compositor::frame_records::BOUND;
    let (mut world, window, clock) = flipping_on_a_stepped_clock();
    world.session.set_frame_records(true);
    let _ = world.session.take_said();
    // Drawn and flipped, but the last, which is drawn and waits for its
    // flip as the bound is reached.
    for pixel in 0..u32::try_from(BOUND).expect("small") {
        clock.advance(REFRESH_US);
        let buffer = world.buffer(8, 8, 0xff00_0000 | pixel);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 8, 8);
        window.surface.commit();
        let drawn = world.session.statistics().drawn();
        world.until_session(
            |session| session.statistics().drawn() > drawn,
            "a frame drawn",
        );
        if pixel + 1 < u32::try_from(BOUND).expect("small") {
            flipped_now(&mut world, &clock);
        }
    }
    let lines = records_said(&mut world);
    assert_eq!(
        lines.iter().map(Vec::len).collect::<Vec<_>>(),
        [BOUND - 1],
        "{lines:?}"
    );
    assert!(lines[0].iter().all(|record| record.presented.is_some()));
    // The frame on its way is said as the session gives its screen up.
    world.session.give_up_screen();
    let rest = records_said(&mut world);
    assert_eq!(
        rest.iter().map(Vec::len).collect::<Vec<_>>(),
        [1],
        "{rest:?}"
    );
    assert_eq!(rest[0][0].frame, lines[0][BOUND - 2].frame + 1);
    assert_eq!(rest[0][0].presented, None);
}

/// The profile of a frame the stepped clock drew: drawn in the test's no
/// time, on a processor of the machine, by a thread that ran no longer
/// than the test has; its GPU's clock what the machine's sysfs says of the
/// test's card -- nothing, but on a machine whose first card is i915's.
fn profiled(record: &atomos_frametrace::compositor::Record) {
    let profile = record.profile.expect("a profile");
    let gpu_mhz: Option<u32> = std::fs::read_to_string("/sys/dev/char/226:0/gt_act_freq_mhz")
        .ok()
        .and_then(|text| text.trim().parse().ok());
    assert_eq!(profile.render_us, 0);
    // The clock is read as each frame is committed and may move between
    // that and this read: only whether the card says one is compared.
    assert_eq!(profile.gpu_mhz.is_some(), gpu_mhz.is_some());
    assert!(profile.cpu.is_some(), "{profile:?}");
    assert!(
        profile
            .run_us
            .is_some_and(|run_us| (0..10_000_000).contains(&run_us)),
        "{profile:?}"
    );
}

#[test]
fn off_a_frame_reads_nothing_for_the_records() {
    // Requirement: off, the records cost a frame the test of a flag
    // (decision 0256 amended). Technique: comparison of one frame drawn
    // with the records off and one with them on; oracle: the reads of the
    // screen's clock, which the records alone add one to -- the time of
    // the frame's dispatch.
    let (mut world, window, clock) = flipping_on_a_stepped_clock();
    let reads = |world: &mut World<Flipping>, pixel| {
        let before = world.session.screen().clock_reads.get();
        frame_flipped(world, &window, &clock, pixel, (0, 0));
        world.session.screen().clock_reads.get() - before
    };
    // The clock's first frames out of the way: each later one alike.
    for pixel in [0xff00_0001, 0xff00_0002, 0xff00_0003] {
        reads(&mut world, pixel);
    }
    let off = reads(&mut world, 0xff00_0004);
    world.session.set_frame_records(true);
    let on = reads(&mut world, 0xff00_0005);
    assert_eq!(on, off + 1, "off {off}, on {on}");
}

#[test]
fn switched_on_each_frame_is_said_as_it_was_aimed_drawn_committed_and_shown() {
    // Technique: state transition on the test's clock, the records read
    // back by the harness's reader; oracle: the times the test drew and
    // flipped each frame at, the blank numbers its flips gave, and the
    // blank each frame was aimed at.
    let (mut world, window, clock) = flipping_on_a_stepped_clock();
    for pixel in [0xff00_0001, 0xff00_0002, 0xff00_0003] {
        frame_flipped(&mut world, &window, &clock, pixel, (0, 0));
    }
    // Off, as the compositor starts: nothing is recorded or said.
    assert!(!world.session.is_recording_frames());
    assert_eq!(records_said(&mut world), Vec::<Vec<_>>::new());
    world.session.set_frame_records(true);
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Notice,
            "the frame records are on: each frame is said at debug priority".to_owned()
        )]
    );
    // Two frames, each drawn at once and flipped: the first as it was
    // drawn, the second twelve refreshes later; the blank's counter past
    // 32 bits, whose low 32 bits DRM's events give.
    // The clock moves to each frame's dispatch as it is drawn: the time
    // of each is read once it is shown, less the delay its flip was given.
    frame_flipped_at(
        &mut world,
        &window,
        &clock,
        0xff00_0004,
        (0, 0),
        ((1 << 32) + 5, None),
    );
    let on_time_us = clock.now();
    frame_flipped_at(
        &mut world,
        &window,
        &clock,
        0xff00_0005,
        (0, LONG_PAST_US),
        ((1 << 32) + 6, Some(1_000)),
    );
    let late_us = clock.now();
    let late_drawn_us = late_us - LONG_PAST_US;
    // Kept below the bound, they are said as the records are switched off,
    // one line, before the notice.
    assert_eq!(records_said(&mut world), Vec::<Vec<_>>::new());
    world.session.set_frame_records(false);
    let said = world.session.take_said();
    assert_eq!(
        said.last(),
        Some(&(Priority::Notice, "the frame records are off".to_owned()))
    );
    let records = atomos_frametrace::compositor::read(&said[0].1).expect("FL-15's records");
    assert_eq!(said.len(), 2, "{said:?}");
    let [on_time, late] = records.as_slice() else {
        panic!("{records:?}")
    };
    assert_eq!(late.frame, on_time.frame + 1, "{records:?}");
    for (record, drawn_us, shown_us, sequence) in [
        (on_time, on_time_us, on_time_us, 5),
        (late, late_drawn_us, late_us, 6),
    ] {
        assert_eq!(record.output, 0);
        // Dispatched, drawn and committed at once, in the test's no time,
        // within a refresh of the clock's ready time.
        assert_eq!(
            (record.dispatch_us, record.cpu_us, record.submit_us),
            (drawn_us, 0, Some(drawn_us)),
            "{record:?}"
        );
        assert!((0..REFRESH_US).contains(&record.lateness_us), "{record:?}");
        // Aimed at the next blank, a refresh at most ahead, and due before it.
        let target_us = record.target_us.expect("a target");
        assert!(
            (drawn_us + 1..=drawn_us + REFRESH_US).contains(&target_us),
            "{record:?}"
        );
        assert!(
            record
                .deadline_us
                .is_some_and(|deadline| deadline <= target_us),
            "{record:?}"
        );
        let presented = record.presented.expect("shown");
        assert_eq!(
            (presented.sequence, presented.time_us, presented.vsync),
            (sequence, shown_us, true),
            "{record:?}"
        );
        assert_eq!(
            (
                record.target_sequence,
                record.gpu_us,
                &record.planes,
                &record.rejected
            ),
            (None, None, &None, &None)
        );
        profiled(record);
    }
    // The GPU's end of each, where the fences said it: the first's said
    // nothing, the second's a millisecond after it was drawn.
    assert_eq!(
        (on_time.drawn_us, late.drawn_us),
        (None, Some(late_drawn_us + 1_000))
    );
    // The frame flipped as it was drawn was shown before its blank; the
    // one flipped twelve refreshes later, past it.
    assert_eq!(on_time.missed, Some(false), "{on_time:?}");
    assert_eq!(late.missed, Some(true), "{late:?}");
    // Off: the next frame goes unrecorded.
    frame_flipped(&mut world, &window, &clock, 0xff00_0006, (0, 0));
    assert_eq!(records_said(&mut world), Vec::<Vec<_>>::new());
}

#[test]
fn a_frame_drawn_at_once_after_an_idle_refresh_is_aimed_at_no_blank_and_never_late() {
    // Committed more than a refresh after the last frame was shown, a frame
    // is drawn at once, for the first blank the display can still make, as
    // Mutter's clock draws one after an idle while (`should_update_now`):
    // no blank was aimed at, so none was missed, however late it is shown.
    // What a frame aimed at a blank does is the test above's.
    let (mut world, window, clock) = flipping_on_a_stepped_clock();
    for pixel in [0xff00_0001, 0xff00_0002, 0xff00_0003] {
        frame_flipped(&mut world, &window, &clock, pixel, (0, 0));
    }
    frame_flipped(
        &mut world,
        &window,
        &clock,
        0xff00_0004,
        (2 * REFRESH_US, LONG_PAST_US),
    );
    let statistics = world.session.statistics();
    assert_eq!(
        (statistics.presented(), statistics.late()),
        (5, 0),
        "{}",
        statistics.said()
    );
}

#[test]
fn a_screen_whose_source_the_loop_refuses_is_a_loop_error() {
    let mut session = Session::new(Refusing(headless()), us(), None).expect("a session");
    let event_loop = EventLoop::<Session<Refusing>>::new().expect("a loop");
    let refused = session
        .screen()
        .register(&event_loop.handle())
        .expect_err("a regular file is no source");
    assert!(matches!(refused, Error::Loop(_)), "{refused:?}");
    assert_eq!(refused.to_string(), "the event loop failed");
}

#[test]
fn what_the_socket_brings_is_served_or_said() {
    let mut session = Session::new(headless(), us(), None).expect("a session");
    // A stream the display cannot watch: a regular file, which epoll
    // refuses.
    let file = OwnedFd::from(File::open("/proc/self/stat").expect("a file"));
    session.accept(Accepted::Client(UnixStream::from(file)));
    session.accept(Accepted::Refused {
        pause: Duration::from_millis(10),
        said: None,
    });
    session.accept(Accepted::Refused {
        pause: Duration::from_millis(10),
        said: Some((Priority::Error, String::from("refused"))),
    });
    session.accept(Accepted::Resumed((Priority::Info, String::from("again"))));
    let (client, server) = UnixStream::pair().expect("a socket pair");
    session.accept(Accepted::Client(server));
    let said = session.take_said();
    assert_eq!(said.len(), 3, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0].1.starts_with("a client could not be served: "),
        "{said:?}"
    );
    assert_eq!(said[1], (Priority::Error, String::from("refused")));
    assert_eq!(said[2], (Priority::Info, String::from("again")));
    // The pair's client is served: the display answers its sync.
    let connection = wayland_client::Connection::from_socket(client).expect("a client");
    let mut queue = connection.new_event_queue::<Synced>();
    let _sync = connection.display().sync(&queue.handle(), ());
    connection.flush().expect("sent");
    session
        .dispatch_clients(now_us().expect("the clock"))
        .expect("the client read");
    session.flush();
    let mut synced = Synced(false);
    queue.blocking_dispatch(&mut synced).expect("answered");
    assert!(synced.0, "the sync was answered");
}

/// Whether the client's sync was answered.
struct Synced(bool);

impl wayland_client::Dispatch<wl_callback::WlCallback, ()> for Synced {
    fn event(
        state: &mut Self,
        _callback: &wl_callback::WlCallback,
        event: wl_callback::Event,
        (): &(),
        _connection: &wayland_client::Connection,
        _handle: &wayland_client::QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            state.0 = true;
        }
    }
}

#[test]
fn a_frame_whose_flip_was_lost_away_from_the_front_is_presented_on_coming_back() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
        clock_reads: std::cell::Cell::new(0),
    };
    let mut session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    let start = now_us().expect("the clock");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame drawn");
    assert_eq!(session.clock().state(), State::DispatchedOne);
    // Away and back before its flip came: it never will.
    for (active, said) in [
        (false, "the session left the front"),
        (true, "the session is in front again"),
    ] {
        fake.say(Say::Active(active, !active));
        let started = std::time::Instant::now();
        loop {
            session
                .read_logind(now_us().expect("the clock"))
                .expect("logind read");
            if session.take_said().iter().any(|(_, line)| line == said) {
                break;
            }
            assert!(started.elapsed() < Timeout::Answer.duration(), "{said}");
        }
    }
    session
        .advance(now_us().expect("the clock"))
        .expect("the frame presented");
    // Presented when it came back, which also scheduled the whole screen
    // to be drawn anew.
    assert_eq!(session.clock().state(), State::Scheduled);
}

#[test]
fn a_frame_refused_for_want_of_drm_s_master_is_dropped_and_answered_on_coming_back() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let session = Session::new(Mastered::new(), us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    let renders = world.session.screen().renders;
    // The frame records on: a frame dropped is not theirs, nothing was
    // drawn or committed of it.
    world.session.set_frame_records(true);
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Notice,
            "the frame records are on: each frame is said at debug priority".to_owned()
        )]
    );
    // logind took DRM's master for another session, and has not said so
    // yet: a client's frame is refused.
    world.session.screen().master = false;
    let frames = world.told.done.len();
    let buffer = world.buffer(30, 20, 0xff00_ff00);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 30, 20);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    let started = std::time::Instant::now();
    while world.session.screen().told.is_empty() {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never refused"
        );
    }
    assert!(!world.session.is_stopping());
    assert_eq!(world.session.screen().told, [false]);
    assert_eq!(world.session.screen().renders, renders);
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Notice,
            "a frame was dropped: the screen is another session's now".to_owned()
        )]
    );
    // Switched off, the records keep nothing to say: the dropped frame was
    // never recorded.
    world.session.set_frame_records(false);
    assert_eq!(
        world.session.take_said(),
        [(Priority::Notice, "the frame records are off".to_owned())]
    );
    // Nothing is drawn, nor answered, until the session is back.
    world.pump();
    assert_eq!(world.told.done.len(), frames);
    fake.say(Say::Active(false, true));
    assert_eq!(
        said_by_logind(&mut world.session),
        [(Priority::Notice, "the session left the front".to_owned())]
    );
    world.session.screen().master = true;
    fake.say(Say::Active(true, false));
    assert_eq!(
        said_by_logind(&mut world.session),
        [(Priority::Notice, "the session is in front again".to_owned())]
    );
    world.until(
        |told| told.done.len() > frames,
        "the dropped frame answered",
    );
    let started = std::time::Instant::now();
    while world.session.screen().renders == renders {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never drawn anew"
        );
    }
    assert_eq!(world.session.screen().told, [false, false, true]);
    // Back in front, what the screen's buffers hold is the other
    // session's: it is told to draw whole, once.
    assert_eq!(world.session.screen().invalidated, 1);
}

/// Whether a session on `seat` starts away from the front: it draws
/// nothing and lets its devices go until logind says it is in front, and
/// then draws. `played` is what its devices were asked.
fn starts_away(seat: Seat, fake: &FakeLogind, played: &Rc<RefCell<Played>>) {
    let mut session = Session::new(Mastered::new(), us(), Some(seat)).expect("a session");
    assert!(!session.is_in_front());
    assert_eq!(session.screen().told, [false]);
    assert_eq!(
        played.borrow().calls,
        ["read", "set keyboard", "suspend", "read"]
    );
    assert_eq!(
        session.take_said(),
        [
            (
                Priority::Info,
                "the input device keyboard is found".to_owned()
            ),
            (
                Priority::Notice,
                "the session starts away from the front".to_owned()
            ),
        ]
    );
    let now = now_us().expect("the clock");
    session.dispatch_clients(now).expect("no clients");
    session.advance(now + 100_000).expect("nothing drawn");
    assert_eq!(session.screen().renders, 0);
    // What the screen shows is another session's: no picture of it.
    assert!(matches!(
        session.capture(
            Asked {
                area: None,
                cursor: false
            },
            now,
            Delivery {
                to: mpsc::channel().0,
                wake: None
            }
        ),
        Err(capture::Error::Away)
    ));
    fake.say(Say::Active(true, true));
    assert_eq!(
        said_by_logind(&mut session),
        [(Priority::Notice, "the session is in front again".to_owned())]
    );
    assert!(session.is_in_front());
    assert_eq!(session.screen().told, [false, true]);
    let started = std::time::Instant::now();
    while session.screen().renders == 0 {
        session
            .advance(now_us().expect("the clock"))
            .expect("a frame drawn");
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never drawn"
        );
    }
}

#[test]
fn a_session_started_on_a_terminal_not_in_front_is_away_until_logind_says_otherwise() {
    let bus = system_bus();
    let fake = FakeLogind::start(
        &bus,
        Keeping {
            active: false,
            ..Keeping::default()
        },
    );
    let devices = FakeDevices::holding(vec![Queued::Found("keyboard")]);
    let played = Rc::clone(&devices.played);
    starts_away(seat_with(&bus, devices), &fake, &played);
}

#[test]
fn a_session_switched_away_while_it_started_is_away_from_its_first_turn() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let mut logind = Logind::connect_to_session(Some(bus.address()), Some("31")).expect("logind");
    // The switch is said while the screen's device is taken.
    fake.say(Say::Active(false, true));
    let started = std::time::Instant::now();
    while logind.is_active() {
        let (device, _) = logind
            .take_device(std::path::Path::new("/dev/null"))
            .expect("the device");
        drop(device);
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never switched"
        );
    }
    let devices = FakeDevices::holding(vec![Queued::Found("keyboard")]);
    let played = Rc::clone(&devices.played);
    starts_away(Seat::with_devices(logind, devices), &fake, &played);
}

#[test]
fn a_screen_that_draws_no_check_says_none_with_the_check_on() {
    let mut session = Session::new(Mastered::new(), us(), None).expect("a session");
    session.set_checking(true);
    assert!(session.is_checking());
    assert_eq!(session.screen().check(0), Check::Off);
    assert_eq!(
        session.take_said(),
        [(
            Priority::Notice,
            "the check of every frame against it drawn whole is on".to_owned()
        )]
    );
}

#[test]
fn a_screen_that_fails_to_draw_otherwise_ends_the_session_with_its_error() {
    let mut screen = Mastered::new();
    screen.broken = true;
    let mut session = Session::new(screen, us(), None).expect("a session");
    session
        .dispatch_clients(now_us().expect("the clock"))
        .expect("no clients");
    let started = std::time::Instant::now();
    let error = loop {
        if let Err(error) = session.advance(now_us().expect("the clock")) {
            break error;
        }
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never drawn"
        );
    };
    let said = atomos_error::said(&error);
    assert!(said.ends_with("the device is gone"), "{said}");
    assert_eq!(session.screen().told, Vec::<bool>::new());
}

#[test]
fn a_capture_on_a_screen_that_flips_flashes_in_the_frames_after_it() {
    // A DRM device's way: each frame shown when its flip is read, and the
    // screen idle for seconds before the capture -- as a desktop with no
    // window is.
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
        clock_reads: std::cell::Cell::new(0),
    };
    let mut session = Session::new(screen, us(), None).expect("a session");
    let start = now_us().expect("the clock");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame drawn");
    session.screen().flips.push(Flip {
        time_us: start + 1_000,
        sequence: 1,
        drawing: Drawing::Unknown,
    });
    session.flipped(start + 1_000).expect("the flip read");
    assert_eq!(session.clock().state(), State::Idle);
    let at_us = start + 5_000_000;
    let _picture = session
        .capture(
            Asked {
                area: None,
                cursor: false,
            },
            at_us,
            Delivery {
                to: mpsc::channel().0,
                wake: None,
            },
        )
        .expect("a capture started");
    // Each frame after it, flipped a refresh later, until the flash ends.
    let mut flashed = 0;
    let mut now = at_us;
    for sequence in 2..202 {
        session.advance(now).expect("a frame");
        if session.desktop().flash().is_some() {
            flashed += 1;
        }
        now += 16_667;
        if session.screen().is_busy(0) {
            session.screen().flips.push(Flip {
                time_us: now,
                sequence,
                drawing: Drawing::Unknown,
            });
            session.flipped(now).expect("the flip read");
        }
    }
    assert!(flashed > 10, "the flash was drawn in {flashed} frame(s)");
    assert_eq!(session.desktop().flash(), None, "the flash ended");
}

/// A session on a [`Flipping`] screen, and a client of it.
fn flipping_world() -> World<Flipping> {
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
        clock_reads: std::cell::Cell::new(0),
    };
    World::serving(Session::new(screen, us(), None).expect("a session"))
}

/// Pumps until the screen is busy with a frame drawn and not yet flipped.
fn until_drawn(world: &mut World<Flipping>) {
    let started = std::time::Instant::now();
    while !world.session.screen().is_busy(0) {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "no frame drawn"
        );
    }
}

/// The frame drawn flipped now, with the retrace counter `sequence`: the
/// time of the flip.
fn flip(world: &mut World<Flipping>, sequence: u64) -> i64 {
    let time_us = now_us().expect("the clock");
    world.session.screen().flips.push(Flip {
        time_us,
        sequence,
        drawing: Drawing::Unknown,
    });
    world.session.flipped(time_us).expect("the flip read");
    time_us
}

#[test]
fn a_frame_a_flip_showed_is_presented_at_the_flip_s_time_and_counter_by_the_hardware() {
    let mut world = flipping_world();
    // The first frame, the background, out of the way.
    until_drawn(&mut world);
    flip(&mut world, 1);
    let window = world.window();
    let _feedback = world.feedback(&window.surface);
    let buffer = world.buffer(30, 20, 0xffff_0000);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 30, 20);
    window.surface.commit();
    // Each frame drawn flipped in turn, until the one showing the commit
    // was: its feedback is told only then.
    let mut sequence = 41;
    let time_us = loop {
        until_drawn(&mut world);
        world.pump();
        assert_eq!(world.told.feedback, [], "drawn, not yet shown");
        sequence += 1;
        let time_us = flip(&mut world, sequence);
        world.pump();
        if !world.told.feedback.is_empty() {
            break time_us;
        }
    };
    let interval_ns =
        u32::try_from(world.session.clock().refresh_interval_us() * 1000).expect("an interval");
    assert_eq!(
        world.told.feedback,
        [Feedback::Presented {
            time_us: u64::try_from(time_us).expect("a time"),
            refresh_ns: interval_ns,
            sequence,
            // Vsync, HwClock and HwCompletion.
            flags: 0x1 | 0x2 | 0x4,
        }]
    );
}

#[test]
fn a_lock_is_told_locked_only_once_a_frame_drawn_since_it_was_accepted_is_shown() {
    let mut world = flipping_world();
    let window = world.window();
    let buffer = world.buffer(30, 20, 0xffff_0000);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 30, 20);
    window.surface.commit();
    // Frames drawn and flipped until one showing the window is drawn, its
    // flip not yet come.
    let mut sequence = 0;
    loop {
        until_drawn(&mut world);
        if !not_background(&mut world).is_empty() {
            break;
        }
        sequence += 1;
        flip(&mut world, sequence);
        assert!(sequence < 10, "the window never drawn");
    }
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    assert!(world.session.desktop().awaits_lock_frame());
    // The frame flipped was drawn before the lock: it showed the window.
    flip(&mut world, sequence + 1);
    world.as_guest(&mut locker, World::pump);
    assert_eq!(locker.told.lock, Vec::<&str>::new());
    assert!(world.session.desktop().awaits_lock_frame());
    // The next frame, drawn locked -- the window's place drawn over --, and
    // flipped: now it is locked.
    until_drawn(&mut world);
    world.as_guest(&mut locker, World::pump);
    assert_eq!(locker.told.lock, Vec::<&str>::new(), "drawn, not yet shown");
    flip(&mut world, sequence + 2);
    world.as_guest(&mut locker, |world| {
        world.until(|told| told.lock == ["locked"], "the lock told locked");
    });
    assert!(!world.session.desktop().awaits_lock_frame());
}

#[test]
fn a_lock_whose_client_goes_before_its_frame_is_shown_leaves_the_session_locked() {
    let mut world = flipping_world();
    let window = world.window();
    let buffer = world.buffer(30, 20, 0xffff_0000);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 30, 20);
    window.surface.commit();
    // Frames drawn and flipped until one shows the window.
    let mut sequence = 0;
    loop {
        until_drawn(&mut world);
        sequence += 1;
        flip(&mut world, sequence);
        if !not_background(&mut world).is_empty() {
            break;
        }
        assert!(sequence < 10, "the window never shown");
    }
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    // A frame drawn locked, its flip not yet come, when the lock's client
    // goes: no lock waits for it any more.
    until_drawn(&mut world);
    assert!(world.session.desktop().awaits_lock_frame());
    drop(locker);
    world.until_session(
        |session| !session.desktop().awaits_lock_frame(),
        "the lock abandoned",
    );
    // Its flip tells no one, and the session stays locked.
    flip(&mut world, sequence + 1);
    assert!(world.session.desktop().is_locked());
    assert!(!world.session.desktop().awaits_lock_frame());
    // The solid colour alone shows: the frame the lock's going asks for
    // changes nothing on the screen, and so is neither drawn nor flipped
    // (rules R22.29).
    world.until_session(
        |session| session.clock().state() == State::Idle,
        "the frames settled",
    );
    assert_eq!(not_background(&mut world), Vec::<(i32, i32)>::new());
    assert!(world.session.desktop().is_locked());
}

/// The points of the last frame drawn showing other than the background,
/// the pointer's image aside.
fn not_background(world: &mut World<Flipping>) -> Vec<(i32, i32)> {
    let cursor = cursor_drawn(world.session.desktop());
    let size = world.session.screen().heads()[0].size;
    let pixels = world
        .session
        .screen()
        .inner
        .read()
        .expect("the screen read back");
    let width = i32::try_from(size.width).expect("a width");
    let height = i32::try_from(size.height).expect("a height");
    (0..height)
        .flat_map(|y| (0..width).map(move |x| (x, y)))
        .filter(|&(x, y)| !cursor.is_some_and(|at| covers(at, x, y)))
        .filter(|&(x, y)| {
            let at = usize::try_from((y * width + x) * 4).expect("an index");
            let pixel: [u8; 4] = pixels[at..at + 4].try_into().expect("four bytes");
            !near(pixel, background())
        })
        .collect()
}

#[test]
fn the_feedback_of_a_frame_dropped_for_want_of_drm_s_master_is_discarded() {
    let session = Session::new(Mastered::new(), us(), None).expect("a session");
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    world.session.screen().master = false;
    let _feedback = world.feedback(&window.surface);
    let buffer = world.buffer(30, 20, 0xff00_ff00);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 30, 20);
    window.surface.commit();
    world.until(|told| !told.feedback.is_empty(), "the feedback");
    assert_eq!(world.told.feedback, [Feedback::Discarded]);
    assert_eq!(world.session.screen().told, [false]);
}

/// A screen drawn through the compositor's own frames into a framebuffer
/// of its own. One that `forgets` claims
/// to keep the last frame and never does: each frame begins on a
/// new framebuffer cleared black, while its age says 1 -- what a driver that
/// misreports `EGL_EXT_buffer_age` would do, and what the check is there
/// to catch.
#[derive(Debug)]
struct Stored {
    renderer: Renderer,
    target: Storing,
    composer: Composer,
}

#[derive(Debug)]
struct Storing {
    framebuffer: Offscreen,
    size: Size,
    forgets: bool,
    drawn: bool,
}

impl Target for Storing {
    fn age(&mut self, _renderer: &mut Renderer) -> Result<u32, GraphicsError> {
        Ok(u32::from(self.drawn || self.forgets))
    }

    fn begin<'r>(&mut self, renderer: &'r mut Renderer) -> Result<Frame<'r>, GraphicsError> {
        if self.forgets {
            // A new framebuffer's pixels are undefined; GL may hand back
            // the memory of the one before, the frame it is to forget.
            self.framebuffer = renderer.offscreen(self.size)?;
            let mut frame = renderer.frame(&mut self.framebuffer)?;
            frame.clear(Colour::BLACK, &[Rect::of(self.size)]);
            frame.finish()?;
        }
        self.drawn = true;
        renderer.frame(&mut self.framebuffer)
    }
}

impl Stored {
    fn new(forgets: bool, size: Size) -> Self {
        let mut renderer =
            Renderer::new(&Display::surfaceless().expect("a display")).expect("a renderer");
        let framebuffer = renderer.offscreen(size).expect("a framebuffer");
        Self {
            renderer,
            target: Storing {
                framebuffer,
                size,
                forgets,
                drawn: false,
            },
            composer: Composer::new(size),
        }
    }

    /// What the framebuffer holds, RGBA rows from the top.
    fn held(&mut self) -> Vec<u8> {
        self.renderer
            .read(&self.target.framebuffer, Rect::of(self.target.size))
            .expect("the framebuffer read")
    }

    /// The pixels the last frame drawn repainted.
    const fn damaged(&self) -> u64 {
        self.composer.painted().damaged
    }
}

impl Screen for Stored {
    /// `CLOCK_MONOTONIC`, as a monitor's.
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        now_us()
    }

    fn blank(&mut self) -> Result<(), Error> {
        unreachable!("a stored screen serves no kiosk, which alone blanks")
    }

    fn unblank(&mut self) {
        unreachable!("a stored screen serves no kiosk, which alone blanks")
    }

    fn heads(&self) -> Vec<Head> {
        vec![Head {
            name: String::from("STORED-1"),
            description: String::from("a stored framebuffer"),
            make: String::from("atomos"),
            model: String::from("STORED-1"),
            size_millimetres: (0, 0),
            size: self.target.size,
            refresh_millihertz: 60_000,
            vblank_duration_us: 0,
            scale: Scale::ONE,
            serial: 1,
            crtc: 0,
            device: None,
        }]
    }

    fn renderer(&mut self) -> &mut Renderer {
        &mut self.renderer
    }

    fn render(
        &mut self,
        _head: usize,
        desktop: &mut Desktop,
        view: &View,
        _interval_us: i64,
    ) -> Result<Rendered, Error> {
        if !self
            .composer
            .compose(&mut self.renderer, &mut self.target, desktop, view)?
        {
            return Ok(Rendered::Unchanged);
        }
        self.renderer.finish()?;
        Ok(Rendered::Shown(now_us()?))
    }

    fn set_checking(&mut self, on: bool) {
        self.composer.set_checking(on);
    }

    fn check(&self, _head: usize) -> Check {
        self.composer.check()
    }
}

#[test]
fn switched_on_the_check_draws_the_next_frame_whole() {
    // The buffers hold frames drawn not layer by layer, which a checked
    // frame drawn by its damage would keep, and the check would hold to
    // the bit against its own (measurement 0155).
    let size = Size {
        width: 64,
        height: 48,
    };
    let session = Session::new(Stored::new(false, size), us(), None).expect("a session");
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    let changed = |world: &mut World<Stored>, pixel: u32| {
        let frames = world.session.statistics().drawn();
        let buffer = world.buffer(30, 20, pixel);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 1, 1);
        window.surface.commit();
        let started = std::time::Instant::now();
        while world.session.statistics().drawn() == frames {
            world.pump();
            assert!(
                started.elapsed() < Timeout::Answer.duration(),
                "the changed frame never drawn"
            );
        }
        world.session.screen().damaged()
    };
    // Unchecked, a pixel changed repaints that pixel.
    assert_eq!(changed(&mut world, 0xff00_ff00), 1);
    world.session.set_checking(true);
    assert_eq!(changed(&mut world, 0xff00_00ff), 64 * 48);
    assert_eq!(world.session.screen().check(0), Check::Same);
    // Checked from then on, a pixel changed repaints that pixel again.
    assert_eq!(changed(&mut world, 0xffff_ffff), 1);
    assert_eq!(world.session.screen().check(0), Check::Same);
}

#[test]
fn a_frame_drawn_on_a_buffer_older_than_it_says_is_caught_by_the_check() {
    let mut session = Session::new(
        Stored::new(
            true,
            Size {
                width: 64,
                height: 48,
            },
        ),
        us(),
        None,
    )
    .expect("a session");
    session.set_checking(true);
    assert!(session.is_checking());
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    // The first frame is drawn whole, and is what it should be; the
    // window's is drawn where it appeared, on a buffer that kept nothing,
    // and differs; the session asks for the next, drawn whole: the same.
    let started = std::time::Instant::now();
    while world.session.screen().check(0) != Check::Same || world.session.statistics().checked() < 3
    {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never the same again"
        );
    }
    let differing = world.session.statistics().differing();
    assert!(differing >= 1, "{}", world.session.statistics().said());
    let _ = world.session.take_said();
    // A pixel changed: drawn alone on a buffer that kept nothing, the
    // frame is black but for it, and the check says where.
    let buffer = world.buffer(30, 20, 0xff00_ff00);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 1, 1);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    // Until it is checked: a frame callback asked for before may be told
    // done by a frame drawn before the change.
    let started = std::time::Instant::now();
    while world.session.statistics().differing() == differing {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "the changed frame never checked"
        );
    }
    let said = world.session.take_said();
    let differs = said
        .iter()
        .find(|(priority, line)| {
            *priority == Priority::Error
                && line.starts_with("a frame drawn by its damage differs from it drawn whole in ")
        })
        .unwrap_or_else(|| panic!("no difference said: {said:?}"));
    assert!(
        differs.1.ends_with(": the next is drawn whole"),
        "{differs:?}"
    );
    // Said by its count: the next frame, which the session asks for at
    // once, may have been checked already.
    let pixels: u64 = differs
        .1
        .trim_start_matches("a frame drawn by its damage differs from it drawn whole in ")
        .split(' ')
        .next()
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("no count: {differs:?}"));
    assert!(pixels > 1000, "{differs:?}");
    // What is shown is the frame drawn whole, over the one drawn by its
    // damage in the same buffer: the background and the window, nowhere
    // the black the buffer began with.
    let held = world.session.screen().held();
    assert_eq!(held.len(), 64 * 48 * 4);
    assert!(
        held.chunks(4).all(|pixel| pixel[..3] != [0, 0, 0]),
        "black shown"
    );
    assert!(held.chunks(4).any(|pixel| pixel[..3] == [36, 31, 49]));
    assert!(held.chunks(4).any(|pixel| pixel[..3] == [0, 255, 0]));
    assert_eq!(world.session.statistics().differing(), differing + 1);
    // The next frame, asked for by the session with nothing else changed,
    // is drawn whole: the same.
    let started = std::time::Instant::now();
    while world.session.screen().check(0) != Check::Same {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never drawn again"
        );
    }
    assert_eq!(world.session.statistics().differing(), differing + 1);
    // Switched off, nothing more is checked.
    world.session.set_checking(false);
    assert!(!world.session.is_checking());
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Notice,
            "the check of every frame against it drawn whole is off".to_owned()
        )]
    );
}

#[test]
fn a_switch_logind_refuses_changes_nothing_and_one_it_accepts_lets_go_of_the_picture() {
    // Decision 0293, rule 3, as the coordinator settled it on 2026-12-23:
    // logind is asked first, and a refused switch leaves the screen as it
    // was -- no dark flash, no mode set again; once logind said yes, the
    // picture goes before anything else is read.
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let session =
        Session::new(Mastered::reading(&fake), us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving(session);
    let _window = world.shown(30, 20, 0xffff_0000);
    let invalidated = world.session.screen().invalidated;
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    // Refused: told nothing, drawn nothing anew, and the refusal said.
    world.tap(KEY_F4);
    assert_eq!(world.session.screen().told, Vec::<bool>::new());
    assert_eq!(world.session.screen().invalidated, invalidated);
    let said = world.session.take_said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0].1.starts_with("no switch to virtual terminal 4: "),
        "{said:?}"
    );
    // Accepted: the picture let go once logind had been asked.
    world.tap(KEY_F3);
    assert_eq!(world.session.screen().told, [false]);
    let asked = &world.session.screen().asked_when_left[0];
    assert!(
        asked.iter().any(|call| call == "SwitchTo 3"),
        "the picture went before logind said yes: {asked:?}"
    );
    // Nothing is drawn until logind says where the session is.
    let renders = world.session.screen().renders;
    world.pump();
    assert_eq!(world.session.screen().renders, renders);
    fake.say(Say::Active(false, true));
    assert_eq!(
        said_by_logind(&mut world.session),
        [(Priority::Notice, "the session left the front".to_owned())]
    );
    fake.say(Say::Active(true, false));
    assert_eq!(
        said_by_logind(&mut world.session),
        [(Priority::Notice, "the session is in front again".to_owned())]
    );
    assert_eq!(world.session.screen().told, [false, false, true]);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
}

#[test]
fn a_session_with_no_terminal_of_its_own_keeps_its_picture_and_logind_is_not_asked() {
    // Decision 0293, rule 3: only a switch logind said yes to lets the
    // picture go, and a session with no virtual terminal -- one logind
    // gave none -- is refused before logind is asked.
    let bus = system_bus();
    let fake = FakeLogind::start(
        &bus,
        Keeping {
            terminal: 0,
            ..Keeping::default()
        },
    );
    let session =
        Session::new(Mastered::reading(&fake), us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving(session);
    let _window = world.shown(30, 20, 0xffff_0000);
    let invalidated = world.session.screen().invalidated;
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F3);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    assert!(
        !fake.calls().iter().any(|call| call.starts_with("SwitchTo")),
        "{:?}",
        fake.calls()
    );
    assert_eq!(world.session.screen().told, Vec::<bool>::new());
    assert_eq!(world.session.screen().invalidated, invalidated);
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Warning,
            "no switch to virtual terminal 3: the session has no virtual terminal to switch from"
                .to_owned()
        )]
    );
}

#[test]
fn a_switch_logind_accepts_but_never_makes_shows_the_session_again() {
    // Every wait has its deadline: a switch logind accepted, after which it
    // never says the session left -- a kernel that keeps the consoles where
    // they are -- leaves the screen dark for `SWITCH_WAIT_US` alone.
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let session =
        Session::new(Mastered::reading(&fake), us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving(session);
    let _window = world.shown(30, 20, 0xffff_0000);
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    let asked = std::time::Instant::now();
    world.tap(KEY_F3);
    assert!(
        fake.calls().contains(&"SwitchTo 3".to_owned()),
        "{:?}",
        fake.calls()
    );
    assert_eq!(world.session.screen().told, [false]);
    let renders = world.session.screen().renders;
    while world.session.screen().told == [false] {
        world.pump();
        assert!(
            asked.elapsed() < Timeout::Answer.duration(),
            "never shown again"
        );
    }
    let waited = asked.elapsed();
    assert_eq!(world.session.screen().told, [false, true]);
    assert!(
        waited.as_micros() >= u128::try_from(SWITCH_WAIT_US).expect("positive"),
        "shown again after {waited:?}"
    );
    let said = world.session.take_said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0]
            .1
            .starts_with("logind accepted a switch of the virtual terminal"),
        "{said:?}"
    );
    while world.session.screen().renders == renders {
        world.pump();
        assert!(
            asked.elapsed() < Timeout::Answer.duration(),
            "never drawn again"
        );
    }
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
}

#[test]
fn a_lock_s_first_frame_is_drawn_into_buffers_that_never_held_the_session() {
    // Decision 0293, rule 4: the screen renews its buffers before the
    // frame the lock is told `locked` by, and once per lock.
    let session = Session::new(Mastered::new(), us(), None).expect("a session");
    let mut world = World::serving(session);
    let _window = world.shown(30, 20, 0xffff_0000);
    let drawn = world.session.screen().renders;
    assert_eq!(world.session.screen().renewed, Vec::<usize>::new());
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    world.as_guest(&mut locker, |world| {
        world.until(|told| told.lock == ["locked"], "the lock told locked");
    });
    // Renewed once, before the first frame drawn locked.
    assert_eq!(world.session.screen().renewed, [drawn]);
    assert!(world.session.screen().renders > drawn);
}

/// A stepped clock moves only on, and only when moved; its copies are the
/// one clock a screen reads through [`Clock`].
#[test]
fn a_stepped_clock_moves_only_on_and_only_when_moved() {
    let clock = Stepped::new();
    let screen_s: Box<dyn Clock> = Box::new(clock.clone());
    assert_eq!(screen_s.now_us(), Ok(START_US));
    clock.advance(16_667);
    assert_eq!(screen_s.now_us(), Ok(START_US + 16_667));
    // Never back: an earlier time leaves it standing.
    clock.reach(START_US);
    assert_eq!(clock.now(), START_US + 16_667);
    clock.reach(START_US + 20_000);
    assert_eq!(screen_s.now_us(), Ok(START_US + 20_000));
}

#[test]
#[should_panic(expected = "a monotonic clock moves on")]
fn a_stepped_clock_refuses_a_step_back() {
    Stepped::new().advance(-1);
}
