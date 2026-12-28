// SPDX-License-Identifier: GPL-3.0-or-later

//! A session on a screen whose cursor planes show the pointer
//! (desktop-quality FL-8, roadmap M22.9): a move is put on the planes with
//! its input's time and draws no frame, nor is the pointer drawn into
//! one; a screen without planes, or one that gives them up, has the
//! pointer drawn into the frames, as does a commit that finds them given
//! up; the session tells the planes each head's next frame, wakes for a
//! plane's commit, counts and says the moves the planes showed, leaves the
//! front where the device is another session's, says a move that failed,
//! places the pointer anew on heads laid out anew, and keeps it on the
//! planes through a lock's renewal of the buffers (decision 0293, rule 4).
//! The planes' own commits are the KMS screen's (`kms::cursor`), whose
//! unit tests hold each of the card's answers on a card of their own, its
//! decisions tested in `kms::cursor::plan`.

mod common;

use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_compositor::desktop::Desktop;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::paint::{self, View};
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_compositor::time::now_us;
use atomos_display_scale::Scale;
use atomos_journal::message::compositor::COMPOSITOR_SCREEN_FAILURE;
use atomos_monotonic::{Monotonic, Now};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_manager_v1;
use atomos_wayland_protocols::role::ShellRole;

use common::keyboard::us;
use common::world::{HEIGHT, WIDTH, World, id, pixel, whole};

/// The windows' colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];

/// What a commit of the planes does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Committing {
    /// It is made.
    Made,
    /// The device refuses it for want of DRM's master.
    Away,
    /// The device fails.
    Failing,
}

/// A headless screen with cursor planes that take the pointer where
/// `takes`, and say they were given up where `given_up`; it records what
/// the session asks of them, and hands it `due` and `measures`.
#[derive(Debug)]
struct Planes {
    inner: Headless,
    takes: bool,
    given_up: bool,
    committing: Committing,
    /// Each placing asked: the heads' areas, and the moving input's time.
    placed: Vec<(Vec<Rectangle<Logical>>, Option<i64>)>,
    /// Each image read for the planes, as the KMS screen reads one where
    /// the desktop says it changed: its size, or none.
    images: Vec<Option<(i32, i32)>>,
    /// Each time the planes were asked to commit: when each head's next
    /// frame is to be ready.
    frames: Vec<Vec<Option<i64>>>,
    due: Option<i64>,
    measures: Vec<(i64, i64)>,
    /// The frames drawn.
    drawn: usize,
    /// What the session said of its being in front.
    active: Vec<bool>,
    /// Whether the next rescan says the heads changed.
    replugged: bool,
    /// How many placings had been asked at each renewal of the buffers.
    renewals: Vec<usize>,
}

impl Planes {
    fn new(takes: bool) -> Self {
        Self::at(takes, Scale::ONE, WIDTH, HEIGHT)
    }

    /// [`Planes::new`] of a head of `width` x `height` pixels shown at
    /// `scale`.
    fn at(takes: bool, scale: Scale, width: u32, height: u32) -> Self {
        Self {
            inner: Headless::new(
                atomos_graphics::Size { width, height },
                scale,
                60_000,
                Monotonic,
            )
            .expect("a headless screen"),
            takes,
            given_up: false,
            committing: Committing::Made,
            placed: Vec::new(),
            images: Vec::new(),
            frames: Vec::new(),
            due: None,
            measures: Vec::new(),
            drawn: 0,
            active: Vec::new(),
            replugged: false,
            renewals: Vec::new(),
        }
    }
}

impl Screen for Planes {
    fn clock(&self) -> Rc<dyn Now> {
        self.inner.clock()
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
        self.drawn += 1;
        self.inner
            .render(head, desktop, view, interval_us, presentation_us)
    }

    fn set_active(&mut self, active: bool) {
        self.active.push(active);
    }

    fn renew(&mut self) {
        self.renewals.push(self.placed.len());
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }

    fn rescan(&mut self) -> Result<bool, Error> {
        Ok(std::mem::take(&mut self.replugged))
    }

    fn place_cursor(
        &mut self,
        desktop: &mut Desktop,
        views: &[View],
        input_us: Option<i64>,
    ) -> Vec<bool> {
        self.placed
            .push((views.iter().map(View::area).collect(), input_us));
        if self.takes && !self.given_up && desktop.take_cursor_image_changed() {
            desktop.upload_cursor(self.inner.renderer());
            let pointer = desktop.pointer_position();
            self.images.push(views.first().and_then(|view| {
                let shown = desktop.cursor_image(view.scale)?;
                let on = paint::cursor_on(shown, pointer, view);
                Some((
                    i32::try_from(on.destination.width).expect("a width"),
                    i32::try_from(on.destination.height).expect("a height"),
                ))
            }));
        }
        vec![self.takes && !self.given_up; views.len()]
    }

    fn commit_deadline(&self) -> Option<i64> {
        self.due
    }

    fn commit_cursors(&mut self, _now_us: i64, frames: &[Option<i64>]) -> Result<bool, Error> {
        self.frames.push(frames.to_vec());
        match self.committing {
            Committing::Made => Ok(self.takes && !self.given_up),
            Committing::Away => Err(Error::Away),
            Committing::Failing => Err(Error::Io(std::io::Error::other("the card is gone"))),
        }
    }

    fn take_cursor_measures(&mut self) -> Vec<(i64, i64)> {
        std::mem::take(&mut self.measures)
    }
}

/// A world on a screen of planes that take the pointer where `takes`,
/// every frame the start asked for drawn.
fn planes(takes: bool) -> World<Planes> {
    let mut world =
        World::serving(Session::new(Planes::new(takes), us(), None).expect("a session"));
    settle(&mut world);
    world
}

/// The longest the session is given to settle, or to answer its client.
const PATIENCE: Duration = Timeout::Answer.duration();

/// Pumps until the session has nothing to do but what is ahead -- no
/// deadline left: every frame a change asked for drawn and shown --,
/// waiting between pumps until its next deadline, or until it sent the
/// client something, as its own loop waits.
fn settle(world: &mut World<Planes>) {
    let start = Instant::now();
    loop {
        world.pump();
        let Some(deadline) = world.session.deadline() else {
            return;
        };
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(
            !left.is_zero(),
            "the session did not settle: its next deadline {deadline}"
        );
        let due = Duration::from_micros(
            u64::try_from(deadline - now_us().expect("the clock")).unwrap_or(0),
        );
        sent_or_passed(world, due.min(left));
    }
}

/// Waits until the session sent the client something, or `within`
/// passed: a turn of the session's own loop, which wakes for its clients
/// and its next deadline.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn sent_or_passed(world: &World<Planes>, within: Duration) {
    let mut polled = [PollFd::new(&world.connection, PollFlags::IN)];
    atomos_syscall::event::poll(&mut polled, Some(&Timespec::from(within)))
        .expect("the client's socket waited on");
}

/// A move of the pointer by `dx`, `dy`, its input at `time_us`.
fn moved(world: &mut World<Planes>, time_us: i64, dx: f64, dy: f64) {
    world.input(Event::Motion {
        time_us,
        dx,
        dy,
        dx_unaccelerated: dx,
        dy_unaccelerated: dy,
    });
    settle(world);
}

#[test]
fn a_move_the_planes_show_is_placed_with_its_input_s_time_and_draws_no_frame() {
    let mut world = planes(true);
    assert!(world.session.desktop().is_cursor_on_planes());
    let drawn = world.session.screen().drawn;
    moved(&mut world, 4_321, 10.0, 5.0);
    let screen = world.session.screen();
    assert_eq!(
        screen.placed.last(),
        Some(&(vec![whole()], Some(4_321))),
        "placed on the head's area, with the input's time"
    );
    assert_eq!(screen.drawn, drawn, "no frame drawn for a move");
    assert_eq!(
        screen.frames.last().map(Vec::len),
        Some(1),
        "the planes asked to commit, told the one head's next frame"
    );
    assert!(!world.session.desktop().is_damaged());
    // A placing that is no input's: an absolute pointer's is its time too.
    world.input(Event::Position {
        time_us: 9_876,
        x: 30.0,
        y: 40.0,
    });
    assert_eq!(
        world.session.screen().placed.last().map(|placed| placed.1),
        Some(Some(9_876))
    );
    // A key moves nothing: nothing placed.
    let placings = world.session.screen().placed.len();
    world.key(30, true);
    world.key(30, false);
    assert_eq!(world.session.screen().placed.len(), placings);
}

#[test]
fn without_planes_a_move_is_drawn_into_a_frame() {
    let mut world = planes(false);
    assert!(!world.session.desktop().is_cursor_on_planes());
    let drawn = world.session.screen().drawn;
    moved(&mut world, 1, 10.0, 5.0);
    assert!(
        world.session.screen().drawn > drawn,
        "the move drawn into a frame"
    );
}

/// The time the session tells the planes of each head's next frame, at
/// `now_us` before that frame's dispatch: when it asks for a frame a move
/// wanted, its last asking.
fn told_before_the_dispatch(session: &mut Session<Planes>) -> (i64, Option<i64>) {
    let now = now_us().expect("the clock");
    session.input(
        Event::Motion {
            time_us: now,
            dx: 10.0,
            dy: 5.0,
            dx_unaccelerated: 10.0,
            dy_unaccelerated: 5.0,
        },
        now,
    );
    let ready = session.clock().ready_time().expect("a frame for the move");
    // A turn before the frame is due: nothing dispatched, the planes told.
    session.advance(ready - 1).expect("a turn of the loop");
    let told = session.screen().frames.last().expect("the planes asked");
    assert_eq!(told.len(), 1, "one head");
    (ready, told[0])
}

/// Verifies: M22.721. Technique: a state the clock reaches before and
/// after its first measurement, with a turn of the loop between a frame's
/// asking and its dispatch. Oracle: porting record D-7's condition on the cursor plane as
/// decision 0289 words it -- a move is left to a frame by when it is
/// ready, its dispatch and the estimate of its drawing's duration, the
/// GPU's included, and to none while nothing is measured --: not by the
/// clock's whole estimate, whose blank and margin put every frame it
/// dispatches at its presentation, after the latch, so that no frame ever
/// carried a move (block cursorcarry).
#[test]
fn the_planes_are_told_when_a_frame_is_ready_not_when_it_is_dispatched() {
    // Before any frame is shown, the clock has measured nothing: no frame
    // carries a move.
    let mut session = Session::new(Planes::new(false), us(), None).expect("a session");
    assert_eq!(session.clock().max_update_duration_us(), None);
    assert_eq!(told_before_the_dispatch(&mut session).1, None);
    // Frames shown: the move goes with the next by its dispatch and its
    // drawing's duration together.
    let mut world = planes(false);
    let clock = world.session.clock();
    let duration = clock
        .max_update_duration_us()
        .expect("a duration from the frames shown");
    let estimate = clock
        .max_update_time_estimate_us()
        .expect("an estimate from the frames shown");
    assert!(duration < estimate, "{duration} of {estimate}");
    let (ready, told) = told_before_the_dispatch(&mut world.session);
    assert_eq!(told, Some(ready + duration));
}

#[test]
fn the_pointer_the_planes_show_is_drawn_into_no_frame() {
    // A client's green cursor over its red window: drawn into the frames
    // without planes, and not with them.
    for (takes, expected) in [(false, GREEN_READ), (true, RED_READ)] {
        let mut world = planes(takes);
        let (_seat, _keyboard, pointer) = world.seat();
        let _window = world.shown(200, 160, RED);
        world.input(Event::Position {
            time_us: 1,
            x: 100.0,
            y: 100.0,
        });
        settle(&mut world);
        let serial = world.told.entered.expect("the pointer entered");
        let cursor = world.bare();
        pointer.set_cursor(serial, Some(&cursor), 0, 0);
        world.show(&cursor, 4, 4, GREEN);
        world.input(Event::Motion {
            time_us: 2,
            dx: 1.0,
            dy: 1.0,
            dx_unaccelerated: 1.0,
            dy_unaccelerated: 1.0,
        });
        settle(&mut world);
        // Something else drawn, so that a frame is drawn whole enough.
        world.session.desktop_mut().redraw();
        settle(&mut world);
        let read = world
            .session
            .screen()
            .inner
            .read()
            .expect("the screen read back");
        assert_eq!(pixel(&read, WIDTH, 102, 102), expected, "planes: {takes}");
    }
}

#[test]
fn the_pointer_goes_back_into_the_frames_where_the_screen_gives_its_planes_up() {
    let mut world = planes(true);
    world.session.screen().given_up = true;
    let drawn = world.session.screen().drawn;
    moved(&mut world, 7, 3.0, 0.0);
    assert!(!world.session.desktop().is_cursor_on_planes());
    assert!(
        world.session.screen().drawn > drawn,
        "the frames draw the pointer again"
    );
}

#[test]
fn a_cursor_plane_s_commit_ahead_wakes_the_session() {
    let mut world = planes(true);
    let due = now_us().expect("the clock") + 5_000_000;
    world.session.screen().due = Some(due);
    assert_eq!(world.session.deadline(), Some(due));
    world.session.screen().due = None;
    assert_eq!(world.session.deadline(), None, "nothing ahead");
}

#[test]
fn the_moves_the_planes_showed_are_counted_and_said() {
    let mut world = planes(true);
    world.session.screen().measures = vec![(150, 9_000), (200, 16_000)];
    settle(&mut world);
    assert_eq!(world.session.statistics().pointer_moves(), 2);
    assert!(
        world
            .session
            .statistics()
            .said()
            .contains("the pointer on its plane: 2 moves shown"),
        "{}",
        world.session.statistics().said()
    );
}

#[test]
fn a_move_refused_for_want_of_drm_s_master_leaves_the_front() {
    let mut world = planes(true);
    world.session.screen().committing = Committing::Away;
    settle(&mut world);
    assert_eq!(world.session.screen().active.last(), Some(&false));
}

#[test]
fn a_move_the_device_fails_is_said_and_the_session_goes_on() {
    let mut world = planes(true);
    let _said = world.session.take_said();
    world.session.screen().committing = Committing::Failing;
    settle(&mut world);
    let said = common::named(world.session.take_said());
    assert!(
        said.iter().any(|(_, message, line)| *message == COMPOSITOR_SCREEN_FAILURE.id
            && line == "the pointer could not be moved: the display's file descriptor failed: the card is gone"),
        "{said:?}"
    );
    assert!(world.session.screen().active.is_empty(), "still in front");
}

#[test]
fn heads_laid_out_anew_have_the_pointer_placed_on_them() {
    let mut world = planes(true);
    let placings = world.session.screen().placed.len();
    world.session.screen().replugged = true;
    world
        .session
        .hotplugged(now_us().expect("the clock"))
        .expect("read again");
    let screen = world.session.screen();
    assert_eq!(screen.placed.len(), placings + 1);
    assert_eq!(screen.placed.last(), Some(&(vec![whole()], None)));
}

#[test]
fn a_lock_renews_the_screen_s_buffers_once_and_the_pointer_stays_on_its_planes() {
    // Decision 0293, rule 4: the screen's buffers are renewed before the
    // frame the lock is told `locked` by -- the cursor planes' among them,
    // which keep where the pointer is (`kms::cursor::plan`'s `let_go`) --,
    // once, and nothing of the renewal takes the pointer off the planes or
    // asks for it to be placed again.
    let mut world = planes(true);
    moved(&mut world, 1_000, 4.0, 4.0);
    let placings = world.session.screen().placed.len();
    assert_eq!(world.session.screen().renewals, Vec::<usize>::new());
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    world.as_guest(&mut locker, |world| {
        world.until(|told| told.lock == ["locked"], "the lock told locked");
    });
    let screen = world.session.screen();
    assert_eq!(
        screen.renewals.len(),
        1,
        "renewed once: {:?}",
        screen.renewals
    );
    assert!(screen.renewals[0] >= placings);
    assert!(world.session.desktop().is_cursor_on_planes());
}

/// The view of the tests' one head, at scale 1.
fn the_head() -> View {
    View {
        origin: atomos_wayland::geometry::Point::new(0, 0),
        scale: Scale::ONE,
        size: atomos_graphics::Size {
            width: WIDTH,
            height: HEIGHT,
        },
    }
}

#[test]
fn the_pointer_s_image_is_had_before_a_pointer_is_used_and_none_while_hidden() {
    // A headless screen, which has no planes: the image a plane would draw
    // ahead of the first move.
    let mut world = World::new(60_000);
    world.pump();
    let desktop = world.session.desktop();
    assert!(desktop.cursor(Scale::ONE).is_none(), "no pointer used yet");
    let had = paint::cursor_on(
        desktop.cursor_image(Scale::ONE).expect("the theme's image"),
        desktop.pointer_position(),
        &the_head(),
    );
    let size = (had.destination.width, had.destination.height);
    assert!(size.0 > 0 && size.1 > 0);
    let (_seat, _keyboard, pointer) = world.seat();
    let _window = world.shown(200, 160, RED);
    world.point(100.0, 100.0);
    let desktop = world.session.desktop();
    let place = paint::cursor_on(
        desktop.cursor(Scale::ONE).expect("shown once used"),
        desktop.pointer_position(),
        &the_head(),
    );
    assert_eq!(
        (place.destination.width, place.destination.height),
        size,
        "the same image, placed"
    );
    assert_eq!(
        (
            place.destination.x + place.hotspot.0,
            place.destination.y + place.hotspot.1
        ),
        (100, 100),
        "its hotspot where the pointer points"
    );
    let serial = world.told.entered.expect("the pointer entered");
    // A client's own cursor surface: its image, at its size.
    let cursor = world.bare();
    pointer.set_cursor(serial, Some(&cursor), 1, 2);
    world.show(&cursor, 4, 6, GREEN);
    world.pump();
    let desktop = world.session.desktop();
    let client = paint::cursor_on(
        desktop
            .cursor_image(Scale::ONE)
            .expect("the client's image"),
        desktop.pointer_position(),
        &the_head(),
    );
    assert_eq!(
        (client.destination.width, client.destination.height),
        (4, 6)
    );
    assert_eq!(client.hotspot, (1, 2), "the hotspot the client set");
    pointer.set_cursor(serial, None, 0, 0);
    world.pump();
    assert!(
        world.session.desktop().cursor_image(Scale::ONE).is_none(),
        "hidden"
    );
}

#[test]
fn a_screen_that_gives_its_planes_up_at_a_commit_has_the_pointer_drawn_again() {
    let mut world = planes(true);
    assert!(world.session.desktop().is_cursor_on_planes());
    let drawn = world.session.screen().drawn;
    // No move: the commit itself finds the planes given up.
    world.session.screen().given_up = true;
    settle(&mut world);
    assert!(!world.session.desktop().is_cursor_on_planes());
    assert!(
        world.session.screen().drawn > drawn,
        "a frame draws the pointer"
    );
}

/// Hands the session what the client sent and reads what it answered,
/// drawing no frame: what happens between frames. A sync the client sends
/// last is answered after everything before it: its callback's `done` is
/// the end of the answers.
fn between_frames(world: &mut World<Planes>) {
    let done = world.told.done.len();
    let _sync = world.connection.display().sync(&world.handle(), ());
    world.connection.flush().expect("the requests sent");
    world
        .session
        .dispatch_clients(now_us().expect("the clock"))
        .expect("the clients read");
    let start = Instant::now();
    while world.told.done.len() == done {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "the session did not answer the sync");
        sent_or_passed(world, left);
        if let Some(guard) = world.connection.prepare_read() {
            // Nothing to read is not an error here.
            let _read = guard.read();
        }
        world
            .queue
            .dispatch_pending(&mut world.told)
            .expect("the events read");
    }
}

#[test]
fn a_move_reads_no_image_and_a_new_image_is_read_alone_between_frames() {
    let mut world = planes(true);
    let (_seat, _keyboard, pointer) = world.seat();
    let window = world.shown(200, 160, RED);
    world.input(Event::Position {
        time_us: 1,
        x: 100.0,
        y: 100.0,
    });
    settle(&mut world);
    let serial = world.told.entered.expect("the pointer entered");
    let cursor = world.bare();
    pointer.set_cursor(serial, Some(&cursor), 0, 0);
    settle(&mut world);
    // A move: the image is the one read.
    let reads = world.session.screen().images.len();
    moved(&mut world, 9, 3.0, 2.0);
    assert_eq!(
        world.session.screen().images.len(),
        reads,
        "a move reads none"
    );
    // The window draws anew and the cursor surface commits its image,
    // before any frame: the image is read at once, the window's buffer
    // alone left to the frame.
    let released = world.told.released;
    let drawn = world.buffer(200, 160, GREEN);
    window.surface.attach(Some(&drawn), 0, 0);
    window.surface.damage_buffer(0, 0, 200, 160);
    window.surface.commit();
    let image = world.buffer(4, 6, GREEN);
    cursor.attach(Some(&image), 0, 0);
    cursor.damage_buffer(0, 0, 4, 6);
    cursor.commit();
    between_frames(&mut world);
    assert_eq!(
        world.session.screen().images.last(),
        Some(&Some((4, 6))),
        "the new image read"
    );
    assert_eq!(
        world.told.released,
        released + 1,
        "the cursor's buffer alone"
    );
    settle(&mut world);
    assert_eq!(
        world.told.released,
        released + 2,
        "the window's buffer at its frame"
    );
}

#[test]
fn a_cursor_surface_on_a_plane_is_told_its_output_and_scale_as_one_drawn_is() {
    // Requirement: the coordinator's design of 2026-12-24, point 3 -- the
    // pointer on a plane still follows the outputs: its surface is told
    // the output it is on and the scale it is preferred, as a pointer
    // drawn into the frames is, and a move draws no frame for it.
    // Technique: partition by scale, 1, 1.5 and 2, and by where the
    // pointer shows, on the planes or in the frames. Oracle: the
    // protocol's texts -- `wl_surface.enter` of the output, the fractional
    // scale preferred -- and the frames counted.
    let (width, height) = (480, 240);
    for value in [120, 180, 240] {
        let scale = Scale::from_120ths(value).expect("a scale");
        for takes in [true, false] {
            let screen = Planes::at(takes, scale, width, height);
            let mut world = World::serving(Session::new(screen, us(), None).expect("a session"));
            settle(&mut world);
            let manager: wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1 =
                world.bind("wp_fractional_scale_manager_v1", 1);
            let (_seat, _keyboard, pointer) = world.seat();
            let _window = world.shown(100, 80, RED);
            // The output's middle, where the window is laid.
            let middle = |pixels: u32| f64::from(pixels) * 60.0 / f64::from(value);
            world.point(middle(width), middle(height));
            settle(&mut world);
            let serial = world.told.entered.expect("the pointer entered");
            let cursor = world.bare();
            let _fractional = manager.get_fractional_scale(&cursor, &world.handle(), ());
            pointer.set_cursor(serial, Some(&cursor), 1, 2);
            world.show(&cursor, 4, 6, GREEN);
            settle(&mut world);
            assert_eq!(
                world.session.desktop().is_cursor_on_planes(),
                takes,
                "at {value}"
            );
            let drawn = world.session.screen().drawn;
            moved(&mut world, 1, 10.0, 5.0);
            let entered = format!("enter {} ", id(&cursor));
            assert!(
                world
                    .told
                    .surfaces
                    .iter()
                    .any(|line| line.starts_with(&entered)),
                "planes {takes} at {value}: {:?}",
                world.told.surfaces
            );
            assert_eq!(
                world.told.preferred_scale,
                Some(value),
                "planes {takes} at {value}"
            );
            if takes {
                assert_eq!(
                    world.session.screen().drawn,
                    drawn,
                    "no frame for a move on the planes at {value}"
                );
            }
        }
    }
}
