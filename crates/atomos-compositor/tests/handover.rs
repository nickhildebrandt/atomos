// SPDX-License-Identifier: GPL-3.0-or-later

//! The handover frame (decision 0269), judged on every frame the session
//! draws: read back from the GPU as each is drawn, from the first, which
//! must be the firmware's picture to the pixel -- black, the logo where the
//! firmware drew it --, through the content's reveal, which must pass
//! through frames between the two and none black, to the concealing before
//! the session stops, whose last frame must be the first again. That a
//! frame drawn is a frame on the screen is the frame clock's and the
//! screen's (`screen.rs`); what is on it is judged here.

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

use atomos_compositor::desktop::handover::{PASSAGE_US, Pace, REVEAL_DEADLINE_US};
use atomos_compositor::desktop::{BAR_AWAITED_US, Desktop};
use atomos_compositor::firmware_logo::{Image, Logo};
use atomos_compositor::headless::{Headless, NAME as HEADLESS};
use atomos_compositor::paint::View;
use atomos_compositor::scene::Painted;
use atomos_compositor::session::{Error, Head, Rendered, STOP_BOUND_US, Screen, Seat, Session};
use atomos_journal::message::compositor::{
    COMPOSITOR_CONCEALED_LATE, COMPOSITOR_CONTENT_CONCEALED, COMPOSITOR_CONTENT_REVEALED,
    COMPOSITOR_FIRMWARE_LOGO, COMPOSITOR_HANDOVER_FRAME_LEFT, COMPOSITOR_HANDOVER_FRAME_NOT_LEFT,
    COMPOSITOR_IMAGE_NOT_DRAWN, COMPOSITOR_PASSAGE_JUDGED, COMPOSITOR_REVEALED_AT_THE_DEADLINE,
    COMPOSITOR_REVEALED_BY_A_CLIENT, COMPOSITOR_REVEALED_WITHOUT_WAITING, COMPOSITOR_SESSION_AWAY,
    COMPOSITOR_SESSION_IN_FRONT,
};
use atomos_journal::{Priority, Said};
use atomos_monotonic::Now;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::{Logical, Rectangle};

use common::clock::Stepped;
use common::desktop::frame;
use common::keyboard::us;
use common::logind::{Bus, Keeping, LogindStandIn, Say, seat};
use common::named;
use common::world::{HEIGHT, WIDTH, World, stepped_headless};

/// The frames a screen drew, each as RGBA rows from the top.
type Frames = Rc<RefCell<Vec<Vec<u8>>>>;

/// A headless screen that keeps every frame it drew, and takes none while
/// it is busy: away from the front, as a monitor is, or held so by a test.
#[derive(Debug)]
struct Recording {
    inner: Headless,
    /// The stepped clock it presents on, for the world its session serves.
    clock: Stepped,
    frames: Frames,
    busy: Rc<Cell<bool>>,
    /// Whether the device refuses to leave the frame on the screen.
    refusing: Rc<Cell<bool>>,
    /// How long each frame takes to draw, spent on the stepped clock.
    drawing: Rc<Cell<i64>>,
}

impl Recording {
    /// A recording screen of the tests' size, the frames it draws, and
    /// the switch that makes it busy.
    fn new() -> (Self, Frames, Rc<Cell<bool>>) {
        let frames = Rc::new(RefCell::new(Vec::new()));
        let busy = Rc::new(Cell::new(false));
        let (inner, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
        let screen = Self {
            inner,
            clock,
            frames: Rc::clone(&frames),
            busy: Rc::clone(&busy),
            refusing: Rc::new(Cell::new(false)),
            drawing: Rc::new(Cell::new(0)),
        };
        (screen, frames, busy)
    }
}

impl Screen for Recording {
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
        assert!(!self.busy.get(), "a frame drawn on a busy screen");
        self.clock.advance(self.drawing.get());
        let rendered = self
            .inner
            .render(head, desktop, view, interval_us, presentation_us)?;
        if rendered != Rendered::Unchanged {
            self.frames.borrow_mut().push(self.inner.read()?);
        }
        Ok(rendered)
    }

    fn painted(&self, head: usize) -> Painted {
        self.inner.painted(head)
    }

    fn is_busy(&self, _head: usize) -> bool {
        self.busy.get()
    }

    fn set_active(&mut self, active: bool) {
        self.busy.set(!active);
    }

    fn invalidate(&mut self) {
        self.inner.invalidate();
    }

    /// A headless screen's frames are nobody's to take over: it leaves
    /// nothing, unless the test has the device refuse.
    fn leave_shown(&mut self) -> Result<(), Error> {
        if self.refusing.get() {
            return Err(Error::Away);
        }
        self.inner.leave_shown()
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// The firmware's logo of the tests: 40 by 20 pixels of a gradient, drawn
/// centred across the tests' screen, low on it, clear of the first
/// window's place.
fn logo() -> Logo {
    let (width, height) = (40_u32, 20_u32);
    let mut pixels = Vec::new();
    for row in 0..height {
        for column in 0..width {
            let byte = |value: u32| u8::try_from(value).expect("a byte");
            // Blue, green, red, as the firmware's bitmap decodes.
            pixels.extend_from_slice(&[byte(column * 6), byte(row * 12), 200, 0xff]);
        }
    }
    Logo {
        image: Image {
            width,
            height,
            pixels,
        },
        x: (WIDTH - width) / 2,
        y: 200,
    }
}

/// The frame the firmware left on the screen, as RGBA rows from the top:
/// black, and the logo where it drew it.
fn firmware_s_frame(logo: &Logo) -> Vec<u8> {
    let mut frame = vec![0_u8; usize::try_from(WIDTH * HEIGHT * 4).expect("a size")];
    for pixel in frame.as_chunks_mut::<4>().0 {
        pixel[3] = 0xff;
    }
    let image = &logo.image;
    for row in 0..image.height {
        for column in 0..image.width {
            let from = usize::try_from((row * image.width + column) * 4).expect("an index");
            let to =
                usize::try_from(((logo.y + row) * WIDTH + logo.x + column) * 4).expect("an index");
            let [blue, green, red, _] = image.pixels[from..from + 4] else {
                unreachable!("four bytes");
            };
            frame[to..to + 4].copy_from_slice(&[red, green, blue, 0xff]);
        }
    }
    frame
}

/// The pixel at `x`, `y` of `frame`, as RGBA.
fn at(frame: &[u8], x: u32, y: u32) -> [u8; 4] {
    let from = usize::try_from((y * WIDTH + x) * 4).expect("an index");
    frame[from..from + 4].try_into().expect("four bytes")
}

/// Whether every pixel of `frame` is black.
fn all_black(frame: &[u8]) -> bool {
    frame
        .as_chunks::<4>()
        .0
        .iter()
        .all(|pixel| pixel[..3] == [0, 0, 0])
}

/// A recording session that took its screen from the firmware, and a
/// client of it; the frames it draws.
fn handed_over(logo: Option<Logo>) -> (World<Recording>, Frames) {
    let (world, frames, _busy) = taken_on(logo, None);
    (world, frames)
}

/// A recording session on `seat`, where there is one, that took its
/// screen from the firmware, and a client of it; the frames it draws, and
/// the switch that makes its screen busy.
fn taken_on(logo: Option<Logo>, seat: Option<Seat>) -> (World<Recording>, Frames, Rc<Cell<bool>>) {
    let (screen, frames, busy) = Recording::new();
    let clock = screen.clock.clone();
    let mut session = Session::new(screen, us(), seat).expect("a session");
    let now_us = session.now_us().expect("the clock");
    session.take_screen(logo, true, now_us);
    (World::serving_stepped(session, clock), frames, busy)
}

/// Says the session is (`true`) or is not in front, as logind does, and
/// waits until the session followed.
fn in_front(world: &mut World<Recording>, stand_in: &LogindStandIn, active: bool) {
    let said = if active {
        &COMPOSITOR_SESSION_IN_FRONT
    } else {
        &COMPOSITOR_SESSION_AWAY
    };
    stand_in.say(Say::Active(active, !active));
    let started = Instant::now();
    loop {
        world
            .session
            .read_logind(world.now_us())
            .expect("logind read");
        if world
            .session
            .take_said()
            .iter()
            .any(|(_, message, _)| *message == said)
        {
            return;
        }
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "{}",
            said.id
        );
    }
}

/// Turns the session until `done` holds of it, its stepped clock moved on
/// to each time it names ([`World::rest`]).
fn turn_until(
    world: &mut World<Recording>,
    done: impl Fn(&mut Session<Recording>) -> bool,
    what: &str,
) {
    let until = Instant::now() + Timeout::Answer.duration();
    while !done(&mut world.session) {
        world.pump();
        assert!(Instant::now() < until, "{what}");
        world.rest(until);
    }
}

/// The refresh interval of the tests' output at 60 Hz, in microseconds,
/// as the frame clock rounds it.
const REFRESH_US: i64 = 16_667;

/// The frames a passage of the handover frame is drawn in on the manual
/// clock, a refresh apart: its first, one at each refresh of its
/// duration, and its last.
fn passage_frames() -> u32 {
    u32::try_from((PASSAGE_US + REFRESH_US - 1) / REFRESH_US + 1).expect("a count")
}

/// The frames a passage the session said it ended -- `revealed` or
/// `concealed`, by its message -- was drawn in, from its entry's text "the
/// content was revealed over 200 ms in 13 frames"; none where it said none.
fn frames_said_of_the_passage(said: &[Said], way: &str) -> Option<u32> {
    let message = if way == "revealed" {
        &COMPOSITOR_CONTENT_REVEALED
    } else {
        &COMPOSITOR_CONTENT_CONCEALED
    };
    said.iter().find_map(|(priority, of, line)| {
        if *of != message {
            return None;
        }
        assert_eq!(*priority, Priority::Info, "{line}");
        line.split_once(" ms in ")?
            .1
            .strip_suffix(" frames")?
            .parse()
            .ok()
    })
}

/// What the white window shows at the screen's centre, a frame at a
/// time: its red channel, 0 while the handover frame covers it, 255 once
/// it is revealed.
fn centres(frames: &[Vec<u8>]) -> Vec<u8> {
    frames
        .iter()
        .map(|frame| at(frame, WIDTH / 2, HEIGHT / 2)[0])
        .collect()
}

#[test]
fn the_first_frame_is_the_firmware_s_and_the_content_fades_in_through_it_without_a_black_frame() {
    let logo = logo();
    let (mut world, frames) = handed_over(Some(logo.clone()));
    let boot = firmware_s_frame(&logo);
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    assert!(
        frames.borrow()[0] == boot,
        "the first frame is not the firmware's to the pixel"
    );
    // A client draws a white window over the screen's centre: from the
    // next frame on, the content is revealed.
    let _window = world.shown(100, 80, 0xffff_ffff);
    let said = named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Info,
            COMPOSITOR_REVEALED_BY_A_CLIENT.id,
            "a client's surface is drawn: the screen is revealed".to_owned()
        )),
        "{said:?}"
    );
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the content revealed",
    );
    // The session says how the fade went on its screen: a frame at least
    // between the first, covered, and the last, shown.
    let revealed = frames_said_of_the_passage(&world.session.take_said(), "revealed");
    assert_eq!(revealed, Some(passage_frames()));
    let frames = frames.borrow();
    // The logo fades out as the content fades in, a frame at a time: its
    // pixel goes from the logo's red, 200, to the background's, 36, and
    // never back -- a cross-fade, never a cut through black.
    let reds: Vec<u8> = frames
        .iter()
        .map(|frame| at(frame, logo.x + 1, logo.y + 1)[0])
        .collect();
    println!("the logo's pixel, frame by frame: {reds:?}");
    assert_eq!(reds.first(), Some(&200));
    assert!(
        reds.windows(2).all(|pair| pair[1] <= pair[0]),
        "the logo came back: {reds:?}"
    );
    assert!(
        reds.iter().any(|red| (37..200).contains(red)),
        "no frame between the logo and the background: {reds:?}"
    );
    let centres = centres(&frames);
    println!("the window's centre, frame by frame: {centres:?}");
    assert!(
        centres.windows(2).all(|pair| pair[1] >= pair[0]),
        "the reveal went back: {centres:?}"
    );
    let between = centres
        .iter()
        .filter(|value| (1..=254).contains(*value))
        .count();
    // The desktop's one duration at 60 Hz is 12 refreshes: every frame
    // between the first, covered, and the last, shown, shows the window
    // partly.
    assert_eq!(
        u32::try_from(between).expect("a count"),
        passage_frames() - 2,
        "frames between covered and shown: {centres:?}"
    );
    let last = frames.last().expect("frames");
    assert_eq!(at(last, WIDTH / 2, HEIGHT / 2), [255, 255, 255, 255]);
    assert_eq!(
        at(last, logo.x + 1, logo.y + 1),
        [36, 31, 49, 255],
        "the logo is gone, the background under it"
    );
}

#[test]
fn a_compositor_that_awaits_no_client_reveals_from_its_first_frame() {
    // No shell, no greeter: nothing of the compositor's own is coming, and
    // the screen is not held covered for the deadline. The first frame is
    // still the firmware's, and the content fades in from it.
    let logo = logo();
    let (screen, frames, _busy) = Recording::new();
    let clock = screen.clock.clone();
    let mut session = Session::new(screen, us(), None).expect("a session");
    let started_us = session.now_us().expect("the clock");
    session.take_screen(Some(logo.clone()), false, started_us);
    let mut world = World::serving_stepped(session, clock);
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the content revealed",
    );
    // Revealed through the passage from the first frame, never held for
    // the deadline.
    let waited_us = world.now_us() - started_us;
    assert!(
        (PASSAGE_US..PASSAGE_US + 3 * REFRESH_US).contains(&waited_us),
        "waited {waited_us} us"
    );
    let said = world.session.take_said();
    assert!(
        said.iter()
            .any(|(priority, message, _)| *priority == Priority::Info
                && *message == &COMPOSITOR_REVEALED_WITHOUT_WAITING),
        "{:?}",
        named(said.clone())
    );
    assert!(
        !said
            .iter()
            .any(|(priority, _, _)| *priority == Priority::Warning),
        "{:?}",
        named(said.clone())
    );
    let revealed = frames_said_of_the_passage(&said, "revealed");
    assert_eq!(revealed, Some(passage_frames()));
    let frames = frames.borrow();
    assert!(
        frames.first().expect("a frame") == &firmware_s_frame(&logo),
        "the first frame is not the firmware's to the pixel"
    );
    let reds: Vec<u8> = frames
        .iter()
        .map(|frame| at(frame, logo.x + 1, logo.y + 1)[0])
        .collect();
    assert!(
        reds.windows(2).all(|pair| pair[1] <= pair[0]),
        "the logo came back: {reds:?}"
    );
    assert!(
        reds.iter().any(|red| (37..200).contains(red)),
        "no frame between the logo and the background: {reds:?}"
    );
    assert_eq!(at(frames.last().expect("frames"), 1, 1), [36, 31, 49, 255]);
}

#[test]
fn a_handover_frame_the_device_will_not_leave_on_the_screen_is_said() {
    let (screen, frames, _busy) = Recording::new();
    let clock = screen.clock.clone();
    screen.refusing.set(true);
    let mut session = Session::new(screen, us(), None).expect("a session");
    let now_us = session.now_us().expect("the clock");
    session.take_screen(Some(logo()), true, now_us);
    let mut world = World::serving_stepped(session, clock);
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    // Covered from its first frame, it is concealed as soon as it is asked;
    // the screen is given up once that frame is shown.
    world.session.ask_to_stop("the test");
    assert!(world.session.may_stop(world.now_us()));
    let until = Instant::now() + Timeout::Answer.duration();
    let said = loop {
        world.pump();
        world.session.give_up_screen();
        let said = world.session.take_said();
        // Asked of the device once the handover frame alone is shown: until
        // then, each give-up says why it was not asked.
        if said.iter().any(|(_, message, line)| {
            *message == &COMPOSITOR_HANDOVER_FRAME_LEFT
                || (*message == &COMPOSITOR_HANDOVER_FRAME_NOT_LEFT
                    && line.starts_with("cannot leave "))
        }) {
            break said;
        }
        assert!(Instant::now() < until, "the screen never given up");
        world.rest(until);
    };
    assert_eq!(
        given_up(&said),
        [(
            Priority::Warning,
            "cannot leave the handover frame on the screen: the screen is another session's now"
                .to_owned()
        )],
        "{said:?}"
    );
}

/// Verifies: M22.634. Technique: partition, the one reason of three the
/// other tests here leave unreached. Oracle: specification, decision 0294
/// (only the frame shown with no flip pending may be left) and
/// D-20261223-0423-2 (detect and warn). The give-up says why it left
/// nothing where a head takes no frame now -- a flip pending, or the screen
/// away or off -- though the handover frame alone is shown: an ordinary
/// case, said at info.
#[test]
fn a_head_that_takes_no_frame_keeps_the_handover_frame_from_staying_and_says_so() {
    let (mut world, frames, busy) = taken_on(Some(logo()), None);
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    // Covered from its first frame: once that frame is shown, the handover
    // frame alone is on the screen, and it is left there.
    turn_until(
        &mut world,
        |session| {
            session.give_up_screen();
            given_up(&session.take_said()) == [(Priority::Info, LEFT.to_owned())]
        },
        "the handover frame alone shown",
    );
    // The screen takes no frame now: nothing is asked of it, and why is said.
    busy.set(true);
    world.session.give_up_screen();
    assert_eq!(
        given_up(&world.session.take_said()),
        [not_left(&format!(
            "{HEADLESS} takes no frame now: a flip is pending, or the screen is away or off"
        ))]
    );
}

#[test]
fn asked_to_stop_the_session_conceals_its_content_and_leaves_the_firmware_s_frame() {
    let logo = logo();
    let (mut world, frames) = handed_over(Some(logo.clone()));
    let _window = world.shown(100, 80, 0xffff_ffff);
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the content revealed",
    );
    assert!(!world.session.may_stop(world.now_us()), "not asked");
    let revealed = frames.borrow().len();
    world.session.ask_to_stop("the test");
    let asked = world.now_us();
    assert!(!world.session.may_stop(asked), "concealed at once");
    turn_until(
        &mut world,
        |session| session.may_stop(session.now_us().expect("the clock")),
        "the content concealed",
    );
    let stopped = world.now_us() - asked;
    assert!(
        (PASSAGE_US..STOP_BOUND_US).contains(&stopped),
        "{stopped} us to conceal"
    );
    let concealed = frames_said_of_the_passage(&world.session.take_said(), "concealed");
    assert_eq!(concealed, Some(passage_frames()));
    // Concealed, it draws no more: a frame a client asks for now would be
    // the same picture, and drawing it would hold the screen it gives up.
    let drawn = frames.borrow().len();
    // Its callback waits: nobody sees the window behind the handover frame
    // (rules R22.29), so the client's frame is asked and never awaited.
    let late = world.window();
    let buffer = world.buffer(50, 50, 0xff00_ff00);
    late.surface.attach(Some(&buffer), 0, 0);
    late.surface.damage_buffer(0, 0, 50, 50);
    let _frame = late.surface.frame(&world.handle(), ());
    late.surface.commit();
    world.pump();
    world
        .session
        .advance(world.now_us() + STOP_BOUND_US)
        .expect("the frame due");
    assert_eq!(frames.borrow().len(), drawn, "a frame drawn once concealed");
    assert!(world.session.may_stop(world.now_us()));
    // The handover frame alone on the screen: it is left there for the
    // next holder.
    world.session.give_up_screen();
    assert_eq!(left_on_the_screen(&mut world), 1);
    let frames = frames.borrow();
    let concealing = &frames[revealed..];
    let centres = centres(concealing);
    println!("the window's centre while it is concealed: {centres:?}");
    assert!(
        centres.windows(2).all(|pair| pair[1] <= pair[0]),
        "the concealing went back: {centres:?}"
    );
    assert!(
        centres.iter().any(|value| (8..=247).contains(value)),
        "no frame between shown and concealed: {centres:?}"
    );
    assert!(
        concealing.last().expect("frames") == &firmware_s_frame(&logo),
        "the last frame is not the firmware's to the pixel"
    );
}

#[test]
fn without_a_logo_the_handover_frame_is_black_and_a_screen_nobody_draws_on_is_revealed_at_its_deadline()
 {
    let (mut world, frames) = handed_over(None);
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    assert!(all_black(&frames.borrow()[0]), "the first frame is black");
    let deadline = world
        .session
        .desktop()
        .handover_deadline()
        .expect("a deadline from the first frame");
    let first_us = world.session.desktop().frame_time_us();
    assert_eq!(deadline, first_us + REVEAL_DEADLINE_US);
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the screen revealed at the deadline",
    );
    // The reveal starts at the first frame at the deadline or after it and
    // ends at the first frame its passage's time after that.
    let revealed_us = world.session.desktop().frame_time_us();
    assert!(
        (deadline + PASSAGE_US..deadline + PASSAGE_US + 2 * REFRESH_US).contains(&revealed_us),
        "revealed at {revealed_us}, the deadline {deadline}"
    );
    let said = named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_REVEALED_AT_THE_DEADLINE.id,
            "no client drew within 3000 ms of the first frame: the screen is revealed as it is"
                .to_owned()
        )),
        "{said:?}"
    );
    let last = frames.borrow().last().cloned().expect("frames");
    assert_eq!(at(&last, 1, 1), [36, 31, 49, 255], "the background shown");
}

#[test]
fn the_compositor_s_own_colours_reveal_nothing_while_no_client_drew() {
    // Only a client's surface reveals the session: the overview's fills --
    // its backdrop, the workspace's card -- are the compositor's own, and
    // the handover frame keeps covering them.
    let (mut world, frames) = handed_over(Some(logo()));
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    world.session.desktop_mut().toggle_overview();
    let opened = frames.borrow().len();
    turn_until(
        &mut world,
        |_| frames.borrow().len() > opened + 1,
        "frames of the overview opening",
    );
    assert!(world.session.desktop().overview_progress() > 0.0);
    let coverage = world
        .session
        .desktop()
        .handover_frame()
        .map(|cover| cover.coverage);
    assert_eq!(coverage, Some(1.0), "still covered");
    let said = named(world.session.take_said());
    assert!(
        !said
            .iter()
            .any(|(_, message, _)| *message == COMPOSITOR_REVEALED_BY_A_CLIENT.id),
        "{said:?}"
    );
    assert!(
        frames.borrow()[opened..]
            .iter()
            .all(|frame| frame == &firmware_s_frame(&logo())),
        "a frame of the overview showed through"
    );
}

#[test]
fn a_screen_never_handed_over_is_given_up_at_once() {
    let mut world = World::new(60_000);
    let _window = world.shown(10, 10, 0xffff_ffff);
    assert!(world.session.desktop().handover_frame().is_none());
    world.session.ask_to_stop("the test");
    assert!(world.session.may_stop(world.now_us()));
    assert!(world.session.desktop().is_concealed(), "nothing to conceal");
    // Never handed over, it holds no handover frame to leave: its give-up
    // is the screen's end alone, with no word of a frame.
    world.session.give_up_screen();
    let said = given_up(&world.session.take_said());
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn a_session_back_in_front_shows_its_content_at_once_and_away_it_stops_at_once() {
    let bus = Bus::start("compositor-handover");
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let (mut world, frames, _busy) = taken_on(Some(logo()), Some(seat(&bus)));
    let _window = world.shown(100, 80, 0xffff_ffff);
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the content revealed",
    );
    in_front(&mut world, &stand_in, false);
    in_front(&mut world, &stand_in, true);
    // Until the login's handover says the other holder left the
    // handover frame (decision 0269), the screen is whatever it left: the
    // content is drawn at once, never a frame of black first.
    let back = frames.borrow().len();
    turn_until(
        &mut world,
        |_| frames.borrow().len() > back,
        "a frame back in front",
    );
    assert!(world.session.desktop().handover_frame().is_none());
    assert_eq!(
        at(&frames.borrow()[back], WIDTH / 2, HEIGHT / 2),
        [255, 255, 255, 255],
        "the first frame back shows the window"
    );
    // Away again and asked to stop, it stops at once: nothing it draws
    // reaches the screen, so nothing is concealed.
    in_front(&mut world, &stand_in, false);
    world.session.ask_to_stop("the test");
    assert!(world.session.may_stop(world.now_us()));
    // The screen is another holder's: nothing of this one is left on it,
    // and that is said.
    world.session.give_up_screen();
    assert_eq!(
        given_up(&world.session.take_said()),
        [not_left("the session is not in front of its seat")]
    );
}

#[test]
fn a_deadline_passed_away_from_the_front_reveals_the_screen_without_a_frame_and_wakes_nobody() {
    let bus = Bus::start("compositor-handover-away");
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let (mut world, frames, _busy) = taken_on(None, Some(seat(&bus)));
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    in_front(&mut world, &stand_in, false);
    let drawn = frames.borrow().len();
    // Counted from the first frame's presentation, which may lie a
    // refresh ahead of the clock when it was drawn.
    let deadline = world
        .session
        .desktop()
        .handover_deadline()
        .expect("the handover frame waits");
    world.session.advance(deadline - 1).expect("advanced");
    assert_eq!(
        world.session.desktop().handover_deadline(),
        Some(deadline),
        "not yet"
    );
    let past = deadline + 1;
    world.session.advance(past).expect("advanced");
    assert_eq!(world.session.desktop().handover_deadline(), None);
    assert!(
        world.session.deadline().is_none_or(|at| at > past),
        "the session is woken at once again: {:?}",
        world.session.deadline()
    );
    assert_eq!(frames.borrow().len(), drawn, "no frame drawn away");
    let said = named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_REVEALED_AT_THE_DEADLINE.id,
            "no client drew within 3000 ms of the first frame: the screen is revealed as it is"
                .to_owned()
        )),
        "{said:?}"
    );
    // Back in front, nobody saw a passage: the content is shown at once.
    in_front(&mut world, &stand_in, true);
    turn_until(
        &mut world,
        |_| frames.borrow().len() > drawn,
        "a frame back in front",
    );
    assert!(world.session.desktop().handover_frame().is_none());
    assert_eq!(
        at(&frames.borrow()[drawn], 1, 1),
        [36, 31, 49, 255],
        "the first frame back shows the background"
    );
}

/// The screen's whole logical space, as a frame of its one head draws it.
fn the_screen() -> Rectangle<Logical> {
    Rectangle::<Logical>::new(
        atomos_wayland::geometry::Point::new(0, 0),
        atomos_wayland::geometry::Size::new(
            i32::try_from(WIDTH).expect("a width"),
            i32::try_from(HEIGHT).expect("a height"),
        ),
    )
}

/// The paces a concealing is judged by, as the test after gives them:
/// the presentation times of whole frames and of frames of a
/// part, in microseconds, what the judgment says, and whether the
/// concealing is drawn at once.
const CONCEALINGS: [(&[i64], &[i64], &str, bool); 5] = [
    (
        &[16_000, 900_000, 15_000, 17_000, 16_000],
        &[],
        "the passage fades through its 200 ms: a frame of the whole screen takes 16 ms to draw, \
         the median of the last 5",
        false,
    ),
    (
        &[],
        &[],
        "the passage fades through its 200 ms: the screen's pace is not known: 0 frame(s) of the \
         whole screen timed, 3 wanted, and 0 of a part, none of which tells it too slow",
        false,
    ),
    (
        &[640_000, 1_965_000],
        &[4_000, 3_000, 5_000],
        "the passage fades through its 200 ms: the screen's pace is not known: 2 frame(s) of the \
         whole screen timed, 3 wanted, and 3 of a part, none of which tells it too slow",
        false,
    ),
    (
        &[1_300_000, 16_000, 1_250_000, 1_400_000, 1_310_000],
        &[],
        "the passage is drawn at once: a frame of the whole screen takes 1300 ms to draw, the \
         median of the last 5, the passage's 200 ms or longer",
        true,
    ),
    (
        &[640_000, 1_965_000],
        &[980_000, 1_020_000, 1_050_000, 990_000],
        "the passage is drawn at once: a frame of a part of the screen takes 1020 ms to draw, the \
         median of the last 4, and the whole screen no less, the passage's 200 ms or longer",
        true,
    ),
];

#[test]
fn the_concealing_fades_on_a_fast_or_untimed_screen_and_is_drawn_in_one_frame_on_a_slow_one() {
    // The screen's pace given, the frames' presentations injected: a fast
    // screen with one slow frame among its last five fades through the
    // passage, and so does a session that timed no whole frame, or too few
    // to know, where its frames of a part are fast -- a pace not known
    // never cuts, even where the few whole ones were slow; one whose whole
    // frames are known to take longer than the passage, or with too few of
    // those whose frames of a part do, draws the concealing at once, in the
    // next frame alone. Each says what it was judged by.
    let area = the_screen();
    for (whole, parts, why, at_once) in CONCEALINGS {
        let (mut world, _frames) = handed_over(Some(logo()));
        let _window = world.shown(100, 80, 0xffff_ffff);
        turn_until(
            &mut world,
            |session| session.desktop().handover_frame().is_none(),
            "the content revealed",
        );
        world.session.take_said();
        // The pace given alone: none of the frames the session drew so far.
        let desktop = world.session.desktop_mut();
        *desktop.pace_mut() = Pace::NONE;
        for time in whole {
            desktop.pace_mut().record(*time);
        }
        for time in parts {
            desktop.pace_mut().record_part(*time);
        }
        desktop.conceal();
        let first = desktop.frame_time_us() + 1_000_000;
        desktop.set_frame_time(frame(first), area);
        let coverage = desktop.handover_frame().map_or(0.0, |cover| cover.coverage);
        let said = desktop.take_said();
        let lines: Vec<(&str, &str)> = said
            .iter()
            .map(|(_, message, line)| (message.id, line.as_str()))
            .collect();
        let judged = (COMPOSITOR_PASSAGE_JUDGED.id, why);
        if at_once {
            // The next frame is the handover frame alone: the passage
            // ended in it, and nothing of the content is drawn after.
            assert!((coverage - 1.0).abs() < f64::EPSILON, "{coverage}");
            assert!(desktop.is_concealed());
            assert_eq!(
                lines,
                [
                    judged,
                    (
                        COMPOSITOR_CONTENT_CONCEALED.id,
                        "the content was concealed over 0 ms in 1 frames"
                    )
                ],
                "{whole:?} {parts:?}"
            );
        } else {
            // The passage's first frame shows its start -- the curve's
            // value there, a millionth or less; it is concealed once the
            // passage's time is past, three frames on.
            assert!(coverage < 1e-6, "{coverage}");
            assert!(!desktop.is_concealed());
            assert_eq!(lines, [judged], "{whole:?} {parts:?}");
            desktop.set_frame_time(frame(first + PASSAGE_US / 2), area);
            assert!(!desktop.is_concealed());
            desktop.set_frame_time(frame(first + PASSAGE_US), area);
            assert!(desktop.is_concealed());
            assert_eq!(
                named(desktop.take_said()),
                [(
                    Priority::Info,
                    COMPOSITOR_CONTENT_CONCEALED.id,
                    format!(
                        "the content was concealed over {} ms in 3 frames",
                        PASSAGE_US / 1000
                    )
                )]
            );
        }
    }
}

#[test]
fn under_reduced_motion_the_concealing_is_drawn_at_once_with_no_reason_of_the_pace() {
    // A passage of no time is drawn in the next frame on any screen: a slow
    // pace adds no line of its own to it.
    let (mut world, _frames) = handed_over(Some(logo()));
    let _window = world.shown(100, 80, 0xffff_ffff);
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the content revealed",
    );
    world.session.take_said();
    let desktop = world.session.desktop_mut();
    for time in [1_300_000, 1_250_000, 1_400_000] {
        desktop.pace_mut().record(time);
    }
    desktop.set_reduced_motion(true);
    desktop.conceal();
    let area = the_screen();
    desktop.set_frame_time(frame(desktop.frame_time_us() + 1_000_000), area);
    assert!(desktop.is_concealed());
    assert_eq!(
        named(desktop.take_said()),
        [(
            Priority::Info,
            COMPOSITOR_CONTENT_CONCEALED.id,
            "the content was concealed over 0 ms in 1 frames".to_owned()
        )]
    );
}

#[test]
fn a_screen_that_cannot_show_the_concealing_is_given_up_at_the_stop_bound() {
    let (mut world, frames, busy) = taken_on(Some(logo()), None);
    let _window = world.shown(100, 80, 0xffff_ffff);
    turn_until(
        &mut world,
        |session| session.desktop().handover_frame().is_none(),
        "the content revealed",
    );
    // The screen takes no more frames -- a flip that never completes --,
    // and what was drawn is presented.
    busy.set(true);
    turn_until(
        &mut world,
        |session| session.deadline().is_none(),
        "the frames drawn presented",
    );
    let drawn = frames.borrow().len();
    world.session.ask_to_stop("the test");
    let asked = world.now_us();
    assert!(!world.session.may_stop(asked));
    assert_eq!(
        world.session.deadline(),
        Some(asked + STOP_BOUND_US),
        "woken at the bound"
    );
    assert!(!world.session.may_stop(asked + STOP_BOUND_US - 1));
    assert!(!said_unconcealed(&mut world), "said before the bound");
    assert!(world.session.may_stop(asked + STOP_BOUND_US));
    assert!(said_unconcealed(&mut world), "the bound's end said");
    assert_eq!(frames.borrow().len(), drawn, "nothing drawn meanwhile");
    assert!(!world.session.desktop().is_concealed());
    // The content is on the screen still: nothing is left there, and that
    // is said.
    world.session.give_up_screen();
    assert_eq!(
        given_up(&world.session.take_said()),
        [not_left(&format!(
            "the frame last shown on {HEADLESS} is not the handover frame alone"
        ))]
    );
}

/// Whether the session said, as a warning, that the stop's bound gave the
/// screen up before the content was concealed, naming the bound, since the
/// last entries were taken.
fn said_unconcealed<S: Screen>(world: &mut World<S>) -> bool {
    let bound = format!(" within {} ms of the stop", STOP_BOUND_US / 1000);
    world
        .session
        .take_said()
        .iter()
        .any(|(priority, message, line)| {
            *priority == Priority::Warning
                && *message == &COMPOSITOR_CONCEALED_LATE
                && line.contains(&bound)
        })
}

/// What the session says once it left the handover frame on the screen.
const LEFT: &str = "the handover frame is left on the screen for its next holder";

/// How often the session said it left the handover frame on the screen
/// since the last lines were taken.
fn left_on_the_screen<S: Screen>(world: &mut World<S>) -> usize {
    world
        .session
        .take_said()
        .iter()
        .filter(|(_, message, _)| *message == &COMPOSITOR_HANDOVER_FRAME_LEFT)
        .count()
}

/// What of `said` is the give-up's word on the handover frame: that it was
/// left, that the device refused it, or why it was not asked.
fn given_up(said: &[Said]) -> Vec<(Priority, String)> {
    said.iter()
        .filter(|(_, message, _)| {
            [
                &COMPOSITOR_HANDOVER_FRAME_LEFT,
                &COMPOSITOR_HANDOVER_FRAME_NOT_LEFT,
            ]
            .contains(message)
        })
        .map(|(priority, _, line)| (*priority, line.clone()))
        .collect()
}

/// The give-up's word that the handover frame was not asked to stay on the
/// screen, `why`: an ordinary end, said at info.
fn not_left(why: &str) -> (Priority, String) {
    (
        Priority::Info,
        format!("the handover frame is not left on the screen: {why}"),
    )
}

/// A Windows bitmap of 2x2 pixels, 24 bits each, rows from the bottom:
/// what a firmware's BGRT holds, small.
fn bitmap() -> Vec<u8> {
    let mut file = vec![0_u8; 54 + 16];
    file[..2].copy_from_slice(b"BM");
    file[2..6].copy_from_slice(&70_u32.to_le_bytes());
    file[10..14].copy_from_slice(&54_u32.to_le_bytes());
    file[14..18].copy_from_slice(&40_u32.to_le_bytes());
    file[18..22].copy_from_slice(&2_i32.to_le_bytes());
    file[22..26].copy_from_slice(&2_i32.to_le_bytes());
    file[26..28].copy_from_slice(&1_u16.to_le_bytes());
    file[28..30].copy_from_slice(&24_u16.to_le_bytes());
    for pixel in file[54..].chunks_mut(8) {
        pixel[..6].copy_from_slice(&[10, 20, 30, 40, 50, 60]);
    }
    file
}

/// The entries a session that took its screen from the BGRT at `firmware`
/// said, and whether the handover frame covers its screen.
fn taken_from(firmware: Option<&std::path::Path>) -> (Vec<(Priority, &'static str, String)>, bool) {
    let (mut world, _frames) = handed_over(None);
    // Taken once more, from the table: the last word is the table's.
    world.session.take_said();
    world
        .session
        .take_screen_from(firmware, (true, true), world.now_us());
    let said = named(world.session.take_said());
    (said, world.session.desktop().handover_frame().is_some())
}

#[test]
fn the_screen_is_taken_with_the_logo_the_firmware_s_table_describes_and_what_was_read_is_said() {
    let table = tempfile::tempdir().expect("a directory");
    for (file, held) in [
        ("status", "1"),
        ("type", "0"),
        ("xoffset", "7"),
        ("yoffset", "9"),
    ] {
        std::fs::write(table.path().join(file), format!("{held}\n")).expect("written");
    }
    std::fs::write(table.path().join("image"), bitmap()).expect("written");
    let (said, covered) = taken_from(Some(table.path()));
    assert_eq!(
        said,
        [(
            Priority::Info,
            COMPOSITOR_FIRMWARE_LOGO.id,
            "the firmware's logo, 2x2 at 7,9, is the handover frame's".to_owned()
        )]
    );
    assert!(covered);
    let (said, covered) = taken_from(Some(&table.path().join("absent")));
    assert_eq!(
        said,
        [(
            Priority::Info,
            COMPOSITOR_FIRMWARE_LOGO.id,
            "the firmware describes no logo: the handover frame is black".to_owned()
        )]
    );
    assert!(covered);
    std::fs::write(table.path().join("type"), "1\n").expect("written");
    let (said, covered) = taken_from(Some(table.path()));
    assert_eq!(
        said,
        [(
            Priority::Warning,
            COMPOSITOR_IMAGE_NOT_DRAWN.id,
            "the firmware's logo is not drawn: the BGRT's image is of type 1, and ACPI defines \
             only 0, a bitmap"
                .to_owned()
        )]
    );
    assert!(covered, "taken all the same, black");
}

/// Requirement: a session that awaits its bar -- a desktop's, whose shell
/// draws one -- holds an application's window for it, and one that awaits
/// none -- a greeter's, whose login screen it awaits and which draws no
/// bar, and a kiosk's -- holds none (M22.420: a greeter's start said its
/// bar late at every start). Technique: partition, the three profiles'
/// pairs. Oracle: the bar's deadline, [`BAR_AWAITED_US`] after the screen
/// was taken, or none. Escape: ESC-98.
#[test]
fn only_a_session_that_awaits_its_bar_awaits_it() {
    let table = tempfile::tempdir().expect("a directory");
    let firmware = table.path().join("absent");
    // A desktop's, a greeter's -- whose login screen draws no bar -- and a
    // kiosk's.
    for (awaits, held) in [
        ((true, true), Some(BAR_AWAITED_US)),
        ((true, false), None),
        ((false, false), None),
    ] {
        let (mut world, _frames) = handed_over(None);
        let now = world.now_us();
        world.session.take_screen_from(Some(&firmware), awaits, now);
        assert_eq!(
            world.session.desktop().bar_deadline(),
            held.map(|wait| now + wait),
            "awaiting a client and its bar: {awaits:?}"
        );
    }
}

#[test]
fn a_screen_nobody_handed_over_is_not_taken() {
    let mut world = World::new(60_000);
    world
        .session
        .take_screen_from(None, (true, true), world.now_us());
    assert_eq!(world.session.take_said(), []);
    assert!(world.session.desktop().handover_frame().is_none());
}

#[test]
fn a_logo_the_renderer_refuses_is_said_and_the_handover_frame_is_black() {
    let mut torn = logo();
    torn.image.pixels.truncate(4);
    let (mut world, frames) = handed_over(Some(torn));
    turn_until(
        &mut world,
        |_| !frames.borrow().is_empty(),
        "the first frame",
    );
    assert!(all_black(&frames.borrow()[0]), "the first frame is black");
    let said = named(world.session.take_said());
    assert!(
        said.iter()
            .any(|(priority, message, line)| *priority == Priority::Warning
                && *message == COMPOSITOR_IMAGE_NOT_DRAWN.id
                && line.starts_with("the firmware's logo ")),
        "{said:?}"
    );
}

/// A recording session that took its screen from the firmware, and the
/// time each of its frames takes to draw.
fn slowed(logo: Option<Logo>) -> (World<Recording>, Rc<Cell<i64>>) {
    let (screen, _frames, _busy) = Recording::new();
    let clock = screen.clock.clone();
    let drawing = Rc::clone(&screen.drawing);
    let mut session = Session::new(screen, us(), None).expect("a session");
    let now_us = session.now_us().expect("the clock");
    session.take_screen(logo, true, now_us);
    (World::serving_stepped(session, clock), drawing)
}

#[test]
fn a_stop_whose_frames_draw_slowly_is_concealed_within_the_bound() {
    // The pace before the stop fast (the reveal fades through fast whole
    // frames) or not known (the reveal drawn at once); then every frame
    // takes 800 ms, as on a loaded machine's software rasteriser.
    for unknown in [false, true] {
        let (mut world, drawing) = slowed(Some(logo()));
        world.session.desktop_mut().set_reduced_motion(unknown);
        let _window = world.shown(100, 80, 0xffff_ffff);
        turn_until(
            &mut world,
            |session| session.desktop().handover_frame().is_none(),
            "the content revealed",
        );
        world.session.desktop_mut().set_reduced_motion(false);
        world.session.take_said();
        drawing.set(800_000);
        world.session.ask_to_stop("the test");
        let asked = world.now_us();
        turn_until(
            &mut world,
            |session| session.may_stop(session.now_us().expect("the clock")),
            "the session may stop",
        );
        let stopped = world.now_us() - asked;
        // What the passage was judged by, as said.
        let said: Vec<String> = world
            .session
            .take_said()
            .into_iter()
            .filter(|(_, message, _)| *message == &COMPOSITOR_PASSAGE_JUDGED)
            .map(|(_, _, line)| line)
            .collect();
        println!("pace unknown {unknown}: may stop after {stopped} us; said {said:?}");
        assert!(
            world.session.desktop().is_concealed() && stopped < STOP_BOUND_US,
            "pace unknown {unknown}: not concealed within the bound ({stopped} us): {said:?}"
        );
        // Judged as it starts by the pace before the stop, and drawn at
        // once by its frame 800 ms after the one before: the same judgment,
        // said in the same words.
        let pace = if unknown {
            "the passage fades through its 200 ms: the screen's pace is not known"
        } else {
            "the passage fades through its 200 ms: a frame of the whole screen takes 0 ms"
        };
        assert!(said.iter().any(|line| line.starts_with(pace)), "{said:?}");
        assert!(
            said.iter()
                .any(|line| line.starts_with("the passage is drawn at once: a frame came 8")),
            "{said:?}"
        );
        // Once its last frame is presented, the handover frame alone is on
        // the screen: it is left there.
        let presented = world.now_us() + REFRESH_US;
        world.reach(presented);
        world
            .session
            .advance(presented)
            .expect("the frame presented");
        world.session.give_up_screen();
        assert_eq!(left_on_the_screen(&mut world), 1);
    }
}
