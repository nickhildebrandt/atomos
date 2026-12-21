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
use std::time::Duration;

use atomos_compositor::capture::{self, Asked};
use atomos_compositor::desktop::Desktop;
use atomos_compositor::frame_clock::State;
use atomos_compositor::headless::Headless;
use atomos_compositor::logind::Logind;
use atomos_compositor::session::{Error, Flip, Screen, Seat, Session};
use atomos_compositor::time::now_us;
use atomos_event_loop::{EventLoop, Generic, LoopHandle, PostAction};
use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::ShellRole;
use atomos_wayland::geometry::Point;
use atomos_wayland::socket::Accepted;
use wayland_client::protocol::wl_callback;

use common::devices::{FakeDevices, Played, Queued};
use common::keyboard::us;
use common::logind::{Bus, FakeLogind, Keeping, Say, said_by_logind, seat, seat_with};
use common::world::{Feedback, World, background, near};

/// A headless screen whose frames are shown when the test flips them:
/// what [`Screen::render`] returns is `None`, and the screen is busy until
/// its flip is read.
#[derive(Debug)]
struct Flipping {
    inner: Headless,
    busy: bool,
    flips: Vec<Flip>,
}

impl Screen for Flipping {
    fn size(&self) -> atomos_graphics::Size {
        self.inner.size()
    }

    fn refresh_millihertz(&self) -> u32 {
        self.inner.refresh_millihertz()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Option<i64>, Error> {
        self.inner.render(desktop, interval_us)?;
        self.busy = true;
        Ok(None)
    }

    fn is_busy(&self) -> bool {
        self.busy
    }

    fn flips(&mut self) -> Result<Vec<Flip>, Error> {
        self.busy = false;
        Ok(std::mem::take(&mut self.flips))
    }
}

/// A screen whose source is a regular file, which epoll refuses.
#[derive(Debug)]
struct Refusing(Headless);

impl Screen for Refusing {
    fn size(&self) -> atomos_graphics::Size {
        self.0.size()
    }

    fn refresh_millihertz(&self) -> u32 {
        self.0.refresh_millihertz()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.0.renderer()
    }

    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Option<i64>, Error> {
        self.0.render(desktop, interval_us)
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
/// paused, it is busy. It keeps whether it was told to draw or not.
#[derive(Debug)]
struct Mastered {
    inner: Headless,
    broken: bool,
    master: bool,
    active: bool,
    told: Vec<bool>,
    renders: usize,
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
        }
    }
}

impl Screen for Mastered {
    fn size(&self) -> atomos_graphics::Size {
        self.inner.size()
    }

    fn refresh_millihertz(&self) -> u32 {
        self.inner.refresh_millihertz()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Option<i64>, Error> {
        if self.broken {
            return Err(Error::Io(std::io::Error::other("the device is gone")));
        }
        if !self.master {
            return Err(Error::Away);
        }
        self.renders += 1;
        self.inner.render(desktop, interval_us)
    }

    fn is_busy(&self) -> bool {
        !self.active
    }

    fn set_active(&mut self, active: bool) {
        self.active = active;
        self.told.push(active);
    }
}

fn headless() -> Headless {
    Headless::new(
        atomos_graphics::Size {
            width: 64,
            height: 48,
        },
        60_000,
        now_us().expect("the clock"),
    )
    .expect("a headless screen")
}

#[test]
fn a_frame_is_presented_when_its_page_flip_is_read() {
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
    };
    let mut session = Session::new(screen, "FLIPPING-1", us(), None).expect("a session");
    // The first frame: the desktop starts damaged, the background to draw.
    let start = now_us().expect("the clock");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame drawn");
    assert!(session.screen().is_busy(), "the frame waits for its flip");
    assert_eq!(session.clock().state(), State::DispatchedOne);
    assert_eq!(
        session.deadline(),
        None,
        "nothing is due before the flip: no time is known, no frame may start"
    );
    // The flip: the frame drawn is shown.
    let later = now_us().expect("the clock");
    session.screen().flips.push(Flip {
        time_us: later,
        sequence: 7,
    });
    session.flipped(later).expect("the flip read");
    assert!(!session.screen().is_busy());
    assert_eq!(
        session.clock().state(),
        State::Idle,
        "the frame was presented at its flip"
    );
    // A flip read with no frame drawn waiting is no frame's.
    session.screen().flips.push(Flip {
        time_us: now_us().expect("the clock"),
        sequence: 8,
    });
    session
        .flipped(now_us().expect("the clock"))
        .expect("a flip of no frame read");
    assert_eq!(session.clock().state(), State::Idle);
}

#[test]
fn a_screen_whose_source_the_loop_refuses_is_a_loop_error() {
    let mut session =
        Session::new(Refusing(headless()), "REFUSING-1", us(), None).expect("a session");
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
    let mut session = Session::new(headless(), "HEADLESS-1", us(), None).expect("a session");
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
    let bus = Bus::start("compositor-logind");
    let fake = FakeLogind::start(&bus, Keeping::default());
    let screen = Flipping {
        inner: headless(),
        busy: false,
        flips: Vec::new(),
    };
    let mut session =
        Session::new(screen, "FLIPPING-1", us(), Some(seat(&bus))).expect("a session");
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
    let bus = Bus::start("compositor-logind");
    let fake = FakeLogind::start(&bus, Keeping::default());
    let session =
        Session::new(Mastered::new(), "MASTERED-1", us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    let renders = world.session.screen().renders;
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
}

/// Whether a session on `seat` starts away from the front: it draws
/// nothing and lets its devices go until logind says it is in front, and
/// then draws. `played` is what its devices were asked.
fn starts_away(seat: Seat, fake: &FakeLogind, played: &Rc<RefCell<Played>>) {
    let mut session =
        Session::new(Mastered::new(), "MASTERED-1", us(), Some(seat)).expect("a session");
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
            now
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
    let bus = Bus::start("compositor-logind");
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
    let bus = Bus::start("compositor-logind");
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
fn a_screen_that_fails_to_draw_otherwise_ends_the_session_with_its_error() {
    let mut screen = Mastered::new();
    screen.broken = true;
    let mut session = Session::new(screen, "MASTERED-1", us(), None).expect("a session");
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
    };
    let mut session = Session::new(screen, "FLIPPING-1", us(), None).expect("a session");
    let start = now_us().expect("the clock");
    session.dispatch_clients(start).expect("no clients to read");
    session.advance(start).expect("the first frame drawn");
    session.screen().flips.push(Flip {
        time_us: start + 1_000,
        sequence: 1,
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
        )
        .expect("a picture");
    // Each frame after it, flipped a refresh later, until the flash ends.
    let mut flashed = 0;
    let mut now = at_us;
    for sequence in 2..202 {
        session.advance(now).expect("a frame");
        if session.desktop().flash().is_some() {
            flashed += 1;
        }
        now += 16_667;
        if session.screen().is_busy() {
            session.screen().flips.push(Flip {
                time_us: now,
                sequence,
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
    };
    World::serving(Session::new(screen, "FLIPPING-1", us(), None).expect("a session"))
}

/// Pumps until the screen is busy with a frame drawn and not yet flipped.
fn until_drawn(world: &mut World<Flipping>) {
    let started = std::time::Instant::now();
    while !world.session.screen().is_busy() {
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
    world
        .session
        .screen()
        .flips
        .push(Flip { time_us, sequence });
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
    // A frame showing the window drawn, its flip not yet come.
    until_drawn(&mut world);
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    assert!(world.session.desktop().awaits_lock_frame());
    // The frame flipped was drawn before the lock: it showed the window.
    flip(&mut world, 1);
    world.as_guest(&mut locker, World::pump);
    assert_eq!(locker.told.lock, Vec::<&str>::new());
    assert!(world.session.desktop().awaits_lock_frame());
    // The next frame, drawn locked, drawn and flipped: now it is locked.
    until_drawn(&mut world);
    world.as_guest(&mut locker, World::pump);
    assert_eq!(locker.told.lock, Vec::<&str>::new(), "drawn, not yet shown");
    flip(&mut world, 2);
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
    // The next frame shows the solid colour alone.
    until_drawn(&mut world);
    flip(&mut world, sequence + 2);
    assert_eq!(not_background(&mut world), Vec::<(i32, i32)>::new());
    assert!(world.session.desktop().is_locked());
}

/// The points of the last frame drawn showing other than the background,
/// the pointer's image aside.
fn not_background(world: &mut World<Flipping>) -> Vec<(i32, i32)> {
    let cursor = world.session.desktop().cursor().map(|(_, at)| at);
    let size = world.session.screen().size();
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
        .filter(|&(x, y)| !cursor.is_some_and(|at| at.contains(Point::new(x, y))))
        .filter(|&(x, y)| {
            let at = usize::try_from((y * width + x) * 4).expect("an index");
            let pixel: [u8; 4] = pixels[at..at + 4].try_into().expect("four bytes");
            !near(pixel, background())
        })
        .collect()
}

#[test]
fn the_feedback_of_a_frame_dropped_for_want_of_drm_s_master_is_discarded() {
    let session = Session::new(Mastered::new(), "MASTERED-1", us(), None).expect("a session");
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
