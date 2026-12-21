// SPDX-License-Identifier: GPL-3.0-or-later

//! A session on a screen of two monitors, the second of which is plugged
//! in and out: the outputs laid side by side, each with a frame clock of
//! its own and drawn when the desktop changed; a window opened on the
//! monitor the pointer is on; the pointer held to the monitors; and a hot
//! plug followed -- the output gone, its windows brought onto the primary
//! monitor, and the output back when the monitor is; a monitor replaced on
//! the primary's connector, its frames answered; a configuration the
//! screen cannot show whole, a monitor given up and the rest laid out; the
//! global of a monitor gone bound late and removed only in its time; and a
//! monitor plugged while the session was away found on its coming back.

mod common;

use atomos_compositor::desktop::{Desktop, RETIRED_FOR};
use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_compositor::time::now_us;
use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use wayland_client::protocol::wl_output;

use common::keyboard::us;
use common::logind::{Bus, FakeLogind, Keeping, Say, seat};
use common::world::{Told, Window, World};

/// Two headless monitors, `LEFT-1` the primary at 60 Hz and `RIGHT-1` at
/// 75 Hz, both 320x240 -- the first as wide as `wiring` says --, drawn by
/// one renderer, as a device's heads are, numbered as `wiring` says; the
/// second plugged in while `wiring` says so. A rescan reads `wiring` into
/// `seen`, the heads the session is told of. It counts the frames each
/// drew, hands the session the flips of a head it does not have when asked
/// for flips, leaves its frames waiting for flips that never come while
/// `held`, gives up the second monitor at its next frame when `crowded`,
/// as a device that refuses both at once, and fails to rescan while
/// `unreadable`.
#[derive(Debug)]
struct Pair {
    inner: Headless,
    wiring: Wiring,
    seen: Wiring,
    held: bool,
    crowded: Crowded,
    unreadable: bool,
    drawn: [usize; 2],
    areas: Vec<Rectangle<Logical>>,
}

/// The monitors as they are plugged: whether the second is, each one's
/// serial, and the first's width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wiring {
    plugged: bool,
    serials: [u64; 2],
    left_width: u32,
}

/// Whether the screen gives up its second monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Crowded {
    /// It does not.
    No,
    /// At its next frame.
    AtNextFrame,
    /// It did, and has not said so yet.
    GaveUp,
}

impl Pair {
    fn new() -> Self {
        let inner = Headless::new(
            atomos_graphics::Size {
                width: 320,
                height: 240,
            },
            60_000,
            now_us().expect("the clock"),
        )
        .expect("a headless screen");
        let wiring = Wiring {
            plugged: true,
            serials: [1, 2],
            left_width: 320,
        };
        Self {
            inner,
            wiring,
            seen: wiring,
            held: false,
            crowded: Crowded::No,
            unreadable: false,
            drawn: [0; 2],
            areas: Vec::new(),
        }
    }
}

/// `head` named `name` and numbered `serial`.
fn named(mut head: Head, name: &str, serial: u64) -> Head {
    name.clone_into(&mut head.name);
    head.serial = serial;
    head
}

impl Screen for Pair {
    fn heads(&self) -> Vec<Head> {
        let seen = self.seen;
        let mut left = named(self.inner.heads().remove(0), "LEFT-1", seen.serials[0]);
        left.size.width = seen.left_width;
        let mut heads = vec![left];
        if seen.plugged {
            let mut right = named(self.inner.heads().remove(0), "RIGHT-1", seen.serials[1]);
            right.refresh_millihertz = 75_000;
            heads.push(right);
        }
        heads
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        area: Rectangle<Logical>,
        interval_us: i64,
    ) -> Result<Rendered, Error> {
        if self.crowded == Crowded::AtNextFrame && self.seen.plugged {
            self.seen.plugged = false;
            self.wiring.plugged = false;
            self.crowded = Crowded::GaveUp;
            if head == 1 {
                return Ok(Rendered::Shown(now_us()?));
            }
        }
        self.drawn[head] += 1;
        self.areas.push(area);
        Ok(match self.inner.render(0, desktop, area, interval_us)? {
            Rendered::Shown(_) if self.held => Rendered::Flipping,
            rendered => rendered,
        })
    }

    fn flips(&mut self) -> Result<Vec<(usize, i64)>, Error> {
        Ok(vec![(7, now_us()?)])
    }

    fn rescan(&mut self) -> Result<bool, Error> {
        if self.unreadable {
            return Err(Error::Io(std::io::Error::other("the card is gone")));
        }
        if self.wiring.plugged && !self.seen.plugged {
            // Plugged in again: set anew, under a number of its own.
            self.wiring.serials[1] += 10;
        }
        let changed = self.wiring != self.seen;
        self.seen = self.wiring;
        Ok(changed)
    }

    fn take_heads_changed(&mut self) -> bool {
        let gave_up = self.crowded == Crowded::GaveUp;
        if gave_up {
            self.crowded = Crowded::No;
        }
        gave_up
    }
}

/// A world on two monitors, the client bound to every global.
fn pair() -> World<Pair> {
    let session = Session::new(Pair::new(), us(), None).expect("a session");
    World::serving(session)
}

/// How many `wl_output` globals the client was told of and not told are
/// gone.
fn outputs(told: &Told) -> usize {
    told.globals
        .iter()
        .filter(|(_, interface, _)| interface == "wl_output")
        .count()
}

/// The names and versions of the `wl_output` globals the client was told
/// of and not told are gone, in the order told.
fn output_globals(told: &Told) -> Vec<(u32, u32)> {
    told.globals
        .iter()
        .filter(|(_, interface, _)| interface == "wl_output")
        .map(|&(name, _, version)| (name, version))
        .collect()
}

/// `window` given a new buffer and a frame callback, drawn on a screen
/// whose flips never come: the callback waits. Returns how many callbacks
/// were answered before.
fn hold_a_frame(world: &mut World<Pair>, window: &Window) -> usize {
    world.session.screen().held = true;
    let drawn = world.session.screen().drawn[0];
    let frames = world.told.done.len();
    let buffer = world.buffer(40, 30, 0xffff_0000);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 40, 30);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    for _ in 0..200 {
        world.pump();
        if world.session.screen().drawn[0] > drawn {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(world.session.screen().drawn[0] > drawn, "the frame drawn");
    world.pump();
    assert_eq!(world.told.done.len(), frames, "no flip, no answer");
    frames
}

/// Each monitor's frame clock's state.
fn clock_states(world: &World<Pair>) -> Vec<atomos_compositor::frame_clock::State> {
    ["LEFT-1", "RIGHT-1"]
        .iter()
        .map(|name| {
            world
                .session
                .clock_of(name)
                .expect("a clock of its own")
                .state()
        })
        .collect()
}

/// The area of the window `world`'s desktop shows first.
fn first_window(world: &World<Pair>) -> Rectangle<Logical> {
    let desktop = world.session.desktop();
    let window = &desktop.windows()[0];
    let at = window.location.expect("a placed window");
    Rectangle::new(at, Size::new(40, 30))
}

#[test]
fn two_monitors_are_laid_side_by_side_each_an_output_with_its_own_clock() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    let desktop = world.session.desktop();
    assert_eq!(
        desktop.areas(),
        [
            Rectangle::new(Point::new(0, 0), Size::new(320, 240)),
            Rectangle::new(Point::new(320, 0), Size::new(320, 240)),
        ]
    );
    assert_eq!(desktop.output_names(), ["LEFT-1", "RIGHT-1"]);
    let right = world
        .session
        .clock_of("RIGHT-1")
        .expect("a clock of its own");
    assert_eq!(right.refresh_interval_us(), 13_333);
    assert_eq!(world.session.clock().refresh_interval_us(), 16_667);
    assert!(world.session.clock_of("NONE-1").is_none());
    // The pointer starts in the middle of the primary monitor.
    assert_eq!(desktop.pointer_position(), (160.0, 120.0));
}

#[test]
fn a_change_is_drawn_on_every_monitor_each_from_its_own_corner() {
    let mut world = pair();
    let window = world.shown(40, 30, 0xff00_ff00);
    let screen = world.session.screen();
    assert!(
        screen.drawn[0] >= 1 && screen.drawn[1] >= 1,
        "{:?}",
        screen.drawn
    );
    assert!(
        screen
            .areas
            .contains(&Rectangle::new(Point::new(320, 0), Size::new(320, 240)))
    );
    // A flip of a head the session does not have is no frame's: the frame
    // waiting for its own flip goes on waiting, its callback unanswered.
    let frames = hold_a_frame(&mut world, &window);
    let waiting = clock_states(&world);
    let now = now_us().expect("the clock");
    world.session.flipped(now).expect("a stray flip read");
    world.pump();
    assert_eq!(world.told.done.len(), frames, "no answer for a stray flip");
    assert_eq!(clock_states(&world), waiting);
}

#[test]
fn a_window_opens_on_the_monitor_the_pointer_is_on() {
    let mut world = pair();
    world.point(480.0, 100.0);
    let _window = world.shown(40, 30, 0xff00_00ff);
    // Centred on the right monitor: 320 + (320 - 40) / 2, (240 - 30) / 2.
    assert_eq!(first_window(&world).location, Point::new(460, 105));
    assert_eq!(world.told.bounds, Some((320, 240)));
}

#[test]
fn the_pointer_is_held_to_the_monitors() {
    let mut world = pair();
    world.point(1000.0, -50.0);
    assert_eq!(world.session.desktop().pointer_position(), (639.0, 0.0));
    world.point(330.5, 100.0);
    assert_eq!(world.session.desktop().pointer_position(), (330.5, 100.0));
}

#[test]
fn a_monitor_unplugged_takes_its_output_and_brings_its_windows_onto_the_primary() {
    let mut world = pair();
    world.point(480.0, 100.0);
    let _right = world.shown(40, 30, 0xff00_00ff);
    world.point(100.0, 100.0);
    world.session.screen().wiring.plugged = false;
    let now = now_us().expect("the clock");
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the output's global gone");
    let desktop = world.session.desktop();
    assert_eq!(desktop.output_names(), ["LEFT-1"]);
    // The window, on no monitor now, is centred on the primary.
    assert_eq!(first_window(&world).location, Point::new(140, 105));
    assert!(world.session.clock_of("RIGHT-1").is_none());
    let said = world.session.take_said();
    assert!(
        said.contains(&(Priority::Notice, String::from("the monitors are LEFT-1"))),
        "{said:?}"
    );
    // Plugged in again: an output of its own once more, the global of the
    // one gone removed.
    world.session.screen().wiring.plugged = true;
    let now = now_us().expect("the clock");
    world
        .session
        .hotplugged(now)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 2, "the output back");
    // A rescan that finds nothing changed changes nothing.
    let before = world.session.desktop().areas();
    world
        .session
        .hotplugged(now_us().expect("the clock"))
        .expect("nothing to read again");
    assert_eq!(world.session.desktop().areas(), before);
}

#[test]
fn a_window_on_the_primary_stays_where_it_is_when_another_monitor_goes() {
    let mut world = pair();
    let _left = world.shown(40, 30, 0xff00_ff00);
    let placed = first_window(&world).location;
    world.session.screen().wiring.plugged = false;
    world
        .session
        .hotplugged(now_us().expect("the clock"))
        .expect("the monitors read again");
    assert_eq!(first_window(&world).location, placed);
}

#[test]
fn a_screen_without_hot_plug_says_none_and_a_failure_is_said_whole() {
    let mut world = pair();
    assert!(!world.session.read_hot_plugs());
    let failure = Error::Io(std::io::Error::other("the card is gone"));
    world
        .session
        .say_failure("the monitors could not be read", &failure);
    let said = world.session.take_said();
    assert_eq!(
        said.last(),
        Some(&(
            Priority::Warning,
            String::from(
                "the monitors could not be read: the display's file descriptor failed: the card is gone"
            )
        ))
    );
}

#[test]
fn a_monitor_set_anew_on_the_primary_s_connector_answers_the_frames_on_their_way() {
    let mut world = pair();
    let window = world.shown(40, 30, 0xff00_ff00);
    // A frame drawn whose flip never comes: its callback waits.
    let frames = hold_a_frame(&mut world, &window);
    // The primary's connector set anew: its frames are answered now, and
    // it starts on a clock of its own.
    let screen = world.session.screen();
    screen.wiring.serials[0] = 5;
    screen.held = false;
    world
        .session
        .hotplugged(now_us().expect("the clock"))
        .expect("the monitors read again");
    world.until(|told| told.done.len() > frames, "the frame answered");
}

#[test]
fn a_configuration_the_screen_cannot_show_whole_gives_up_a_monitor() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    world.session.screen().crowded = Crowded::AtNextFrame;
    let _window = world.shown(40, 30, 0xff00_ff00);
    world.until(|told| outputs(told) == 1, "the output's global gone");
    assert_eq!(world.session.desktop().output_names(), ["LEFT-1"]);
    assert!(world.session.clock_of("RIGHT-1").is_none());
}

#[test]
fn a_monitor_that_grows_moves_the_one_beside_it_and_an_unplaced_window_waits() {
    let mut world = pair();
    // A window not yet drawn has no place to be brought to.
    let window = world.window();
    world.session.screen().wiring.left_width = 400;
    world
        .session
        .hotplugged(now_us().expect("the clock"))
        .expect("the monitors read again");
    world.pump();
    assert_eq!(
        world.session.desktop().areas(),
        [
            Rectangle::new(Point::new(0, 0), Size::new(400, 240)),
            Rectangle::new(Point::new(400, 0), Size::new(320, 240)),
        ]
    );
    assert_eq!(world.session.desktop().windows()[0].location, None);
    world.show(&window.surface, 40, 30, 0xff00_ff00);
    // A point between the monitors and below them is the nearest's.
    world.point(1000.0, 500.0);
    assert_eq!(world.session.desktop().pointer_position(), (719.0, 239.0));
}

#[test]
fn a_screen_of_one_head_that_cannot_be_plugged_reads_nothing_anew() {
    let headless = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        60_000,
        now_us().expect("the clock"),
    )
    .expect("a headless screen");
    let mut session = Session::new(headless, us(), None).expect("a session");
    let before = session.desktop().areas();
    session
        .hotplugged(now_us().expect("the clock"))
        .expect("nothing to read again");
    assert_eq!(session.desktop().areas(), before);
    assert!(
        !session
            .take_said()
            .iter()
            .any(|(_, line)| line.starts_with("the monitors are")),
    );
}

#[test]
fn the_global_of_a_monitor_gone_may_be_bound_until_its_time_is_up() {
    let mut world = pair();
    world.until(|told| outputs(told) == 2, "both outputs");
    let (right, version) = output_globals(&world.told)[1];
    world.session.screen().wiring.plugged = false;
    let unplugged = now_us().expect("the clock");
    world
        .session
        .hotplugged(unplugged)
        .expect("the monitors read again");
    world.until(|told| outputs(told) == 1, "the output's global gone");
    // Another change before the client read that one: the global stays.
    world.session.screen().wiring.left_width = 400;
    world
        .session
        .hotplugged(now_us().expect("the clock"))
        .expect("the monitors read again");
    world.pump();
    // A client that had not read of it binds it late, and lives: the
    // output, gone, is still told of.
    world.told.mode = None;
    let _late: wl_output::WlOutput = world.bind_name(right, version);
    world.until(
        |told| told.mode.is_some() || told.ended,
        "the late output told",
    );
    assert!(!world.told.ended, "a late bind ended the client");
    // Removed in its time, which the session wakes up for.
    let due = world
        .session
        .desktop()
        .retired_deadline()
        .expect("a global waiting to be removed");
    assert!(
        (unplugged + RETIRED_FOR..=now_us().expect("the clock") + RETIRED_FOR).contains(&due),
        "{due}"
    );
    assert!(world.session.deadline().is_some_and(|at| at <= due));
    world.session.advance(due - 1).expect("the session's frame");
    assert_eq!(world.session.desktop().retired_deadline(), Some(due));
    world.session.advance(due).expect("the session's frame");
    assert_eq!(world.session.desktop().retired_deadline(), None);
    // A bind of it now is the protocol error it was spared.
    let _gone: wl_output::WlOutput = world.bind_name(right, version);
    world.until(|told| told.ended, "the client ended");
}

/// The session sent away from the front by `fake` and back to it; what
/// it said meanwhile.
fn away_and_back(world: &mut World<Pair>, fake: &FakeLogind) -> Vec<(Priority, String)> {
    let mut heard = Vec::new();
    for (active, said) in [
        (false, "the session left the front"),
        (true, "the session is in front again"),
    ] {
        fake.say(Say::Active(active, !active));
        let started = std::time::Instant::now();
        loop {
            world
                .session
                .read_logind(now_us().expect("the clock"))
                .expect("logind read");
            let lines = world.session.take_said();
            let done = lines.iter().any(|(_, line)| line == said);
            heard.extend(lines);
            if done {
                break;
            }
            assert!(started.elapsed() < Timeout::Answer.duration(), "{said}");
        }
    }
    heard
}

#[test]
fn a_monitor_plugged_while_the_session_was_away_is_shown_when_it_comes_back() {
    let bus = Bus::start();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let mut pair = Pair::new();
    pair.wiring.plugged = false;
    pair.seen.plugged = false;
    let session = Session::new(pair, us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving(session);
    assert_eq!(world.session.desktop().output_names(), ["LEFT-1"]);
    // Plugged in while away, when the session could not probe the card,
    // and the card not to be read on coming back: said, and nothing more.
    let screen = world.session.screen();
    screen.wiring.plugged = true;
    screen.unreadable = true;
    let said = away_and_back(&mut world, &fake);
    assert!(
        said.contains(&(
            Priority::Warning,
            String::from(
                "the monitors could not be read again: the display's file descriptor failed: the card is gone"
            )
        )),
        "{said:?}"
    );
    assert_eq!(world.session.desktop().output_names(), ["LEFT-1"]);
    // Read on coming back: shown.
    world.session.screen().unreadable = false;
    away_and_back(&mut world, &fake);
    assert_eq!(
        world.session.desktop().output_names(),
        ["LEFT-1", "RIGHT-1"]
    );
    world.until(|told| outputs(told) == 2, "the output plugged away");
}
