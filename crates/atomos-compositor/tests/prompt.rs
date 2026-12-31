// SPDX-License-Identifier: GPL-3.0-or-later

//! The protected dialog's role in the compositor (roadmap M22.227,
//! the rulebook's R18.6), held against the compositor's
//! own interface, as the login daemon will drive it: a connection served in
//! the Prompt role only with a live question's cookie of this session;
//! its question above every client, the lock screen included, every output
//! dimmed and the badge in the top bar's region; the keyboard its alone
//! from its first frame, the input method and a virtual keyboard never;
//! the pointer the compositor's own; every question ended at a lock and a
//! switch; and the session's presence told.
//!
//! The tests play the login daemon on a socket pair they make, as
//! `crates/atomos-compositor/src/questions.rs` defines the exchange. What
//! was typed for the overview's component never reaches a question
//! (`held`).

mod common;
#[path = "prompt/held.rs"]
mod held;

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use atomos_compositor::capture::{self, Asked, Shown};
use atomos_compositor::desktop::cast::Cast;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::questions::{INTERFACE, LIMIT};
use atomos_compositor::session::{Session, watch_questions};
use atomos_compositor::time::now_us;
use atomos_display_scale::Scale;
use atomos_event_loop::EventLoop;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_NOT_SERVED, COMPOSITOR_QUESTION_REFUSED, COMPOSITOR_QUESTIONS_GIVEN_UP,
    COMPOSITOR_SESSION_AWAY, COMPOSITOR_SESSION_IN_FRONT, COMPOSITOR_SWITCH_NOT_MADE,
};
use atomos_json::{Value, json};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    ContentHint, ContentPurpose,
};
use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1::XdgActivationV1;
use atomos_wayland_protocols::xdg_shell::client::xdg_positioner;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase;
use proptest::prelude::*;
use wayland_client::protocol::wl_keyboard::{KeyState, KeymapFormat};
use wayland_client::protocol::wl_seat;

use common::captures::{
    SCREEN, capture_refused, cast_started, drawn_by, next_picture, none_near, pictures_until,
    pixel_of, taken_picture,
};
use common::desktop::{active, other_window, repainted, server_id};
use common::logind::{Keeping, LogindStandIn, Say, said_by_logind_until, seat, system_bus};
use common::world::{Guest, Window, World, drawn, heard_by, id, near, surface_location};

/// The session's name, as logind would name it.
const SESSION: &str = "s7";

const KEY_A: u32 = 30;
const KEY_S: u32 = 31;
const KEY_D: u32 = 32;
const KEY_F2: u32 = 60;
const KEY_F3: u32 = 61;
const KEY_LEFTCTRL: u32 = 29;
const KEY_LEFTALT: u32 = 56;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// The colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const WHITE: u32 = 0xffff_ffff;
const MAGENTA: u32 = 0xffff_00ff;
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
/// Green as read back under the dimming every output shows while a
/// question does.
const DIMMED_GREEN_READ: [u8; 4] = [0, 0x99, 0, 0xff];
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const MAGENTA_READ: [u8; 4] = [0xff, 0, 0xff, 0xff];
const WHITE_READ: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

/// The question's size: on the tests' 320x240 output it is centred below
/// the top bar's region, 32 high, at 110, 106.
const QUESTION: (i32, i32) = (100, 60);

/// The login daemon, as the tests play it: its end of the compositor's
/// connection.
struct Daemon {
    connection: Connection,
}

impl Daemon {
    /// The session of `world` attending to its questions on a connection
    /// whose other end this is; its `Attend` read.
    fn attended(world: &mut World) -> Self {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        world.session.attend_questions(theirs, SESSION);
        let mut daemon = Self {
            connection: Connection::new(ours, LIMIT, Descriptors::Taken),
        };
        let (attend, descriptors) = daemon.next_call(world);
        assert_eq!(attend.method, format!("{INTERFACE}.Attend"));
        assert!(attend.more && !attend.oneway);
        assert!(descriptors.is_empty());
        daemon
    }

    /// The next call the compositor sent, with its descriptors, the world
    /// pumped while none is there yet.
    fn next_call(&mut self, world: &mut World) -> (Call, Vec<OwnedFd>) {
        let start = Instant::now();
        loop {
            if let Some(received) = self.connection.received().expect("a message") {
                let Message::Call(call) = received.message else {
                    panic!("the compositor sent a reply");
                };
                return (call, received.descriptors);
            }
            match self.connection.fill().expect("the connection read") {
                Filled::Read => continue,
                Filled::Waiting => world.pump(),
                Filled::Ended => panic!("the compositor ended the connection"),
            }
            assert!(start.elapsed() < Timeout::Answer.duration(), "no call came");
        }
    }

    /// Every call the compositor sent so far, the world pumped once.
    fn calls(&mut self, world: &mut World) -> Vec<Call> {
        world.pump();
        let mut calls = Vec::new();
        while self.connection.fill().expect("the connection read") == Filled::Read {}
        while let Some(received) = self.connection.received().expect("a message") {
            if let Message::Call(call) = received.message {
                calls.push(call);
            }
        }
        calls
    }

    /// The next call of `method`, those of other methods passed over.
    fn next_of(&mut self, world: &mut World, method: &str) -> (Call, Vec<OwnedFd>) {
        loop {
            let (call, descriptors) = self.next_call(world);
            if call.method == format!("{INTERFACE}.{method}") {
                return (call, descriptors);
            }
        }
    }

    /// `parameters` said as an event, with `descriptors`, and not yet read.
    fn send(&mut self, parameters: Value, descriptors: Vec<OwnedFd>) {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        let reply = Reply {
            parameters,
            continues: true,
            error: None,
        };
        self.connection.send(&reply.json(), descriptors);
        assert!(self.connection.flush().expect("sent"));
    }

    /// `parameters` said as an event, with `descriptors`, and read.
    fn say(&mut self, world: &mut World, parameters: Value, descriptors: Vec<OwnedFd>) {
        self.send(parameters, descriptors);
        world.session.read_questions();
    }

    /// A question of `session` opened as `cookie`: its connection's other
    /// end, the dialog's.
    fn open_for(&mut self, world: &mut World, cookie: &str, session: &str) -> UnixStream {
        let (dialog, compositor) = UnixStream::pair().expect("a socket pair");
        self.say(
            world,
            json!({"opened": {"cookie": cookie, "session": session, "kind": "prompt"}}),
            vec![OwnedFd::from(compositor)],
        );
        dialog
    }

    /// A question of this session opened as `cookie`.
    fn open(&mut self, world: &mut World, cookie: &str) -> UnixStream {
        self.open_for(world, cookie, SESSION)
    }

    /// The question of `cookie` ended.
    fn end(&mut self, world: &mut World, cookie: &str) {
        self.say(world, json!({"ended": {"cookie": cookie}}), Vec::new());
    }
}

/// A string parameter of `call`.
fn text<'a>(call: &'a Call, name: &str) -> &'a str {
    call.parameters
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no {name} in {call:?}"))
}

/// The dialog's client on `stream`, its seat bound, with its question
/// shown in blue.
fn question(world: &mut World, stream: UnixStream) -> (Guest, Window) {
    let mut dialog = world.guest_on(stream);
    let window = world.as_guest(&mut dialog, |world| {
        let _seat = world.seat();
        world.shown(QUESTION.0, QUESTION.1, BLUE)
    });
    (dialog, window)
}

/// The dialog's badge, a window under `parent`, shown in `pixel` at the
/// size it was configured with.
fn badge(world: &mut World, parent: &Window, pixel: u32) -> (i32, i32) {
    let compositor: wayland_client::protocol::wl_compositor::WlCompositor =
        world.bind("wl_compositor", 6);
    let wm_base: atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase =
        world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_parent(Some(&parent.toplevel));
    surface.commit();
    world.until(|told| told.configure.is_some(), "the badge's configure");
    let serial = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(serial);
    let (width, height, _) = world.told.toplevel.last().cloned().expect("a size");
    world.show(&surface, width, height, pixel);
    std::mem::forget((xdg_surface, toplevel));
    (width, height)
}

/// Verifies: R18.6. Technique: combinatorial. Oracle: specification.
///
/// Roadmap M22.227. Combinatorial over what may lie beneath: another
/// client's window, a full-screen window above it, and a notification's
/// banner above both, each pair asked under a question; oracle: inside
/// the question and the badge's region no other client's pixel, elsewhere
/// the picture beneath dimmed, and the picture as it was once the question
/// goes.
#[test]
fn a_question_is_above_every_client_every_output_dimmed_and_its_badge_in_the_top_bar() {
    let mut world = World::new(60_000);
    let mut other = world.guest();
    world.as_guest(&mut other, |world| {
        let _beneath = world.shown(320, 240, GREEN);
    });
    let app = world.shown(100, 80, RED);
    app.toplevel.set_fullscreen(None);
    world.until(
        |told| told.toplevel.last().is_some_and(|(w, _, _)| *w == 320),
        "the full-screen configure",
    );
    let serial = world.told.configure.take().expect("a serial");
    app.xdg_surface.ack_configure(serial);
    world.show(&app.surface, 320, 240, RED);
    assert_eq!(
        world.pixel(160, 120),
        RED_READ,
        "the full-screen window on top"
    );
    let mut daemon = Daemon::attended(&mut world);
    let mut banners = Vec::new();
    // Each question over what lies beneath it then: the full-screen window
    // above the other client's, and then a banner above both.
    for (cookie, beneath, dimmed) in [
        ("q1", RED_READ, [0x99, 0, 0, 0xff]),
        ("q2", WHITE_READ, [0x99, 0x99, 0x99, 0xff]),
    ] {
        if cookie == "q2" {
            let mut banner = world.shell(ShellRole::Notifications);
            world.as_guest(&mut banner, |world| {
                let _banner = world.shown(320, 240, WHITE);
            });
            banners.push(banner);
            drawn(&mut world, &app.surface);
            assert_eq!(world.pixel(160, 120), WHITE_READ, "the banner on top");
        }
        let stream = daemon.open(&mut world, cookie);
        let (mut dialog, window) = question(&mut world, stream);
        assert_eq!(surface_location(&world, &window.surface), Some((110, 106)));
        let badge_size = world.as_guest(&mut dialog, |world| badge(world, &window, MAGENTA));
        assert_eq!(
            badge_size,
            (320, 32),
            "the badge fills the top bar's region"
        );
        drawn(&mut world, &app.surface);
        assert!(world.session.desktop().is_prompting());
        for (x, y) in [(110, 106), (160, 136), (209, 165)] {
            assert_eq!(world.pixel(x, y), BLUE_READ, "the question at {x}, {y}");
        }
        for (x, y) in [(0, 0), (160, 16), (319, 31)] {
            assert_eq!(world.pixel(x, y), MAGENTA_READ, "the badge at {x}, {y}");
        }
        // Beneath, the picture is dimmed to 0.6 of itself.
        let seen = world.pixel(20, 200);
        assert!(near(seen, dimmed), "{cookie}: {seen:?}");
        // The question gone, the screen is as it was.
        world.as_guest(&mut dialog, |world| {
            window.surface.attach(None, 0, 0);
            window.surface.commit();
            world.pump();
        });
        drawn(&mut world, &app.surface);
        assert!(!world.session.desktop().is_prompting());
        assert_eq!(world.pixel(160, 120), beneath);
        assert_eq!(
            world.pixel(160, 16),
            beneath,
            "no badge without its question"
        );
    }
}

/// Verifies: R18.6. Technique: boundary. Oracle: specification.
///
/// Roadmap M22.227 (the badge's region the compositor's alone).
/// Boundary at the region's lower edge: a popup of the question placed
/// across it shows below the edge only, the badge whole above it; a popup
/// wholly inside the region shows nowhere.
#[test]
fn a_popup_of_the_question_is_held_below_the_top_bar_s_region() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, window) = question(&mut world, stream);
    world.as_guest(&mut dialog, |world| {
        let _badge = badge(world, &window, MAGENTA);
        let wm_base: XdgWmBase = world.bind("xdg_wm_base", 6);
        let handle = world.handle();
        let mut popups = Vec::new();
        // Above the question's corner: from 16 to 56, across the edge at
        // 32; and from 0 to 20, inside the region.
        for (above, height, pixel) in [(90, 40, WHITE), (106, 20, GREEN)] {
            let positioner = wm_base.create_positioner(&handle, ());
            positioner.set_size(40, height);
            positioner.set_anchor_rect(0, -above, 1, 1);
            positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
            positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
            let surface = world.bare();
            let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
            let popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
            world.told.configure = None;
            surface.commit();
            world.until(|told| told.configure.is_some(), "the popup's configure");
            assert_eq!(world.told.placed, Some((0, -above, 40, height)));
            xdg_surface.ack_configure(world.told.configure.take().expect("a serial"));
            // The one inside the region lies wholly under the badge, and
            // a hidden surface's callback waits (rules R22.29).
            world.committed(&surface, 40, height, pixel);
            popups.push((surface, xdg_surface, popup));
        }
        drawn(world, &window.surface);
        std::mem::forget(popups);
    });
    for (x, y) in [(115, 0), (115, 19), (115, 31)] {
        assert_eq!(world.pixel(x, y), MAGENTA_READ, "the badge at {x}, {y}");
    }
    for (x, y) in [(115, 32), (149, 55)] {
        assert_eq!(world.pixel(x, y), WHITE_READ, "the popup at {x}, {y}");
    }
}

/// Verifies: R22.34. Technique: partition. Oracle: specification.
///
/// Roadmap M22.227. The role holds no privileged global; the daemon's
/// connection is served as the role.
#[test]
fn a_question_s_connection_sees_the_public_globals_alone_and_plays_no_part_until_it_shows() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let dialog = world.guest_on(stream);
    let mut names: Vec<&str> = dialog
        .told
        .globals
        .iter()
        .map(|(_, interface, _)| interface.as_str())
        .collect();
    let mut public: Vec<&str> = world
        .told
        .globals
        .iter()
        .map(|(_, interface, _)| interface.as_str())
        .collect();
    names.sort_unstable();
    public.sort_unstable();
    assert_eq!(names, public);
    assert!(!world.session.desktop().is_prompting());
}

/// Verifies: R22.34. Technique: partition. Oracle: specification.
///
/// Roadmap M22.227 (the attacker review's F4). Partition of origins,
/// each a breaker: a cookie of another session, a kind not served, a
/// second end for one cookie, an ended cookie -- each refused and its end
/// closed, never served. The role asked without a cookie cannot be
/// written: a program the compositor starts is served only in a role it
/// hands (`HandedRole`, its own unit test).
#[test]
fn a_connection_without_a_live_question_of_this_session_is_refused() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    let refused_with = |daemon: &mut Daemon, world: &mut World, cookie: &str| {
        let (call, _) = daemon.next_of(world, "Refused");
        assert_eq!(text(&call, "cookie"), cookie);
        assert!(call.oneway);
    };
    let other = daemon.open_for(&mut world, "q0", "s8");
    refused_with(&mut daemon, &mut world, "q0");
    assert_closed(&other);
    let (dialog, compositor) = UnixStream::pair().expect("a socket pair");
    daemon.say(
        &mut world,
        json!({"opened": {"cookie": "g", "session": SESSION, "kind": "grant"}}),
        vec![OwnedFd::from(compositor)],
    );
    refused_with(&mut daemon, &mut world, "g");
    assert_closed(&dialog);
    let first = daemon.open(&mut world, "q1");
    let second = daemon.open(&mut world, "q1");
    refused_with(&mut daemon, &mut world, "q1");
    assert_closed(&second);
    // The first stays served.
    let (_dialog, _window) = question(&mut world, first);
    assert!(world.session.desktop().is_prompting());
    daemon.end(&mut world, "q1");
    let late = daemon.open(&mut world, "q1");
    refused_with(&mut daemon, &mut world, "q1");
    assert_closed(&late);
    let said: Vec<String> = world
        .session
        .take_said()
        .into_iter()
        .filter(|(priority, message, _)| {
            *priority == Priority::Warning && message.name == COMPOSITOR_QUESTION_REFUSED.name
        })
        .map(|(_, _, line)| line)
        .collect();
    for reason in [
        "refused a connection of the question q0: it is for another session",
        "refused a connection of the question g: its kind is not one the compositor serves",
        "refused a connection of the question q1: its cookie has a connection already",
        "refused a connection of the question q1: its cookie has ended",
    ] {
        assert!(said.iter().any(|line| line == reason), "{reason}: {said:?}");
    }
}

/// That the compositor closed its end of `stream` already: a refusal closes
/// it as the daemon's word is read, so a read that does not wait finds its
/// end at once, where an end still held would find nothing to read yet.
fn assert_closed(stream: &UnixStream) {
    use std::io::Read as _;
    stream.set_nonblocking(true).expect("not blocking");
    let mut byte = [0_u8; 1];
    assert_eq!(
        (&*stream)
            .read(&mut byte)
            .expect("the end read, not awaited"),
        0
    );
}

/// Verifies: R22.34. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227 ("served only while that cookie is live"). State
/// transitions: live, ended by the daemon; live, the daemon's connection
/// gone.
#[test]
fn an_ended_question_and_a_daemon_gone_end_its_connection_and_its_windows() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    // The end of a question never opened here ends nothing.
    daemon.end(&mut world, "q0");
    assert_eq!(world.session.take_said(), []);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    daemon.end(&mut world, "q1");
    assert!(!world.session.desktop().is_prompting(), "withdrawn at once");
    world.as_guest(&mut dialog, |world| {
        world.until(|told| told.ended, "the dialog's connection ended");
    });
    let stream = daemon.open(&mut world, "q2");
    let (mut dialog, _window) = question(&mut world, stream);
    drop(daemon);
    world.session.read_questions();
    assert!(!world.session.desktop().is_prompting());
    world.as_guest(&mut dialog, |world| {
        world.until(|told| told.ended, "the dialog's connection ended");
    });
    assert!(
        world
            .session
            .take_said()
            .iter()
            .any(
                |(_, message, line)| message.name == COMPOSITOR_QUESTIONS_GIVEN_UP.name
                    && line.starts_with("the protected dialog's questions are given up: ")
            ),
    );
}

/// Verifies: R22.34. Technique: state-transition, fault-injection. Oracle: specification.
///
/// Roadmap M22.227. State transitions of the connection to the daemon
/// through the loop's own source: none to watch, an event read when it
/// came, the daemon gone and its source removed; and a question's end the
/// display cannot serve -- a regular file, which epoll refuses -- refused
/// and told, as any refusal.
#[test]
fn the_loop_reads_the_daemon_until_it_is_gone_and_a_connection_not_served_is_refused() {
    let mut world = World::new(60_000);
    let unwatched = EventLoop::<Session<Headless>>::new().expect("a loop");
    watch_questions(&unwatched.handle(), &world.session).expect("nothing to watch");
    assert!(world.session.questions_descriptor().is_none());
    let mut daemon = Daemon::attended(&mut world);
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    watch_questions(&event_loop.handle(), &world.session).expect("the daemon watched");
    let file = OwnedFd::from(std::fs::File::open("/proc/self/stat").expect("a file"));
    daemon.send(
        json!({"opened": {"cookie": "q1", "session": SESSION, "kind": "prompt"}}),
        vec![file],
    );
    let started = Instant::now();
    let said = loop {
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
            .expect("a turn");
        let said = world.session.take_said();
        if !said.is_empty() {
            break said;
        }
        assert!(started.elapsed() < Timeout::Answer.duration(), "never read");
    };
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        said[0].1.name, COMPOSITOR_CLIENT_NOT_SERVED.name,
        "{said:?}"
    );
    assert!(
        said[0].2.starts_with("a client could not be served: "),
        "{said:?}"
    );
    let (refused, _) = daemon.next_of(&mut world, "Refused");
    assert_eq!(text(&refused, "cookie"), "q1");
    assert!(refused.oneway);
    // The daemon gone, its source is read once more and removed.
    drop(daemon);
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
        .expect("a turn");
    assert!(world.session.questions_descriptor().is_none());
    let said = world.session.take_said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        said[0].1.name, COMPOSITOR_QUESTIONS_GIVEN_UP.name,
        "{said:?}"
    );
    assert!(
        said[0]
            .2
            .starts_with("the protected dialog's questions are given up: "),
        "{said:?}"
    );
    event_loop
        .dispatch(Some(std::time::Duration::ZERO), &mut world.session)
        .expect("a turn with nothing to read");
}

/// Verifies: R22.34. Technique: fault-injection. Oracle: specification.
///
/// Roadmap M22.227 (no question is live without the daemon). Error
/// guessing: the daemon's end shut for reading, so that the compositor's
/// first word, its Attend, cannot be sent.
#[test]
fn a_daemon_that_reads_nothing_more_is_given_up_at_the_first_word() {
    let mut world = World::new(60_000);
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    ours.shutdown(std::net::Shutdown::Read)
        .expect("shut for reading");
    world.session.attend_questions(theirs, SESSION);
    assert!(world.session.questions_descriptor().is_none());
    let said = world.session.take_said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert_eq!(
        said[0].1.name, COMPOSITOR_QUESTIONS_GIVEN_UP.name,
        "{said:?}"
    );
    assert!(
        said[0]
            .2
            .starts_with("the protected dialog's questions are given up: "),
        "{said:?}"
    );
    // Nothing more is read of it.
    world.session.read_questions();
    assert_eq!(world.session.take_said(), []);
}

/// Verifies: R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227 (input to it alone). State transitions over the
/// focus: an app's window mapping, an app's window clicked, an activation
/// token granted before the question handed back, the switcher's keys and
/// Super, while a question is shown.
#[test]
fn keys_reach_the_question_alone_whatever_takes_the_focus_meanwhile() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let app = world.shown(60, 40, RED);
    // A token the app is granted for its own press, while it has the focus.
    world.tap(KEY_A);
    let pressed = world.told.pressed.expect("the key told");
    let activation: XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    let asked = activation.get_activation_token(&world.handle(), ());
    asked.set_serial(pressed, &seat);
    asked.set_surface(&app.surface);
    asked.commit();
    world.until(|heard| !heard.tokens.is_empty(), "the token");
    let token = world.told.tokens[0].clone();
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, window) = question(&mut world, stream);
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard leave {}", id(&app.surface))),
        "{heard:?}"
    );
    let entered = heard_by(&mut world, &mut dialog);
    assert!(
        entered.contains(&format!("keyboard enter {} []", id(&window.surface))),
        "{entered:?}"
    );
    // A new window of the app's maps: it is not given the keyboard; nor is
    // the app's first, activated by its token.
    let second = world.shown(30, 30, GREEN);
    activation.activate(common::wire(&token), &app.surface);
    world.pump();
    world.point(5.0, 5.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTALT, true);
    world.tap(15);
    world.key(KEY_LEFTALT, false);
    world.tap(KEY_LEFTMETA);
    world.tap(KEY_A);
    let heard = world.told.take_heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("keyboard enter")
            || line.starts_with("key ")
            || line.starts_with("button ")),
        "the app heard {heard:?}"
    );
    let _ = second;
    assert!(!world.session.desktop().is_overview_shown());
    let heard = heard_by(&mut world, &mut dialog);
    for key in [56, 15, KEY_LEFTMETA, KEY_A] {
        assert!(
            heard.contains(&format!("key {key} pressed")),
            "{key}: {heard:?}"
        );
    }
}

/// Verifies: R18.6. Technique: boundary. Oracle: specification.
///
/// Roadmap M22.227 (input from before the first frame thrown away;
/// the study's lab, row 13). Boundary at the first frame: a key pressed
/// before the question came, and one pressed once its window mapped but
/// before a frame showing it was presented, are not in its entry and their
/// releases reach nobody; a key pressed after reaches it; Super pressed
/// before and let go after opens no overview.
#[test]
fn a_key_held_before_the_question_shows_never_reaches_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _app = world.shown(60, 40, RED);
    world.key(KEY_A, true);
    world.key(KEY_LEFTMETA, true);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let mut dialog = world.guest_on(stream);
    let window = world.as_guest(&mut dialog, |world| {
        let _seat = world.seat();
        let window = world.window();
        let buffer = world.buffer(QUESTION.0, QUESTION.1, BLUE);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, QUESTION.0, QUESTION.1);
        window.surface.commit();
        world.connection.flush().expect("the commit sent");
        window
    });
    // Mapped, its first frame not yet drawn: a key pressed now is before it.
    let now = now_us().expect("the clock");
    world
        .session
        .dispatch_clients(now)
        .expect("the clients read");
    assert!(world.session.desktop().is_prompting());
    assert!(world.session.desktop().awaits_prompt_frame().is_some());
    world.session.input(
        Event::Key {
            time_us: now,
            code: KEY_D,
            pressed: true,
        },
        now,
    );
    world.until_session(
        |session| session.desktop().awaits_prompt_frame().is_none(),
        "the question's first frame presented",
    );
    for key in [KEY_A, KEY_D, KEY_LEFTMETA] {
        world.key(key, false);
    }
    world.tap(KEY_S);
    let heard = heard_by(&mut world, &mut dialog);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&window.surface))),
        "{heard:?}"
    );
    for key in [KEY_A, KEY_D, KEY_LEFTMETA] {
        assert!(
            !heard
                .iter()
                .any(|line| line.starts_with(&format!("key {key} "))),
            "{key}: {heard:?}"
        );
    }
    assert!(heard.contains(&"key 31 pressed".to_owned()), "{heard:?}");
    assert!(!world.session.desktop().is_overview_shown());
    let heard = world.told.take_heard();
    for key in [KEY_A, KEY_D, KEY_LEFTMETA] {
        assert!(
            !heard.contains(&format!("key {key} released")),
            "the app hears the release of a key whose focus went to the question: {heard:?}"
        );
    }
}

/// Verifies: R22.37, R18.6. Technique: partition. Oracle: specification.
///
/// Roadmap M22.227, decision 0222 extended to the role. Breakers: a
/// normal field of the question's activates no input method, and a key
/// typed by a virtual keyboard never reaches it, nor its release of a key
/// the person holds in the question.
#[test]
fn neither_the_input_method_nor_a_virtual_keyboard_reaches_a_question() {
    let mut world = World::new(60_000);
    let keymap = {
        let _seat = world.seat();
        world.told.keymap.clone().expect("the seat's keymap")
    };
    let mut method = world.shell(ShellRole::InputMethod);
    let keyboard = world.as_guest(&mut method, |world| {
        let seat: wl_seat::WlSeat = world.bind("wl_seat", 1);
        let methods: atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2 =
            world.bind("zwp_input_method_manager_v2", 1);
        let keyboards: ZwpVirtualKeyboardManagerV1 =
            world.bind("zwp_virtual_keyboard_manager_v1", 1);
        let _method = methods.get_input_method(&seat, &world.handle(), ());
        let keyboard = keyboards.create_virtual_keyboard(&seat, &world.handle(), ());
        let mut file = std::fs::File::from(
            atomos_syscall::fs::memfd_create(
                "atomos-keymap-test",
                atomos_syscall::fs::MemfdFlags::empty(),
            )
            .expect("a memfd"),
        );
        std::io::Write::write_all(&mut file, keymap.as_bytes()).expect("the keymap written");
        keyboard.keymap(
            KeymapFormat::XkbV1.into(),
            std::os::fd::AsFd::as_fd(&file),
            u32::try_from(keymap.len()).expect("a size"),
        );
        world.pump();
        keyboard
    });
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    world.as_guest(&mut dialog, |world| {
        let seat: wl_seat::WlSeat = world.bind("wl_seat", 9);
        let manager: ZwpTextInputManagerV3 = world.bind("zwp_text_input_manager_v3", 1);
        let input = manager.get_text_input(&seat, &world.handle(), ());
        world.until(
            |told| {
                told.heard
                    .iter()
                    .any(|line| line.starts_with("text enter "))
            },
            "the text input entered",
        );
        input.enable();
        input.set_content_type(ContentHint::NONE, ContentPurpose::Normal);
        input.commit();
        world.pump();
        world.told.take_heard();
    });
    // The person holds a key in the question; the virtual keyboard types
    // one and lets go of the person's.
    world.key(KEY_S, true);
    world.as_guest(&mut method, |world| {
        keyboard.key(1, KEY_A, KeyState::Pressed.into());
        keyboard.key(2, KEY_A, KeyState::Released.into());
        keyboard.key(3, KEY_S, KeyState::Released.into());
        world.pump();
    });
    world.pump();
    let heard = heard_by(&mut world, &mut dialog);
    assert_eq!(
        heard
            .iter()
            .filter(|line| line.starts_with("key "))
            .collect::<Vec<_>>(),
        ["key 31 pressed"],
        "{heard:?}"
    );
    // The person's own release reaches it.
    world.key(KEY_S, false);
    let heard = heard_by(&mut world, &mut dialog);
    assert!(heard.contains(&"key 31 released".to_owned()), "{heard:?}");
    let told = heard_by(&mut world, &mut method);
    assert!(
        !told.iter().any(|line| line == "method activate"),
        "{told:?}"
    );
}

/// Verifies: R18.6. Technique: partition, boundary. Oracle: specification.
///
/// Roadmap M22.227 (the attacker review's F3). Breaker: a client's
/// cursor of the output's size, made larger still by a viewport, shows no
/// pixel inside the question; and at all times a cursor is drawn at its
/// buffer's size, at most 256 on a side.
#[test]
fn the_pointer_is_the_compositor_s_own_while_a_question_shows_and_a_cursor_is_held_small() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, pointer) = world.seat();
    let app = world.shown(320, 240, GREEN);
    world.point(2.0, 2.0);
    let serial = world.told.entered.expect("the pointer entered");
    let cursor = world.bare();
    let viewporter: WpViewporter = world.bind("wp_viewporter", 1);
    let viewport = viewporter.get_viewport(&cursor, &world.handle(), ());
    viewport.set_destination(320, 240);
    pointer.set_cursor(serial, Some(&cursor), 0, 0);
    world.show(&cursor, 300, 300, RED);
    world.point(3.0, 3.0);
    drawn(&mut world, &app.surface);
    assert_eq!(world.pixel(100, 100), RED_READ, "the cursor is drawn");
    assert_eq!(
        world.pixel(300, 100),
        GREEN_READ,
        "held to 256 a side, its viewport not honoured"
    );
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (_dialog, _window) = question(&mut world, stream);
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("pointer leave {}", id(&app.surface))),
        "{heard:?}"
    );
    world.point(112.0, 92.0);
    drawn(&mut world, &app.surface);
    assert_eq!(
        world.pixel(200, 140),
        BLUE_READ,
        "no client's cursor over the question"
    );
    // A press outside the question reaches no client.
    world.point(10.0, 200.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let heard = world.told.take_heard();
    assert!(
        !heard
            .iter()
            .any(|line| line.starts_with("pointer enter") || line.starts_with("button")),
        "{heard:?}"
    );
}

/// Verifies: M22.373. Technique: state-transition. Oracle: the brief --
/// a lock of the pointer ends at a question, as the keyboard's focus and
/// the pointer are the question's alone (promptlayer's rule).
///
/// A window's lock of the pointer that holds ends once a question shows:
/// its client is told `unlocked`, and the pointer moves again.
#[test]
fn a_question_ends_a_lock_of_the_pointer() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, pointer) = world.seat();
    let app = world.shown(320, 240, GREEN);
    world.point(40.0, 200.0);
    let _locked = common::constraints::lock(&mut world, &app.surface, &pointer);
    world.until(
        |told| told.heard.iter().any(|line| line == "locked"),
        "the lock held",
    );
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (_dialog, _window) = question(&mut world, stream);
    world.until(
        |told| told.heard.iter().any(|line| line == "unlocked"),
        "the lock ended by the question",
    );
    world.point(10.0, 220.0);
    assert_eq!(world.session.desktop().pointer_position(), (10.0, 220.0));
}

/// Verifies: R22.34, R18.6. Technique: partition. Oracle: specification.
///
/// Roadmap M22.227 (the role holds no privilege). An activation token asked
/// without a press: a shell component's is granted, the protected
/// dialog's is not -- handed to another client, it activates nothing.
#[test]
fn the_dialog_is_granted_no_activation_token_without_a_press() {
    let mut world = World::new(60_000);
    let first = world.shown(200, 160, RED);
    let second = world.shown(100, 80, GREEN);
    let token_of = |world: &mut World, guest: &mut Guest| {
        world.as_guest(guest, |world| {
            let activation: XdgActivationV1 = world.bind("xdg_activation_v1", 1);
            let asked = activation.get_activation_token(&world.handle(), ());
            asked.commit();
            world.until(|told| !told.tokens.is_empty(), "the token");
            world.told.tokens[0].clone()
        })
    };
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    let refused = token_of(&mut world, &mut dialog);
    daemon.end(&mut world, "q1");
    // Handed to the windows' own client, as `XDG_ACTIVATION_TOKEN`.
    let activation: XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    activation.activate(common::wire(&refused), &first.surface);
    world.pump();
    world.pump();
    assert_eq!(active(&world), Some(id(&second.surface)));
    let mut panel = world.shell(ShellRole::Panel);
    let granted = token_of(&mut world, &mut panel);
    activation.activate(common::wire(&granted), &first.surface);
    world.until_session(
        |session| {
            session
                .desktop()
                .active()
                .is_some_and(|active| active.protocol_id() == id(&first.surface))
        },
        "the first window activated by the component's token",
    );
}

/// Verifies: R22.34. Technique: partition. Oracle: specification.
///
/// Roadmap M22.161: the clipboard history, a component that launches
/// nothing, holds no privilege of activation either -- its token asked
/// without a press, handed to another client, activates nothing.
#[test]
fn the_clipboard_history_is_granted_no_activation_token_without_a_press() {
    let mut world = World::new(60_000);
    let first = world.shown(200, 160, RED);
    let second = world.shown(100, 80, GREEN);
    let mut history = world.shell(ShellRole::ClipboardHistory);
    let refused = world.as_guest(&mut history, |world| {
        let activation: XdgActivationV1 = world.bind("xdg_activation_v1", 1);
        let asked = activation.get_activation_token(&world.handle(), ());
        asked.commit();
        world.until(|told| !told.tokens.is_empty(), "the token");
        world.told.tokens[0].clone()
    });
    let activation: XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    activation.activate(common::wire(&refused), &first.surface);
    world.pump();
    world.pump();
    assert_eq!(active(&world), Some(id(&second.surface)));
}

/// Verifies: R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227 (input to it alone, from its first frame). A second
/// question shown while one is: the first keeps the keyboard until a
/// frame showing the second was presented, then the second has it.
#[test]
fn a_second_question_takes_the_keyboard_from_its_own_first_frame() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut first, first_window) = question(&mut world, stream);
    let stream = daemon.open(&mut world, "q2");
    let (mut second, second_window) = question(&mut world, stream);
    world.until_session(
        |session| session.desktop().awaits_prompt_frame().is_none(),
        "the second question's first frame presented",
    );
    world.tap(KEY_S);
    let heard = heard_by(&mut world, &mut first);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&first_window.surface))),
        "{heard:?}"
    );
    assert!(
        heard.contains(&format!("keyboard leave {}", id(&first_window.surface))),
        "{heard:?}"
    );
    assert!(!heard.contains(&"key 31 pressed".to_owned()), "{heard:?}");
    let heard = heard_by(&mut world, &mut second);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&second_window.surface))),
        "{heard:?}"
    );
    assert!(heard.contains(&"key 31 pressed".to_owned()), "{heard:?}");
}

/// Verifies: R18.6. Technique: boundary. Oracle: specification.
///
/// Roadmap M22.227 (the top bar's region, at a size the compositor
/// decides). Boundaries of the top bar's height, which its client picks:
/// one pixel, and the output's whole height. Whatever it commits, the
/// badge is configured to the compositor's region, 32 high, and the
/// question centred below it.
#[test]
fn the_top_bar_s_region_is_the_compositor_s_whatever_the_top_bar_commits() {
    for height in [1, 240] {
        let mut world = World::new(60_000);
        let mut panel = world.shell(ShellRole::Panel);
        let _bar = world.as_guest(&mut panel, |world| world.shown(320, height, GREEN));
        let mut daemon = Daemon::attended(&mut world);
        let stream = daemon.open(&mut world, "q1");
        let (mut dialog, window) = question(&mut world, stream);
        assert_eq!(
            surface_location(&world, &window.surface),
            Some((110, 106)),
            "{height}"
        );
        let badge_size = world.as_guest(&mut dialog, |world| badge(world, &window, MAGENTA));
        assert_eq!(badge_size, (320, 32), "{height}");
    }
}

/// Verifies: R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227 (input to it alone). State transitions out of a
/// question with a key held -- a password's last key, say: ended by the
/// daemon, the window the keyboard goes back to is told no key held, the
/// release reaches nobody; ended by the lock, no window is given the
/// keyboard between.
#[test]
fn a_key_held_in_a_question_is_told_to_nobody_after_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let app = world.shown(60, 40, RED);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (_first, _window) = question(&mut world, stream);
    world.key(KEY_S, true);
    world.told.take_heard();
    daemon.end(&mut world, "q1");
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&app.surface))),
        "{heard:?}"
    );
    world.key(KEY_S, false);
    let heard = world.told.take_heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("key 31")),
        "{heard:?}"
    );
    let stream = daemon.open(&mut world, "q2");
    let (_second, _window) = question(&mut world, stream);
    world.key(KEY_S, true);
    world.told.take_heard();
    let mut locker = world.shell(ShellRole::Lock);
    let _lock = world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        lock
    });
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("keyboard enter")),
        "{heard:?}"
    );
}

/// Verifies: R22.36, R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227 (cancelled at lock), R18.6. The daemon is told the
/// question was cancelled, and the session's presence follows the lock.
#[test]
fn a_lock_ends_every_question_open_and_one_asked_while_locked_shows_above_it() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    let (presence, _) = daemon.next_of(&mut world, "Presence");
    assert_eq!(presence.parameters.get("locked"), Some(&Value::Bool(false)));
    assert_eq!(presence.parameters.get("front"), Some(&Value::Bool(true)));
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    let mut locker = world.shell(ShellRole::Lock);
    let lock = world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        lock
    });
    let (cancelled, _) = daemon.next_of(&mut world, "Cancelled");
    assert_eq!(text(&cancelled, "cookie"), "q1");
    assert_eq!(text(&cancelled, "reason"), "locked");
    assert!(cancelled.oneway);
    let (presence, _) = daemon.next_of(&mut world, "Presence");
    assert_eq!(presence.parameters.get("locked"), Some(&Value::Bool(true)));
    world.as_guest(&mut dialog, |world| {
        world.until(|told| told.ended, "the question's connection ended");
    });
    let surface = world.as_guest(&mut locker, |world| world.lock_surface(&lock, RED));
    assert_eq!(world.pixel(160, 120), RED_READ);
    let stream = daemon.open(&mut world, "q2");
    let (_dialog, _window) = question(&mut world, stream);
    world.as_guest(&mut locker, |world| drawn(world, &surface));
    assert_eq!(
        world.pixel(160, 120),
        BLUE_READ,
        "the question above the lock"
    );
    assert!(
        near(world.pixel(10, 200), [0x99, 0, 0, 0xff]),
        "the lock dimmed"
    );
}

/// Verifies: R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227, decision 0293 rules 2 to 4 (a background session
/// shows no prompt). An unannounced switch: logind says the session left
/// the front.
#[test]
fn leaving_the_front_ends_every_question_and_is_told() {
    let bus = system_bus();
    let fake = LogindStandIn::start(&bus, Keeping::default());
    let mut world = World::on_seat(seat(&bus));
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    fake.say(Say::Active(false, true));
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_AWAY);
    assert!(!world.session.desktop().is_prompting());
    let (cancelled, _) = daemon.next_of(&mut world, "Cancelled");
    assert_eq!(text(&cancelled, "cookie"), "q1");
    assert_eq!(text(&cancelled, "reason"), "switched");
    let (presence, _) = daemon.next_of(&mut world, "Presence");
    assert_eq!(presence.parameters.get("front"), Some(&Value::Bool(false)));
    world.as_guest(&mut dialog, |world| {
        world.until(|told| told.ended, "the question's connection ended");
    });
    // Away, a question asked is refused: a background session shows none.
    let refused = daemon.open(&mut world, "q2");
    let (call, _) = daemon.next_of(&mut world, "Refused");
    assert_eq!(text(&call, "cookie"), "q2");
    assert_closed(&refused);
    assert!(
        world.session.take_said().contains(&(
            Priority::Warning,
            &COMPOSITOR_QUESTION_REFUSED,
            "refused a connection of the question q2: the session is not in front of its seat"
                .to_owned()
        )),
    );
}

/// Verifies: R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.227, decision 0294 point 6 (ended before the screen is
/// let go of). State transition: a question shown, Control+Alt+F3 pressed;
/// the question is ended and told cancelled, and logind asked to switch.
#[test]
fn an_announced_switch_ends_every_question_before_logind_is_asked() {
    let bus = system_bus();
    let fake = LogindStandIn::start(&bus, Keeping::default());
    let mut world = World::on_seat(seat(&bus));
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.key(KEY_F3, true);
    assert!(!world.session.desktop().is_prompting());
    assert!(
        fake.calls().contains(&"SwitchTo 3".to_owned()),
        "{:?}",
        fake.calls()
    );
    let (cancelled, _) = daemon.next_of(&mut world, "Cancelled");
    assert_eq!(text(&cancelled, "cookie"), "q1");
    assert_eq!(text(&cancelled, "reason"), "switched");
    world.as_guest(&mut dialog, |world| {
        world.until(|told| told.ended, "the question's connection ended");
    });
    // Leaving announced and not yet done, a question asked is refused.
    let refused = daemon.open(&mut world, "q2");
    let (call, _) = daemon.next_of(&mut world, "Refused");
    assert_eq!(text(&call, "cookie"), "q2");
    assert_closed(&refused);
}

/// Verifies: R18.6. Technique: partition. Oracle: specification.
///
/// Roadmap M22.227 (shortcuts suspended but the switch-away).
/// Ctrl+Alt+F2 is taken by the compositor, every other binding reaches the
/// question as a key.
#[test]
fn the_switch_to_a_terminal_is_the_one_key_of_the_compositor_s_a_question_leaves() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, _window) = question(&mut world, stream);
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F2);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    let heard = heard_by(&mut world, &mut dialog);
    assert!(
        !heard.iter().any(|line| line.starts_with("key 60")),
        "{heard:?}"
    );
    assert!(
        world
            .session
            .take_said()
            .iter()
            .any(
                |(_, message, line)| message.name == COMPOSITOR_SWITCH_NOT_MADE.name
                    && line == "no switch to virtual terminal 2: the session has no seat"
            ),
    );
}

/// Verifies: R22.35. Technique: partition. Oracle: observation.
///
/// Roadmap M22.227 (presence facts, the attacker review's F1): the
/// focus is told by a pidfd of the process at the other end of the window's
/// connection, never by a name.
#[test]
fn the_focused_application_is_told_by_its_process_s_pidfd() {
    let mut world = World::new(60_000);
    let mut daemon = Daemon::attended(&mut world);
    let (presence, descriptors) = daemon.next_of(&mut world, "Presence");
    assert_eq!(
        presence.parameters.get("focused"),
        Some(&Value::Bool(false))
    );
    assert!(descriptors.is_empty());
    let _app = world.shown(40, 30, RED);
    let (presence, descriptors) = daemon.next_of(&mut world, "Presence");
    assert_eq!(presence.parameters.get("focused"), Some(&Value::Bool(true)));
    let [pidfd] = <[OwnedFd; 1]>::try_from(descriptors).expect("one pidfd");
    // The kernel's own word on the process a pidfd names (proc(5)).
    let info = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(&pidfd)
    ))
    .expect("the pidfd's information");
    assert!(
        info.lines()
            .any(|line| line == format!("Pid:\t{}", std::process::id())),
        "{info}"
    );
    // Told once a change: nothing more comes while nothing changes.
    assert!(
        daemon
            .calls(&mut world)
            .iter()
            .all(|call| call.method != format!("{INTERFACE}.Presence"))
    );
}

/// Verifies: REQ-COMPOSITOR-6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.83 ("no capture while the session is locked or a trusted
/// prompt is up, refused as such"); the study trusteddialog, section 4.3
/// point 4 (refused, not blurred).
/// States: a question shown (refused, as such); none (taken, the
/// application's window in it); locked with a question shown above the
/// lock screen (refused for the lock).
#[test]
fn a_capture_is_refused_while_a_question_shows_and_taken_once_it_went() {
    let mut world = World::new(60_000);
    // Centred: its middle is the screen's, at 160, 120.
    let app = world.shown(100, 80, RED);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, window) = question(&mut world, stream);
    drawn(&mut world, &app.surface);
    assert!(world.session.desktop().is_prompting());
    let asked = Asked {
        area: None,
        cursor: false,
    };
    assert_eq!(
        capture_refused(&mut world, asked),
        Err("a question of the protected dialog is shown".to_owned())
    );
    world.as_guest(&mut dialog, |world| {
        window.surface.attach(None, 0, 0);
        window.surface.commit();
        world.pump();
    });
    drawn(&mut world, &app.surface);
    assert!(!world.session.desktop().is_prompting());
    let now = world.now_us();
    let picture = taken_picture(&mut world, asked, now);
    assert_eq!(pixel_of(&picture, 160, 120), RED_READ);
    // Locked, and a question asked then shown above the lock screen: the
    // lock is the reason.
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    let stream = daemon.open(&mut world, "q2");
    let (_dialog, _window) = question(&mut world, stream);
    assert!(world.session.desktop().is_prompting());
    assert_eq!(
        capture_refused(&mut world, asked),
        Err("the session is locked".to_owned())
    );
}

/// Verifies: REQ-COMPOSITOR-5. Technique: metamorphic. Oracle: invariant.
///
/// Noninterference: what a capture draws does not depend on what a surface
/// of a trusted role shows (roadmap M22.83; the study trusteddialog,
/// section 4.3 point 4: a stream running while a question shows shows the
/// dimmed frame without the question and without the badge).
/// Two scenes alike but for the protected dialog and the pointer -- its
/// question small and blue without a badge, the pointer on it; then larger
/// and green with its badge in the top bar's region, the pointer elsewhere
/// on it -- give the same capture, asked with the pointer: the
/// application's window, every output dimmed and the top bar's region,
/// nothing of the dialog and no pointer. The person sees the dialog and the
/// pointer in both.
#[test]
fn what_a_capture_draws_while_a_question_shows_holds_nothing_of_the_question_or_its_badge() {
    let mut world = World::new(60_000);
    let app = world.shown(100, 80, RED);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, window) = question(&mut world, stream);
    world.point(130.0, 120.0);
    drawn(&mut world, &app.surface);
    assert_eq!(world.pixel(160, 136), BLUE_READ, "the question seen");
    assert!(
        world.session.desktop().cursor(Scale::ONE).is_some(),
        "the theme's pointer seen over the question"
    );
    let small = capture::elements(world.session.desktop(), &Shown::Screen, &SCREEN, true);
    let small = drawn_by(&small);
    world.as_guest(&mut dialog, |world| {
        world.show(&window.surface, QUESTION.0 + 40, QUESTION.1 + 30, GREEN);
        let _badge = badge(world, &window, MAGENTA);
    });
    world.point(190.0, 150.0);
    drawn(&mut world, &app.surface);
    assert_eq!(
        world.pixel(160, 136),
        GREEN_READ,
        "the larger question seen"
    );
    assert_eq!(world.pixel(160, 16), MAGENTA_READ, "the badge seen");
    let large = capture::elements(world.session.desktop(), &Shown::Screen, &SCREEN, true);
    let large = drawn_by(&large);
    assert_eq!(large, small);
    // What it draws: the application's window, every output dimmed, and
    // the top bar's region; neither the question, nor its badge, nor the
    // pointer that points at them.
    assert_eq!(large.len(), 3, "{large:?}");
    assert!(large[0].starts_with("texture "), "{large:?}");
    assert!(large[1].starts_with("fill "), "{large:?}");
    assert!(large[2].starts_with("fill "), "{large:?}");
}

/// One event of the property below.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// The daemon opens a question, and the dialog shows it.
    Ask,
    /// The daemon ends the oldest question it opened and did not end.
    End,
    /// The session locks, where it is not locked and in front.
    Lock,
    /// logind says the session left the front of its seat, where it is in
    /// front.
    Leave,
    /// logind says the session is in front again, where it left.
    Return,
}

proptest! {
    // Each case builds a whole session on a seat logind keeps, its lock
    // client and up to five dialog connections, each drawn and pumped: 12
    // keep it among the window tests' durations rather than a parser's.
    #![proptest_config(atomos_testkit::properties::with_cases(12))]

    /// Verifies: R22.36, R18.6, REQ-COMPOSITOR-6. Technique: property.
    /// Oracle: invariant.
    ///
    /// Roadmap M22.227. Over interleavings of questions asked and
    /// ended, the lock, and the session leaving the front and returning: a
    /// question shows exactly where it was asked in front after the last
    /// lock or leaving and not ended; every one open at a lock is told
    /// cancelled as locked, every one open at a leaving as switched; and
    /// every one asked away is refused, its connection closed. Roadmap
    /// M22.83: in every state a capture's admission (`capture::admitted`)
    /// refuses it while the session is locked, else while a question
    /// shows, and admits it otherwise -- away from the front, the session
    /// refuses it before it asks.
    #[test]
    fn no_question_outlives_a_lock_or_the_front(steps in prop::collection::vec(
        prop_oneof![
            Just(Step::Ask),
            Just(Step::End),
            Just(Step::Lock),
            Just(Step::Leave),
            Just(Step::Return),
        ],
        1..6,
    )) {
        let bus = system_bus();
        let fake = LogindStandIn::start(&bus, Keeping::default());
        let mut world = World::on_seat(seat(&bus));
        let mut daemon = Daemon::attended(&mut world);
        let mut open: Vec<(String, Guest, Window)> = Vec::new();
        let mut locker: Option<Guest> = None;
        let mut away = false;
        let mut cancelled = Vec::new();
        let mut refused = Vec::new();
        for (index, step) in steps.into_iter().enumerate() {
            match step {
                Step::Ask => {
                    let cookie = format!("q{index}");
                    let stream = daemon.open(&mut world, &cookie);
                    if away {
                        assert_closed(&stream);
                        refused.push(cookie);
                    } else {
                        let (dialog, window) = question(&mut world, stream);
                        open.push((cookie, dialog, window));
                    }
                }
                Step::End => {
                    if !open.is_empty() {
                        let (cookie, _, _) = open.remove(0);
                        daemon.end(&mut world, &cookie);
                    }
                }
                Step::Lock => {
                    if locker.is_none() && !away {
                        let mut guest = world.shell(ShellRole::Lock);
                        world.as_guest(&mut guest, |world| {
                            let _lock = world.lock();
                            world.until_session(|session| session.desktop().is_locked(), "the lock");
                        });
                        locker = Some(guest);
                        cancelled.extend(
                            open.drain(..).map(|(cookie, _, _)| (cookie, "locked".to_owned())),
                        );
                    }
                }
                Step::Leave => {
                    if !away {
                        fake.say(Say::Active(false, true));
                        let _said =
                            said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_AWAY);
                        away = true;
                        cancelled.extend(
                            open.drain(..).map(|(cookie, _, _)| (cookie, "switched".to_owned())),
                        );
                    }
                }
                Step::Return => {
                    if away {
                        fake.say(Say::Active(true, true));
                        // The session's own word of the return, not a line
                        // it said before it: a question refused while away
                        // (measurement 0476).
                        let _said =
                            said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_IN_FRONT);
                        away = false;
                    }
                }
            }
            world.pump();
            prop_assert_eq!(world.session.desktop().is_prompting(), !open.is_empty());
            // A capture asked now is refused for the lock first, then for a
            // question shown, and admitted otherwise (REQ-COMPOSITOR-6).
            let expected = if locker.is_some() {
                Err("the session is locked".to_owned())
            } else if open.is_empty() {
                Ok(())
            } else {
                Err("a question of the protected dialog is shown".to_owned())
            };
            prop_assert_eq!(
                capture::admitted(world.session.desktop()).map_err(|refused| atomos_error::said(&refused)),
                expected
            );
        }
        let calls = daemon.calls(&mut world);
        let told: Vec<(String, String)> = calls
            .iter()
            .filter(|call| call.method == format!("{INTERFACE}.Cancelled"))
            .map(|call| (text(call, "cookie").to_owned(), text(call, "reason").to_owned()))
            .collect();
        prop_assert_eq!(told, cancelled);
        let told: Vec<String> = calls
            .iter()
            .filter(|call| call.method == format!("{INTERFACE}.Refused"))
            .map(|call| text(call, "cookie").to_owned())
            .collect();
        prop_assert_eq!(told, refused);
    }
}

/// Verifies: REQ-COMPOSITOR-5, REQ-COMPOSITOR-6, REQ-COMPOSITOR-8. Technique:
/// state-transition -- before a question shows, while it shows and after
/// it went. Oracle: specification (roadmap M22.83: every surface of a
/// trusted role, the protected dialog's among them, is left out of every
/// picture and stream; the study trusteddialog, section 4.3 point 4: a
/// stream running while a question shows shows the frame without the
/// question) -- no picture of the output's cast nor of the application's
/// window cast holds a pixel of the question, and a cast asked while it
/// shows -- of its own window among them -- is refused as a capture is
/// (REQ-COMPOSITOR-6).
#[test]
fn a_cast_holds_no_pixel_of_a_question_before_while_or_after_it_shows() {
    let mut world = World::new(60_000);
    let app = world.shown(
        i32::try_from(common::world::WIDTH).expect("a width"),
        i32::try_from(common::world::HEIGHT).expect("a height"),
        RED,
    );
    let app_id = server_id(&world, &app);
    let output = world.session.desktop().output_names()[0].clone();
    let (screen, screened) = cast_started(&mut world, Cast::Output(output));
    let before = next_picture(&mut world, &screened, screen);
    assert_eq!(pixel_of(&before, 160, 120), RED_READ);
    assert!(none_near(&before, BLUE_READ));
    let (alone, mailbox) = cast_started(&mut world, Cast::Window(app_id.clone()));
    let _first = next_picture(&mut world, &mailbox, alone);
    let mut daemon = Daemon::attended(&mut world);
    let stream = daemon.open(&mut world, "q1");
    let (mut dialog, window) = question(&mut world, stream);
    drawn(&mut world, &app.surface);
    assert!(world.session.desktop().is_prompting());
    repainted(&mut world, &app, GREEN);
    // Where the question shows, the picture holds what lies beneath it:
    // the application's window, dimmed as every output is.
    let during = pictures_until(
        &mut world,
        (&screened, screen),
        (160, 120),
        DIMMED_GREEN_READ,
    );
    assert!(
        during.iter().all(|picture| none_near(picture, BLUE_READ)),
        "the question cast"
    );
    // Asked while it shows, a cast is refused, as a capture is: the
    // question's window cast alone among them.
    let now = world.now_us();
    let refused = world.session.start_cast(
        Cast::Window(other_window(&world, &app_id)),
        false,
        None,
        now,
    );
    assert!(
        matches!(refused, Err(capture::Error::Prompting)),
        "{refused:?}"
    );
    // The window cast of the application, started before it showed,
    // holds none of it either.
    let windowed = pictures_until(&mut world, (&mailbox, alone), (160, 120), GREEN_READ);
    assert!(
        windowed.iter().all(|picture| none_near(picture, BLUE_READ)),
        "the question cast in a window's"
    );
    world.as_guest(&mut dialog, |world| {
        window.surface.attach(None, 0, 0);
        window.surface.commit();
        world.pump();
    });
    assert!(!world.session.desktop().is_prompting());
    repainted(&mut world, &app, RED);
    let after = pictures_until(&mut world, (&screened, screen), (160, 120), RED_READ);
    assert!(after.iter().all(|picture| none_near(picture, BLUE_READ)));
}
