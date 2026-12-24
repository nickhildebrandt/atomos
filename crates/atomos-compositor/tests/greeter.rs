// SPDX-License-Identifier: GPL-3.0-or-later

//! A greeter's session: its one client the greeter it started, on a socket
//! it connected itself and in the greeter's role, handed the login
//! daemon's connection; the session stopping when the greeter ends, with
//! the greeter's status -- each with a program of the test's own standing
//! in for the greeter (roadmap M22.17, `docs/desktop/login.md`); and the
//! greeter's window, suspended in the dark, shown again only as it draws
//! after its return.
//!
//! A greeter's session blocks its stop signals, which a process of one
//! thread alone may (atomos-event-loop's `Signals`), and libtest runs every
//! test on a thread of its own: so this target is `harness = false`, and
//! its `main` runs each case on the program's one thread
//! (`libtest-mimic`, decision 0104), and a case whose session blocks them
//! runs again in a process of its own, before any other case's screen has
//! started a thread.

mod common;

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_compositor::capture::Asked;
use atomos_compositor::headless::Headless;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::session::{self, Session, SessionLocations};
use atomos_compositor::shell::greeter::{Ended, Greeter};
use atomos_compositor::time::Monotonic;
use atomos_event_loop::EventLoop;
use atomos_syscall::process::ChildStatus;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::output::Scale;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase;
use wayland_client::protocol::wl_compositor::WlCompositor;

use common::captures::taken_picture;
use common::keyboard::us;
use common::logind::{Bus, Keeping, LogindStandIn, seat, system_bus};
use common::returns::{
    dark_until_suspended_and_lit, darkening_session, lit, shown_full, told_suspended,
    withheld_until_it_draws,
};
use common::world::{
    World, background, heard, interfaces, keys, last_configure, pressed_together, stepped_headless,
};

const KEY_ESC: u32 = 1;
const KEY_TAB: u32 = 15;
const KEY_LEFTCTRL: u32 = 29;
const KEY_A: u32 = 30;
const KEY_LEFTALT: u32 = 56;
const KEY_F2: u32 = 60;
const KEY_F4: u32 = 62;
const KEY_UP: u32 = 103;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;
const GREY: u32 = 0xff80_8080;
const RED: u32 = 0xffff_0000;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN: u32 = 0xff00_ff00;
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const BLUE: u32 = 0xff00_00ff;
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// A program at `directory/greeter` that runs `body` as a shell script.
fn greeter(directory: &Path, body: &str) -> PathBuf {
    let path = directory.join("greeter");
    atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}

/// Where the greeter's compositor was told its session is, by its unit:
/// its runtime directory, and no bus.
fn the_greeter_s_locations() -> SessionLocations {
    SessionLocations {
        runtime_directory: PathBuf::from("/run/atomos-greeter"),
        bus: None,
    }
}

/// What says to a case that it runs in its own process.
const CHILD: &str = "ATOMOS_COMPOSITOR_GREETER_CHILD";

/// Whether this is the case `name` run again in its child process; where
/// it is not, runs it so, and fails where the child failed.
fn in_its_greeter_child(name: &str) -> bool {
    common::child::in_its_child(CHILD, name, None)
}

/// A headless session and its loop, with no listening socket: as greeter
/// mode makes them.
fn a_greeter_s_session() -> (Session<Headless>, EventLoop<Session<Headless>>) {
    // Blocked first, while the process is one thread.
    let signals = session::signals().expect("the signals");
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    let mut session = Session::new(screen, us(), None).expect("a session");
    let event_loop = session::event_loop(&mut session, signals).expect("its loop");
    (session, event_loop)
}

/// Turns `event_loop` until `session` stops, within an answer's time.
fn until_stopping(session: &mut Session<Headless>, event_loop: &mut EventLoop<Session<Headless>>) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !session.is_stopping() {
        assert!(Instant::now() < deadline, "the session did not stop");
        session::turn(event_loop, session, Timeout::Answer.duration()).expect("a turn");
    }
}

fn the_greeter_is_the_session_s_one_client_and_the_session_stops_with_its_status() {
    if !in_its_greeter_child(
        "the_greeter_is_the_session_s_one_client_and_the_session_stops_with_its_status",
    ) {
        return;
    }
    // State transitions: started -- served, the only client -- ended, the
    // session stopping with the greeter's own exit status.
    let directory = tempfile::tempdir().expect("a directory");
    let program = greeter(
        directory.path(),
        "echo \"greeter $ATOMOS_LOGIN_SOCKET $WAYLAND_SOCKET\" >&3\nread -r go <&3\nexit 5",
    );
    let (mut session, mut event_loop) = a_greeter_s_session();
    assert_eq!(session.client_count(), 0);
    let (login, daemon) = UnixStream::pair().expect("the daemon's connection");
    session.start_greeter(&program, login, &the_greeter_s_locations());
    assert_eq!(session.client_count(), 1);
    assert!(!session.is_stopping());
    // The connection handed on is the daemon's: what the greeter writes on
    // its 3 comes out here.
    let mut heard = String::new();
    BufReader::new(daemon.try_clone().expect("a copy"))
        .read_line(&mut heard)
        .expect("the greeter's line");
    assert_eq!(heard, "greeter 3 4\n");
    std::io::Write::write_all(&mut &daemon, b"go\n").expect("answered");
    until_stopping(&mut session, &mut event_loop);
    assert_eq!(session.greeter_ended(), Some(Ended(ChildStatus::Exited(5))));
    let said = session.take_said();
    assert!(
        said.iter()
            .any(|(_, line)| line
                == "the greeter ended (exit status: 5); the compositor ends with it"),
        "{said:?}"
    );
}

fn a_greeter_that_cannot_be_started_stops_the_session_as_a_failure() {
    if !in_its_greeter_child("a_greeter_that_cannot_be_started_stops_the_session_as_a_failure") {
        return;
    }
    let directory = tempfile::tempdir().expect("a directory");
    let missing = directory.path().join("nothing");
    let (mut session, mut event_loop) = a_greeter_s_session();
    let (login, _daemon) = UnixStream::pair().expect("the daemon's connection");
    session.start_greeter(&missing, login, &the_greeter_s_locations());
    assert!(session.is_stopping());
    assert_eq!(session.greeter_ended().map(Ended::status), Some(1));
    // Its near end was served before the start failed: its peer gone, the
    // next turn lets it go -- no client is left that nobody runs.
    session::turn(&mut event_loop, &mut session, Timeout::Answer.duration()).expect("a turn");
    assert_eq!(session.client_count(), 0);
}

fn a_greeter_ended_by_the_session_s_stop_is_gone_and_the_session_succeeds() {
    if !in_its_greeter_child(
        "a_greeter_ended_by_the_session_s_stop_is_gone_and_the_session_succeeds",
    ) {
        return;
    }
    let directory = tempfile::tempdir().expect("a directory");
    let program = greeter(directory.path(), "echo \"$$\" >&3\nexec sleep 600");
    let (mut session, _event_loop) = a_greeter_s_session();
    let (login, daemon) = UnixStream::pair().expect("the daemon's connection");
    session.start_greeter(&program, login, &the_greeter_s_locations());
    let mut process = String::new();
    BufReader::new(daemon)
        .read_line(&mut process)
        .expect("the greeter's process");
    let process = format!("/proc/{}", process.trim());
    assert!(Path::new(&process).exists());
    session.stop_greeter();
    // Killed and reaped: gone, not even a zombie; and no end of its own.
    assert!(!Path::new(&process).exists());
    assert_eq!(session.greeter_ended(), None);
}

fn a_greeter_started_by_hand_is_handed_both_sockets_at_their_numbers() {
    let directory = tempfile::tempdir().expect("a directory");
    let program = greeter(
        directory.path(),
        "[ -S /proc/self/fd/3 ] && [ -S /proc/self/fd/4 ] && exit 3\nexit 9",
    );
    let (login, _daemon) = UnixStream::pair().expect("the daemon's connection");
    let (_near, far) = UnixStream::pair().expect("its Wayland socket");
    let greeter = Greeter::start(
        &program,
        login,
        far,
        std::env::vars_os(),
        &the_greeter_s_locations(),
    )
    .expect("the greeter started");
    // Its pidfd turns readable once it ended.
    assert!(
        atomos_testkit::peers::readable(&*greeter.process(), Timeout::Answer),
        "the greeter did not end"
    );
    assert_eq!(greeter.ended(), Some(Ended(ChildStatus::Exited(3))));
}

fn a_greeter_is_told_the_runtime_directory_and_bus_its_compositor_was_told() {
    // Its environment written whole (`shell::greeter`): the locations the
    // compositor's unit named, never the variables PAM left in its own environment.
    let directory = tempfile::tempdir().expect("a directory");
    let program = greeter(directory.path(), "env | sort >&3");
    let environment: Vec<(std::ffi::OsString, std::ffi::OsString)> = vec![
        ("HOME".into(), "/var/lib/atomos-greeter".into()),
        ("XDG_RUNTIME_DIR".into(), "/run/user/990".into()),
        (
            "DBUS_SESSION_BUS_ADDRESS".into(),
            "unix:path=/run/user/990/bus".into(),
        ),
    ];
    for (bus, told) in [
        (None, vec!["XDG_RUNTIME_DIR=/run/atomos-greeter"]),
        (
            Some("unix:path=/run/atomos-greeter/bus"),
            vec![
                "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/atomos-greeter/bus",
                "XDG_RUNTIME_DIR=/run/atomos-greeter",
            ],
        ),
    ] {
        let (login, daemon) = UnixStream::pair().expect("the daemon's connection");
        let (_near, far) = UnixStream::pair().expect("its Wayland socket");
        let locations = SessionLocations {
            bus: bus.map(str::to_owned),
            ..the_greeter_s_locations()
        };
        let greeter = Greeter::start(&program, login, far, environment.clone(), &locations)
            .expect("the greeter started");
        let mut said = String::new();
        std::io::Read::read_to_string(&mut &daemon, &mut said).expect("its environment");
        let session: Vec<&str> = said
            .lines()
            .filter(|line| line.starts_with("XDG_RUNTIME_DIR=") || line.starts_with("DBUS_"))
            .collect();
        assert_eq!(session, told, "{bus:?}");
        assert!(
            said.lines()
                .any(|line| line == "HOME=/var/lib/atomos-greeter")
        );
        assert!(
            atomos_testkit::peers::readable(&*greeter.process(), Timeout::Answer),
            "the greeter did not end"
        );
    }
}

/// A greeter's session, headless, on a seat of a test logind that records
/// the switches asked of it, and the greeter's client; that logind, and
/// the bus it is on, which goes with its daemon once dropped.
fn a_greeter_s_world() -> (World, LogindStandIn, Bus) {
    let bus = system_bus();
    let fake = LogindStandIn::start(
        &bus,
        Keeping {
            terminal: 1,
            ..Keeping::default()
        },
    );
    let (screen, clock) = stepped_headless(320, 240, 60_000);
    let session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    (World::greeter(session, clock), fake, bus)
}

fn a_greeter_is_shown_no_global_a_public_client_is_not() {
    // The greeter's role holds no privilege (`atomos_wayland::access`): the
    // prompt that reads a password is shown nothing a public client is
    // not -- no lock, no layer, no shell protocol. Oracle: a public client
    // of the same session, beside it.
    let (mut world, _logind, _bus) = a_greeter_s_world();
    let public = world.guest();
    assert_eq!(interfaces(&world.told), interfaces(&public.told));
}

fn a_greeter_keeps_the_virtual_terminals_keys_alone_and_every_other_key_reaches_it() {
    // The breaker of the greeter's keys: no switcher, no overview, no
    // window moved, closed or maximised by the compositor's keys -- each
    // reaches the greeter, as on GNOME's login screen; Ctrl+Alt with a
    // function key asks logind for that console (decision 0293), and the
    // greeter hears only its modifiers.
    let (mut world, logind, _bus) = a_greeter_s_world();
    let _seat = world.seat();
    // A window of its own size: on a greeter's, as on a desktop's, the
    // first configure leaves the size to the client.
    let _window = world.shown(100, 80, GREY);
    // Its middle, where the window is placed.
    world.point(160.0, 120.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    keys(&mut world);
    for codes in [
        &[KEY_LEFTALT, KEY_TAB][..],
        &[KEY_LEFTALT, KEY_F4],
        &[KEY_LEFTALT, KEY_ESC],
        &[KEY_LEFTMETA, KEY_UP],
        &[KEY_LEFTMETA],
        &[KEY_LEFTMETA, KEY_A],
    ] {
        pressed_together(&mut world, codes);
        assert_eq!(keys(&mut world), heard(codes), "{codes:?}");
        assert!(!world.session.input_state().is_switching(), "{codes:?}");
        assert!(!world.session.desktop().is_overview_shown(), "{codes:?}");
    }
    assert_eq!(world.told.closed, 0);
    let switches = |logind: &LogindStandIn| {
        logind
            .calls()
            .into_iter()
            .filter(|call| call.starts_with("SwitchTo"))
            .collect::<Vec<_>>()
    };
    assert_eq!(switches(&logind), Vec::<String>::new());
    pressed_together(&mut world, &[KEY_LEFTCTRL, KEY_LEFTALT, KEY_F2]);
    assert_eq!(
        keys(&mut world),
        [
            format!("key {KEY_LEFTCTRL} pressed"),
            format!("key {KEY_LEFTALT} pressed"),
            format!("key {KEY_LEFTALT} released"),
            format!("key {KEY_LEFTCTRL} released"),
        ]
    );
    assert_eq!(
        switches(&logind),
        ["SwitchTo 2"],
        "logind was asked {:?}; the session said {:?}",
        logind.calls(),
        world.session.take_said()
    );
}

/// Verifies: R22.29. Technique: state-transition. Oracle: specification --
/// the greeter's old picture, a password half typed in it, is never shown
/// on a return (`desktop::occlusion`, "Drawn anew").
fn a_greeter_suspended_in_the_dark_is_shown_again_only_as_it_draws_after_its_return() {
    // State transitions: shown -- dark, hidden, told it is suspended --
    // lit, told it is not, withheld: its place the background from the
    // first frame, however long it draws nothing -- its first buffer since
    // shown.
    let (session, clock) = darkening_session();
    let mut world = World::greeter(session, clock);
    let (window, size) = shown_full(&mut world, RED);
    assert_eq!(world.pixel(160, 120), RED_READ);
    dark_until_suspended_and_lit(&mut world);
    withheld_until_it_draws(&mut world, &window, size, RED_READ);
}

/// Verifies: R22.29. Technique: state-transition. Oracle: specification --
/// a greeter's window the dark fell on before any frame read its buffer is
/// seen on its return all the same: told it is not suspended, and shown as
/// it draws (`desktop::occlusion`, "Drawn anew"). Found by the greeter's
/// own suspension test, its window mapped a few milliseconds before the
/// dark: it stayed suspended, its buffer never read, so never seen.
fn a_greeter_darkened_before_a_frame_drew_it_is_told_on_its_return_that_it_is_not_suspended() {
    // State transitions: configured -- mapped, unread -- dark at once,
    // before the frame its buffer asks for -- told it is suspended -- lit,
    // told it is not, withheld -- its first buffer since: shown.
    let (session, clock) = darkening_session();
    let mut world = World::greeter(session, clock);
    let window = world.window();
    let (width, height, _) = last_configure(&world);
    let drawn_before = world.session.statistics().drawn();
    let buffer = world.buffer(width, height, RED);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, width, height);
    window.surface.commit();
    let now = world.now_us();
    world.session.set_kiosk(
        Kiosk {
            administrator_key: None,
            blank_after_us: Some(1),
        },
        now,
    );
    world.until_session(Session::is_blanked, "the screen dark");
    world.until(told_suspended, "the window told it is suspended");
    assert_eq!(
        world.session.statistics().drawn(),
        drawn_before,
        "no frame drew it before the dark"
    );
    lit(&mut world);
    // Its buffer, read for what is seen, reaches no picture: neither the
    // first frame after the return nor a capture of the screen holds a
    // pixel of it.
    let first = world.session.screen().read().expect("the screen read back");
    let (first, _) = first.as_chunks::<4>();
    assert!(
        first.iter().all(|pixel| *pixel != RED_READ),
        "the first frame after the return shows the withheld window"
    );
    let now = world.now_us();
    let picture = taken_picture(
        &mut world,
        Asked {
            area: None,
            cursor: false,
        },
        now,
    );
    let (pixels, _) = picture.pixels.as_chunks::<4>();
    assert!(
        pixels.iter().all(|pixel| *pixel != RED_READ),
        "a capture shows the withheld window"
    );
    // The capture's flash drawn out, the screen held to the rule as long
    // as the window draws nothing.
    world.until_session(
        |session| session.desktop().flash().is_none() && !session.desktop().is_damaged(),
        "the capture's flash drawn out",
    );
    withheld_until_it_draws(&mut world, &window, (width, height), RED_READ);
}

/// Verifies: R22.29. Technique: state-transition. Oracle: specification --
/// a window withheld on its return is withheld whole: its popup with it,
/// and no picture of it in the overview (`desktop::occlusion`, "Drawn
/// anew").
fn a_greeter_withheld_on_its_return_hides_its_popup_and_is_no_picture_in_the_overview() {
    // State transitions: shown with a popup -- dark, told it is suspended
    // -- lit, withheld: the popup's place the background too, and the
    // overview opened and closed shows nothing of either -- its first
    // buffer since: shown, its popup with it.
    let (session, clock) = darkening_session();
    let mut world = World::greeter(session, clock);
    let (window, (width, height)) = shown_full(&mut world, RED);
    let compositor: WlCompositor = world.bind("wl_compositor", 6);
    let wm_base: XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    // A popup of 20 by 20 centred on (30, 30) of the window.
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(20, 20);
    positioner.set_anchor_rect(20, 20, 20, 20);
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let _popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
    surface.commit();
    world.until(|told| told.placed.is_some(), "the popup configured");
    xdg_surface.ack_configure(world.told.configure.expect("a configure"));
    world.show(&surface, 20, 20, BLUE);
    assert_eq!(world.pixel(30, 30), BLUE_READ);
    dark_until_suspended_and_lit(&mut world);
    assert_eq!(world.pixel(30, 30), background(), "the popup withheld");
    assert_eq!(world.pixel(160, 120), background(), "the window withheld");
    // The overview opened, its passage run to its end, and closed again:
    // neither is a picture in it.
    for shown in [true, false] {
        world.session.desktop_mut().set_overview(shown);
        // The passage starts with the frame after it is asked for, and
        // runs on from frame to frame to its end.
        world.until_session(
            |session| {
                let desktop = session.desktop();
                let progress = desktop.overview_progress();
                let ended = if shown {
                    progress >= 1.0
                } else {
                    progress <= 0.0
                };
                ended && !desktop.is_damaged() && !desktop.is_animating()
            },
            "the overview's passage at its end, drawn",
        );
        let pixels = world.session.screen().read().expect("the screen read back");
        let (pixels, _) = pixels.as_chunks::<4>();
        assert!(
            pixels
                .iter()
                .all(|pixel| *pixel != RED_READ && *pixel != BLUE_READ),
            "a withheld window or its popup drawn, the overview {shown}"
        );
    }
    // Its first buffer since its return: shown, and its popup with it.
    world.show(&window.surface, width, height, GREEN);
    assert_eq!(world.pixel(160, 120), GREEN_READ);
    assert_eq!(world.pixel(30, 30), BLUE_READ);
}

fn main() {
    let mut arguments = libtest_mimic::Arguments::from_args();
    // Every case on this, the program's one thread (the module's reason).
    arguments.test_threads = Some(1);
    let cases: [(&'static str, fn()); 10] = [
        ("the_greeter_is_the_session_s_one_client_and_the_session_stops_with_its_status", the_greeter_is_the_session_s_one_client_and_the_session_stops_with_its_status),
        ("a_greeter_that_cannot_be_started_stops_the_session_as_a_failure", a_greeter_that_cannot_be_started_stops_the_session_as_a_failure),
        ("a_greeter_ended_by_the_session_s_stop_is_gone_and_the_session_succeeds", a_greeter_ended_by_the_session_s_stop_is_gone_and_the_session_succeeds),
        ("a_greeter_started_by_hand_is_handed_both_sockets_at_their_numbers", a_greeter_started_by_hand_is_handed_both_sockets_at_their_numbers),
        ("a_greeter_is_told_the_runtime_directory_and_bus_its_compositor_was_told", a_greeter_is_told_the_runtime_directory_and_bus_its_compositor_was_told),
        ("a_greeter_is_shown_no_global_a_public_client_is_not", a_greeter_is_shown_no_global_a_public_client_is_not),
        ("a_greeter_keeps_the_virtual_terminals_keys_alone_and_every_other_key_reaches_it", a_greeter_keeps_the_virtual_terminals_keys_alone_and_every_other_key_reaches_it),
        ("a_greeter_suspended_in_the_dark_is_shown_again_only_as_it_draws_after_its_return", a_greeter_suspended_in_the_dark_is_shown_again_only_as_it_draws_after_its_return),
        ("a_greeter_darkened_before_a_frame_drew_it_is_told_on_its_return_that_it_is_not_suspended", a_greeter_darkened_before_a_frame_drew_it_is_told_on_its_return_that_it_is_not_suspended),
        ("a_greeter_withheld_on_its_return_hides_its_popup_and_is_no_picture_in_the_overview", a_greeter_withheld_on_its_return_hides_its_popup_and_is_no_picture_in_the_overview),
    ];
    let trials = cases
        .into_iter()
        .map(|(name, case)| {
            libtest_mimic::Trial::test(name, move || {
                case();
                Ok(())
            })
        })
        .collect();
    libtest_mimic::run(&arguments, trials).exit();
}
