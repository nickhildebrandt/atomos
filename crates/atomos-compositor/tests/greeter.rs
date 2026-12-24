// SPDX-License-Identifier: GPL-3.0-or-later

//! A greeter's session: its one client the greeter it started, on a socket
//! it connected itself and in the greeter's role, handed the login
//! daemon's connection; the session stopping when the greeter ends, with
//! the greeter's status -- each with a program of the test's own standing
//! in for the greeter (roadmap M22.17, `docs/desktop/login.md`); and the
//! greeter's window, suspended in the dark, shown again only as it draws
//! after its return.

mod common;

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_compositor::headless::Headless;
use atomos_compositor::session::{self, Session, SessionLocations};
use atomos_compositor::shell::greeter::{Ended, Greeter};
use atomos_compositor::time::Monotonic;
use atomos_event_loop::EventLoop;
use atomos_syscall::process::ChildStatus;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::output::Scale;

use common::keyboard::us;
use common::logind::{Bus, FakeLogind, Keeping, seat, system_bus};
use common::returns::{
    dark_until_suspended_and_lit, darkening_session, shown_full, withheld_until_it_draws,
};
use common::world::{World, heard, interfaces, keys, pressed_together, stepped_headless};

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

/// A headless session and its loop, with no listening socket: as greeter
/// mode makes them.
fn a_greeter_s_session() -> (Session<Headless>, EventLoop<Session<Headless>>) {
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
    let signals = session::signals().expect("the signals");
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

#[test]
fn the_greeter_is_the_session_s_one_client_and_the_session_stops_with_its_status() {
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

#[test]
fn a_greeter_that_cannot_be_started_stops_the_session_as_a_failure() {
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

#[test]
fn a_greeter_ended_by_the_session_s_stop_is_gone_and_the_session_succeeds() {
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
    session.stop_shell();
    // Killed and reaped: gone, not even a zombie; and no end of its own.
    assert!(!Path::new(&process).exists());
    assert_eq!(session.greeter_ended(), None);
}

#[test]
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

#[test]
fn a_greeter_is_told_the_runtime_directory_and_bus_its_compositor_was_told() {
    // As a shell's component (`supervisor`): the locations the compositor's
    // unit named, never the variables PAM left in its own environment.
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
fn a_greeter_s_world() -> (World, FakeLogind, Bus) {
    let bus = system_bus();
    let fake = FakeLogind::start(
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

#[test]
fn a_greeter_is_shown_no_global_a_public_client_is_not() {
    // The greeter's role holds no privilege (`atomos_wayland::access`): the
    // prompt that reads a password is shown nothing a public client is
    // not -- no lock, no layer, no shell protocol. Oracle: a public client
    // of the same session, beside it.
    let (mut world, _logind, _bus) = a_greeter_s_world();
    let public = world.guest();
    assert_eq!(interfaces(&world.told), interfaces(&public.told));
}

#[test]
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
    let switches = |logind: &FakeLogind| {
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
#[test]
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
