// SPDX-License-Identifier: GPL-3.0-or-later

//! A greeter's session: its one client the greeter it started, on a socket
//! it connected itself and in the greeter's role, handed the login
//! daemon's connection; the session stopping when the greeter ends, with
//! the greeter's status -- each with a program of the test's own standing
//! in for the greeter (roadmap M22.17, `docs/desktop/login.md`).

mod common;

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_compositor::headless::Headless;
use atomos_compositor::session::{self, Session};
use atomos_compositor::shell::greeter::{Ended, Greeter};
use atomos_compositor::time::now_us;
use atomos_event_loop::EventLoop;
use atomos_syscall::process::ChildStatus;
use atomos_testkit::timeout::Timeout;

use common::console::Recording;
use common::keyboard::us;
use common::world::{World, heard, interfaces, keys, pressed_together};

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

/// A program at `directory/greeter` that runs `body` as a shell script.
fn greeter(directory: &Path, body: &str) -> PathBuf {
    let path = directory.join("greeter");
    atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}

/// A headless session and its loop, with no listening socket: as greeter
/// mode makes them.
fn a_greeter_s_session() -> (Session<Headless>, EventLoop<Session<Headless>>) {
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        60_000,
        now_us().expect("the clock"),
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
    session.start_greeter(&program, login);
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
    session.start_greeter(&missing, login);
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
    session.start_greeter(&program, login);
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
    let greeter =
        Greeter::start(&program, login, far, std::env::vars_os()).expect("the greeter started");
    // Its pidfd turns readable once it ended.
    assert!(
        atomos_testkit::peers::readable(&*greeter.process(), Timeout::Answer),
        "the greeter did not end"
    );
    assert_eq!(greeter.ended(), Some(Ended(ChildStatus::Exited(3))));
}

/// A greeter's session, headless, with a console that records the
/// switches asked of it, and the greeter's client.
fn a_greeter_s_world() -> (World, Recording) {
    let mut session = Session::new(
        Headless::new(
            atomos_graphics::Size {
                width: 320,
                height: 240,
            },
            60_000,
            now_us().expect("the clock"),
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session");
    let console = Recording::switching_to(2);
    session.set_console(Some(console.clone()));
    (World::greeter(session), console)
}

#[test]
fn a_greeter_is_shown_no_global_a_public_client_is_not() {
    // The greeter's role holds no privilege (`atomos_wayland::access`): the
    // prompt that reads a password is shown nothing a public client is
    // not -- no lock, no layer, no shell protocol. Oracle: a public client
    // of the same session, beside it.
    let (mut world, _console) = a_greeter_s_world();
    let public = world.guest();
    assert_eq!(interfaces(&world.told), interfaces(&public.told));
}

#[test]
fn a_greeter_keeps_the_virtual_terminals_keys_alone_and_every_other_key_reaches_it() {
    // The breaker of the greeter's keys: no switcher, no overview, no
    // window moved, closed or maximised by the compositor's keys -- each
    // reaches the greeter, as on GNOME's login screen; Ctrl+Alt with a
    // function key switches the console, and the greeter hears only its
    // modifiers.
    let (mut world, console) = a_greeter_s_world();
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
    assert_eq!(console.asked(), Vec::<u32>::new());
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
    assert_eq!(console.asked(), [2]);
}
